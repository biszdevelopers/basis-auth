import { createHmac, hkdfSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  AUDIT_GENESIS_HASH,
  buildAuditHash,
  canonicalAuditPayload,
  canonicalJson,
  createAuditService,
  deriveAuditKey,
  sanitizeAuditMetadata,
  type AuditEventRecord,
  type AuditEventInput,
  type AuditHashFields,
} from "./audit.js";
import type { Database } from "./database/client.js";

function extractDates(value: unknown, seen = new Set<unknown>(), depth = 0): Date[] {
  if (depth > 20 || value === null || typeof value !== "object") return [];
  if (value instanceof Date) return [value];
  if (seen.has(value)) return [];
  seen.add(value);
  const dates: Date[] = [];
  for (const entry of Object.values(value as Record<string, unknown>)) {
    dates.push(...extractDates(entry, seen, depth + 1));
  }
  return dates;
}

function makeFakeDb() {
  const rows: AuditEventRecord[] = [];
  let nextId = 1;
  const limits: number[] = [];
  const executeCalls: unknown[] = [];

  function select() {
    let orderArg: unknown = null;
    let hasOrder = false;
    let limitValue: number | null = null;
    const builder = {
      from() {
        return builder;
      },
      where() {
        return builder;
      },
      orderBy(arg: unknown) {
        orderArg = arg;
        hasOrder = true;
        return builder;
      },
      limit(value: number) {
        limitValue = value;
        limits.push(value);
        return builder;
      },
      then(onFulfilled?: (value: unknown) => unknown, onRejected?: (reason: unknown) => unknown) {
        let result = [...rows];
        if (hasOrder) {
          const isSql = Boolean(
            orderArg && typeof orderArg === "object" && "queryChunks" in (orderArg as object),
          );
          result.sort((a, b) => (isSql ? b.id - a.id : a.id - b.id));
        }
        if (limitValue !== null) result = result.slice(0, limitValue);
        return Promise.resolve(result).then(onFulfilled, onRejected);
      },
    };
    return builder;
  }

  const db = {
    select,
    execute: async (statement: unknown) => {
      executeCalls.push(statement);
      return [];
    },
    insert: () => ({
      values: async (values: Record<string, unknown>) => {
        const row = {
          id: nextId++,
          ...values,
          metadata: JSON.parse(JSON.stringify(values.metadata ?? {})) as Record<string, unknown>,
        } as AuditEventRecord;
        rows.push(row);
      },
    }),
    delete: () => ({
      where: (condition: unknown) => ({
        returning: async () => {
          const cutoff = extractDates(condition)[0];
          const removed = cutoff
            ? rows.filter((row) => row.createdAt.getTime() < cutoff.getTime())
            : [...rows];
          for (const row of removed) rows.splice(rows.indexOf(row), 1);
          return removed.map((row) => ({ id: row.id }));
        },
      }),
    }),
    transaction: async <T>(callback: (tx: unknown) => Promise<T>): Promise<T> => {
      const snapshot = rows.map((row) => ({ ...row }));
      try {
        return await callback(db);
      } catch (error) {
        rows.length = 0;
        rows.push(...snapshot);
        throw error;
      }
    },
  };

  return {
    db: db as unknown as Database,
    rows,
    limits,
    executeCalls,
  };
}

const COOKIE_KEY = "a".repeat(32);
const OTHER_KEY = "b".repeat(32);

describe("deriveAuditKey", () => {
  it("derives a deterministic 32-byte HKDF-SHA-256 key from the first cookie key", () => {
    const expected = Buffer.from(
      hkdfSync(
        "sha256",
        Buffer.from(COOKIE_KEY, "utf8"),
        Buffer.from("basis-auth-audit-v1", "utf8"),
        Buffer.from("basis-auth:audit-hmac:v1", "utf8"),
        32,
      ),
    );
    const derived = deriveAuditKey([COOKIE_KEY, OTHER_KEY]);
    expect(derived).toEqual(expected);
    expect(derived).toHaveLength(32);
    expect(deriveAuditKey([COOKIE_KEY])).toEqual(derived);
    expect(deriveAuditKey([COOKIE_KEY, OTHER_KEY])).toEqual(deriveAuditKey([COOKIE_KEY]));
    expect(derived.equals(Buffer.from(COOKIE_KEY, "utf8"))).toBe(false);
  });

  it("derives different keys for different cookie keys", () => {
    expect(deriveAuditKey([OTHER_KEY]).equals(deriveAuditKey([COOKIE_KEY]))).toBe(false);
  });

  it("rejects missing or short cookie keys", () => {
    expect(() => deriveAuditKey([])).toThrow();
    expect(() => deriveAuditKey(["short"])).toThrow();
    expect(() => deriveAuditKey(["a".repeat(31)])).toThrow();
  });
});

describe("sanitizeAuditMetadata", () => {
  it("strips sensitive keys recursively and case-insensitively", () => {
    const result = sanitizeAuditMetadata({
      safe: "kept",
      accessToken: "secret",
      nested: {
        clientSecret: "secret",
        Password: "secret",
        Authorization: "Bearer secret",
        cookie: "sid",
        code_verifier: "verifier",
        CsrfToken: "csrf",
        keep: 1,
      },
      list: [{ tokenHash: "gone", id: 1 }, { secretValue: "gone", ok: true }],
    });
    expect(result).toEqual({
      safe: "kept",
      nested: { keep: 1 },
      list: [{ id: 1 }, { ok: true }],
    });
    expect(JSON.stringify(result)).not.toMatch(/secret|Bearer|verifier|sid|csrf/i);
  });

  it("truncates long strings to 512 characters", () => {
    const long = "x".repeat(1000);
    const result = sanitizeAuditMetadata({ long, nested: [long] });
    expect(result.long).toBe("x".repeat(512));
    expect((result.nested as string[])[0]).toBe("x".repeat(512));
  });

  it("caps nesting depth at 5 levels of containers", () => {
    const result = sanitizeAuditMetadata({
      a: { b: { c: { d: { e: { f: { g: "deep" } } } } } },
    });
    expect(result).toEqual({ a: { b: { c: { d: { e: null } } } } });
  });

  it("round-trips through JSON and drops non-JSON values", () => {
    const when = new Date("2026-01-02T03:04:05.000Z");
    const result = sanitizeAuditMetadata({
      when,
      missing: undefined,
      nan: Number.NaN,
      fn: (() => 1) as unknown as string,
    });
    expect(result).toEqual({ when: when.toISOString(), nan: null });
    expect(sanitizeAuditMetadata(null)).toEqual({});
    expect(sanitizeAuditMetadata(undefined)).toEqual({});
    expect(sanitizeAuditMetadata(["array"] as unknown as Record<string, unknown>)).toEqual({});
  });
});

describe("canonical JSON and hash chain helpers", () => {
  const key = deriveAuditKey([COOKIE_KEY]);
  const fields: AuditHashFields = {
    actorType: "user",
    actorId: "u1",
    action: "login",
    targetType: null,
    targetId: null,
    outcome: "success",
    requestId: "r1",
    ip: "127.0.0.1",
    metadata: { b: 1, a: { d: 2, c: 3 } },
    createdAt: new Date("2026-01-02T03:04:05.000Z"),
  };

  it("produces stable JSON regardless of object key order", () => {
    expect(canonicalJson({ b: 1, a: 2 })).toBe('{"a":2,"b":1}');
    expect(canonicalJson({ a: { y: 1, x: 2 }, b: [3, { d: 4, c: 5 }] }))
      .toBe('{"a":{"x":2,"y":1},"b":[3,{"c":5,"d":4}]}');
    expect(canonicalAuditPayload(fields)).toContain('"createdAt":"2026-01-02T03:04:05.000Z"');
    expect(canonicalAuditPayload(fields)).toContain('"metadata":{"a":{"c":3,"d":2},"b":1}');
  });

  it("computes the HMAC over prevHash newline canonical payload", () => {
    const expected = createHmac("sha256", key)
      .update(`${AUDIT_GENESIS_HASH}\n${canonicalAuditPayload(fields)}`)
      .digest("hex");
    const hash = buildAuditHash(key, AUDIT_GENESIS_HASH, fields);
    expect(hash).toBe(expected);
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(buildAuditHash(key, "1".repeat(64), fields)).not.toBe(hash);
    expect(buildAuditHash(deriveAuditKey([OTHER_KEY]), AUDIT_GENESIS_HASH, fields)).not.toBe(hash);
  });

  it("is insensitive to metadata key order but sensitive to values", () => {
    const reordered = {
      ...fields,
      metadata: { a: { c: 3, d: 2 }, b: 1 },
    };
    expect(buildAuditHash(key, AUDIT_GENESIS_HASH, reordered))
      .toBe(buildAuditHash(key, AUDIT_GENESIS_HASH, fields));
    expect(buildAuditHash(key, AUDIT_GENESIS_HASH, { ...fields, outcome: "failure" }))
      .not.toBe(buildAuditHash(key, AUDIT_GENESIS_HASH, fields));
  });
});

describe("createAuditService", () => {
  function setup(retentionDays?: number) {
    const fake = makeFakeDb();
    const key = deriveAuditKey([COOKIE_KEY]);
    const service = createAuditService(
      fake.db,
      retentionDays === undefined ? { key } : { key, retentionDays },
    );
    return { ...fake, key, service };
  }

  const baseInput: AuditEventInput = {
    actorType: "user",
    actorId: "user-1",
    action: "session.created",
    outcome: "success",
  };

  it("writes a chain linking each eventHash to the previous eventHash inside a locked transaction", async () => {
    const { rows, service, executeCalls, key } = setup();
    await service.log({ ...baseInput, metadata: { accessToken: "leak", kept: "ok" } });
    await service.log({
      ...baseInput,
      actorType: "client",
      action: "token.refreshed",
      outcome: "failure",
      ip: "10.0.0.1",
      requestId: "req-2",
    });

    expect(rows).toHaveLength(2);
    const first = rows[0]!;
    const second = rows[1]!;
    expect(first.prevHash).toBe(AUDIT_GENESIS_HASH);
    expect(first.metadata).toEqual({ kept: "ok" });
    expect(JSON.stringify(first)).not.toContain("leak");
    expect(second.prevHash).toBe(first.eventHash);
    expect(first.eventHash).toBe(buildAuditHash(key, AUDIT_GENESIS_HASH, first));
    expect(second.eventHash).toBe(buildAuditHash(key, first.eventHash, second));
    expect(second.outcome).toBe("failure");
    expect(second.requestId).toBe("req-2");
    expect(second.ip).toBe("10.0.0.1");
    expect(executeCalls).toHaveLength(2);
    expect(JSON.stringify(executeCalls[0])).toContain("pg_advisory_xact_lock");
    expect((await service.verifyChain()).valid).toBe(true);
  });

  it("verifies a valid chain and reports the first broken row", async () => {
    const { rows, service } = setup();
    await service.log(baseInput);
    await service.log({ ...baseInput, action: "session.refreshed" });
    await service.log({ ...baseInput, action: "session.ended" });

    expect(await service.verifyChain()).toEqual({ valid: true, checked: 3 });

    rows[2]!.metadata = { tampered: true };
    expect(await service.verifyChain()).toEqual({ valid: false, checked: 3, brokenAtId: rows[2]!.id });

    rows[2]!.metadata = {};
    rows[2]!.prevHash = "f".repeat(64);
    expect(await service.verifyChain()).toEqual({ valid: false, checked: 3, brokenAtId: rows[2]!.id });

    rows[2]!.prevHash = rows[1]!.eventHash;
    rows[1]!.eventHash = "e".repeat(64);
    rows[2]!.prevHash = rows[1]!.eventHash;
    expect(await service.verifyChain()).toEqual({ valid: false, checked: 2, brokenAtId: rows[1]!.id });
  });

  it("lists events newest first and clamps limit to 1..200 with default 50", async () => {
    const { service, limits } = setup();
    await service.log({ ...baseInput, action: "a" });
    await service.log({ ...baseInput, action: "b" });
    const defaultResult = await service.list();
    expect(defaultResult.events.map((event) => event.action)).toEqual(["b", "a"]);
    expect(limits.at(-1)).toBe(50);

    await service.list({ limit: 999 });
    expect(limits.at(-1)).toBe(200);
    await service.list({ limit: 5 });
    expect(limits.at(-1)).toBe(5);
    await service.list({ limit: 0 });
    expect(limits.at(-1)).toBe(1);
    await expect(service.list({ limit: Number.NaN })).rejects.toThrow();
  });

  it("prunes events older than retentionDays and anchors verification at the first retained row", async () => {
    const { rows, service } = setup(30);
    await service.log(baseInput);
    await service.log({ ...baseInput, action: "second" });
    const old = new Date(Date.now() - 31 * 86_400_000);
    rows[0]!.createdAt = old;

    expect(await service.prune()).toBe(1);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.action).toBe("second");
    expect(await service.verifyChain()).toEqual({ valid: true, checked: 1 });
  });

  it("uses 365 days as default retention and disables pruning when retentionDays is not positive", async () => {
    const defaultRetention = setup();
    await defaultRetention.service.log(baseInput);
    defaultRetention.rows[0]!.createdAt = new Date(Date.now() - 400 * 86_400_000);
    expect(await defaultRetention.service.prune()).toBe(1);

    const disabled = setup(0);
    await disabled.service.log(baseInput);
    disabled.rows[0]!.createdAt = new Date(Date.now() - 10_000 * 86_400_000);
    expect(await disabled.service.prune()).toBe(0);
    expect(disabled.rows).toHaveLength(1);

    const negative = setup(-5);
    await negative.service.log(baseInput);
    expect(await negative.service.prune()).toBe(0);
    expect(negative.rows).toHaveLength(1);
  });

  it("returns an empty valid chain when there are no events", async () => {
    const { service } = setup();
    expect(await service.verifyChain()).toEqual({ valid: true, checked: 0 });
    expect((await service.list()).events).toEqual([]);
  });
});
