import { createHmac, hkdfSync, timingSafeEqual } from "node:crypto";
import { and, desc, eq, gt, lt, sql } from "drizzle-orm";
import type { Database } from "./database/client.js";
import { auditEvents } from "./database/schema.js";

const AUDIT_KEY_SALT = "basis-auth-audit-v1";
const AUDIT_KEY_INFO = "basis-auth:audit-hmac:v1";
const DEFAULT_RETENTION_DAYS = 365;
const DEFAULT_LIST_LIMIT = 50;
const MAX_LIST_LIMIT = 200;
const MAX_VERIFY_ROWS = 1000;
const MAX_METADATA_DEPTH = 5;
const MAX_METADATA_STRING_LENGTH = 512;
const SENSITIVE_KEY_FRAGMENTS = [
  "token",
  "secret",
  "password",
  "authorization",
  "cookie",
  "code_verifier",
  "csrf",
] as const;

export const AUDIT_GENESIS_HASH = "0".repeat(64);

export interface AuditEventInput {
  actorType: "user" | "resource" | "client" | "system" | "anonymous" | string;
  actorId?: string | null;
  action: string;
  targetType?: string | null;
  targetId?: string | null;
  outcome?: "success" | "failure" | "denied";
  requestId?: string | null;
  ip?: string | null;
  metadata?: Record<string, unknown>;
}

export interface AuditEventRecord {
  id: number;
  actorType: string;
  actorId: string | null;
  action: string;
  targetType: string | null;
  targetId: string | null;
  outcome: string;
  requestId: string | null;
  ip: string | null;
  metadata: Record<string, unknown>;
  prevHash: string;
  eventHash: string;
  createdAt: Date;
}

export interface AuditListInput {
  limit?: number;
  beforeId?: number;
  action?: string;
  actorId?: string;
}

export interface AuditVerifyInput {
  batchSize?: number;
  checkpoint?: string;
}

export interface AuditCheckpoint {
  lastId: number;
  eventHash: string;
  checkpoint: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  checked: number;
  brokenAtId?: number;
}

export interface AuditHashFields {
  actorType: string;
  actorId: string | null;
  action: string;
  targetType: string | null;
  targetId: string | null;
  outcome: string;
  requestId: string | null;
  ip: string | null;
  metadata: Record<string, unknown>;
  createdAt: Date | string;
}

export function deriveAuditKey(cookieKeys: readonly string[]): Buffer {
  const key = deriveAuditKeys(cookieKeys)[0];
  if (!key) throw new Error("Audit key derivation requires at least one cookie key");
  return key;
}

export function deriveAuditKeys(cookieKeys: readonly string[]): Buffer[] {
  return cookieKeys.map((cookieKey) => {
    if (cookieKey.length < 32) {
      throw new Error("Audit key derivation requires a cookie key of at least 32 characters");
    }
    return Buffer.from(hkdfSync(
      "sha256",
      Buffer.from(cookieKey, "utf8"),
      Buffer.from(AUDIT_KEY_SALT, "utf8"),
      Buffer.from(AUDIT_KEY_INFO, "utf8"),
      32,
    ));
  });
}

function isSensitiveKey(key: string): boolean {
  const normalized = key.toLowerCase();
  return SENSITIVE_KEY_FRAGMENTS.some((fragment) => normalized.includes(fragment));
}

function sanitizeValue(value: unknown, depth: number): unknown {
  if (typeof value === "string") return value.slice(0, MAX_METADATA_STRING_LENGTH);
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (value === null || typeof value === "boolean") return value;
  if (Array.isArray(value)) {
    if (depth >= MAX_METADATA_DEPTH) return null;
    return value.map((item) => sanitizeValue(item, depth + 1) ?? null);
  }
  if (typeof value === "object") {
    if (depth >= MAX_METADATA_DEPTH) return null;
    const sanitized: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (isSensitiveKey(key)) continue;
      const result = sanitizeValue(entry, depth + 1);
      if (result !== undefined) sanitized[key] = result;
    }
    return sanitized;
  }
  return undefined;
}

export function sanitizeAuditMetadata(metadata: Record<string, unknown> | null | undefined): Record<string, unknown> {
  if (metadata === null || metadata === undefined) return {};
  const serialized = JSON.stringify(metadata);
  if (serialized === undefined) return {};
  const roundTripped: unknown = JSON.parse(serialized);
  if (roundTripped === null || typeof roundTripped !== "object" || Array.isArray(roundTripped)) {
    return {};
  }
  return sanitizeValue(roundTripped, 0) as Record<string, unknown>;
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value ?? null);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).filter((key) => record[key] !== undefined).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(",")}}`;
}

export function canonicalAuditPayload(fields: AuditHashFields): string {
  return canonicalJson({
    actorType: fields.actorType,
    actorId: fields.actorId ?? null,
    action: fields.action,
    targetType: fields.targetType ?? null,
    targetId: fields.targetId ?? null,
    outcome: fields.outcome ?? "success",
    requestId: fields.requestId ?? null,
    ip: fields.ip ?? null,
    metadata: fields.metadata ?? {},
    createdAt: typeof fields.createdAt === "string" ? fields.createdAt : fields.createdAt.toISOString(),
  });
}

export function buildAuditHash(key: Buffer, prevHash: string, fields: AuditHashFields): string {
  return createHmac("sha256", key)
    .update(`${prevHash}\n${canonicalAuditPayload(fields)}`)
    .digest("hex");
}

function normalizeLimit(value: number | undefined, fallback: number, max: number): number {
  if (value === undefined) return fallback;
  if (!Number.isFinite(value)) throw new Error("limit must be a finite number");
  return Math.min(max, Math.max(1, Math.floor(value)));
}

export function createAuditService(db: Database, options: {
  key: Buffer;
  verificationKeys?: readonly Buffer[];
  retentionDays?: number;
}) {
  const key = options.key;
  const verificationKeys = [key, ...(options.verificationKeys ?? [])].filter(
    (candidate, index, all) => all.findIndex((entry) => entry.equals(candidate)) === index,
  );
  const retentionDays = options.retentionDays ?? DEFAULT_RETENTION_DAYS;

  async function log(input: AuditEventInput): Promise<void> {
    const metadata = sanitizeAuditMetadata(input.metadata);
    const createdAt = new Date();
    const fields: AuditHashFields = {
      actorType: input.actorType,
      actorId: input.actorId ?? null,
      action: input.action,
      targetType: input.targetType ?? null,
      targetId: input.targetId ?? null,
      outcome: input.outcome ?? "success",
      requestId: input.requestId ?? null,
      ip: input.ip ?? null,
      metadata,
      createdAt,
    };

    await db.transaction(async (tx) => {
      await tx.execute(sql`select pg_advisory_xact_lock(176436781, 2)`);
      const [latest] = await tx.select({ eventHash: auditEvents.eventHash })
        .from(auditEvents)
        .orderBy(desc(auditEvents.id))
        .limit(1);
      const prevHash = latest?.eventHash ?? AUDIT_GENESIS_HASH;
      const eventHash = buildAuditHash(key, prevHash, fields);
      await tx.insert(auditEvents).values({
        actorType: fields.actorType,
        actorId: fields.actorId,
        action: fields.action,
        targetType: fields.targetType,
        targetId: fields.targetId,
        outcome: fields.outcome,
        requestId: fields.requestId,
        ip: fields.ip,
        metadata: fields.metadata,
        prevHash,
        eventHash,
        createdAt,
      });
    });
  }

  async function list(input: AuditListInput = {}): Promise<{ events: AuditEventRecord[] }> {
    const limit = normalizeLimit(input.limit, DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT);
    const conditions = [];
    if (input.beforeId !== undefined) conditions.push(lt(auditEvents.id, input.beforeId));
    if (input.action !== undefined) conditions.push(eq(auditEvents.action, input.action));
    if (input.actorId !== undefined) conditions.push(eq(auditEvents.actorId, input.actorId));

    const events = await db.select().from(auditEvents)
      .where(and(...conditions))
      .orderBy(desc(auditEvents.id))
      .limit(limit);
    return { events };
  }

  /**
   * Each row's eventHash is HMAC-SHA-256 over `${prevHash}\n${canonicalJson(row fields)}`
   * with the stored prevHash. Every row after the first retained row must have
   * prevHash equal to the previous row's eventHash. The first retained row's
   * prevHash is treated as an anchor, so after prune() the deleted prefix cannot
   * be verified without an external anchor.
   */
  function checkpointSignature(encoded: string): string {
    return createHmac("sha256", key)
      .update(`basis-auth-audit-checkpoint:v1:${encoded}`)
      .digest("base64url");
  }

  function parseCheckpoint(token: string): { lastId: number; eventHash: string } {
    const parts = token.split(".");
    if (parts.length !== 3 || parts[0] !== "v1" || !parts[1] || !parts[2]) {
      throw new Error("Audit checkpoint format is invalid");
    }
    const supplied = Buffer.from(parts[2], "utf8");
    const validSignature = verificationKeys.some((candidate) => {
      const expected = Buffer.from(
        createHmac("sha256", candidate)
          .update(`basis-auth-audit-checkpoint:v1:${parts[1]}`)
          .digest("base64url"),
        "utf8",
      );
      return expected.length === supplied.length && timingSafeEqual(expected, supplied);
    });
    if (!validSignature) throw new Error("Audit checkpoint signature is invalid");
    const parsed = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as {
      v?: unknown;
      lastId?: unknown;
      eventHash?: unknown;
    };
    if (
      parsed.v !== 1 ||
      !Number.isSafeInteger(parsed.lastId) || (parsed.lastId as number) < 0 ||
      typeof parsed.eventHash !== "string" || !/^[0-9a-f]{64}$/.test(parsed.eventHash)
    ) {
      throw new Error("Audit checkpoint payload is invalid");
    }
    return { lastId: parsed.lastId as number, eventHash: parsed.eventHash };
  }

  async function checkpoint(): Promise<AuditCheckpoint> {
    const [latest] = await db.select({ id: auditEvents.id, eventHash: auditEvents.eventHash })
      .from(auditEvents)
      .orderBy(desc(auditEvents.id))
      .limit(1);
    const lastId = latest?.id ?? 0;
    const eventHash = latest?.eventHash ?? AUDIT_GENESIS_HASH;
    const encoded = Buffer.from(JSON.stringify({ v: 1, lastId, eventHash }), "utf8").toString("base64url");
    return {
      lastId,
      eventHash,
      checkpoint: `v1.${encoded}.${checkpointSignature(encoded)}`,
    };
  }

  async function verifyChain(input: AuditVerifyInput = {}): Promise<AuditVerifyResult> {
    let expected: { lastId: number; eventHash: string } | undefined;
    if (input.checkpoint) {
      try {
        expected = parseCheckpoint(input.checkpoint);
      } catch {
        return { valid: false, checked: 0 };
      }
    }
    const batchSize = Math.min(5000, Math.max(1, input.batchSize ?? 1000));
    let previousHash: string | null = null;
    let checked = 0;
    let afterId = 0;
    while (true) {
      const rows = await db.select().from(auditEvents)
        .where(gt(auditEvents.id, afterId))
        .orderBy(auditEvents.id)
        .limit(batchSize);
      if (rows.length === 0) break;
      for (const row of rows) {
        checked += 1;
        if (previousHash !== null && row.prevHash !== previousHash) {
          return { valid: false, checked, brokenAtId: row.id };
        }
        if (!verificationKeys.some((candidate) => buildAuditHash(candidate, row.prevHash, row) === row.eventHash)) {
          return { valid: false, checked, brokenAtId: row.id };
        }
        previousHash = row.eventHash;
      }
      afterId = rows[rows.length - 1]!.id;
      if (rows.length < batchSize) break;
    }
    if (expected) {
      if (expected.lastId === 0) {
        if (afterId > 0) return { valid: false, checked };
      } else {
        const [anchored] = await db.select({ id: auditEvents.id, eventHash: auditEvents.eventHash })
          .from(auditEvents)
          .where(eq(auditEvents.id, expected.lastId))
          .limit(1);
        if (!anchored || anchored.eventHash !== expected.eventHash || afterId < expected.lastId) {
          return { valid: false, checked };
        }
      }
    }
    return { valid: true, checked };
  }

  async function prune(now: Date = new Date()): Promise<number> {
    if (!(retentionDays > 0)) return 0;
    const cutoff = new Date(now.getTime() - retentionDays * 86_400_000);
    const deleted = await db.delete(auditEvents)
      .where(lt(auditEvents.createdAt, cutoff))
      .returning({ id: auditEvents.id });
    return deleted.length;
  }

  return { log, list, verifyChain, prune, checkpoint };
}

export type AuditService = ReturnType<typeof createAuditService>;
