import { randomUUID } from "node:crypto";
import { and, eq, isNull, lte, or, sql } from "drizzle-orm";
import type { Database } from "../database/client.js";
import { resourceServers, webhookDeliveries } from "../database/schema.js";
import { backchannelLogoutUriSchema } from "../config.js";
import { postBackchannel } from "./logout.js";
import type { KeyService } from "./keys.js";

export type WebhookEvent =
  | { type: "logout"; audience: string; userId: string; jti: string }
  | { type: "revocation"; audience: string; jti: string; validAfter: number; expiresAt: number | null };

export interface WebhookOutboxOptions {
  maxAttempts?: number;
  leaseMs?: number;
  now?: () => Date;
}

type Keys = Pick<KeyService, "issueLogoutToken"> & Partial<Pick<KeyService, "issueAccessTokenRevocation">>;

export function backoffMs(attempts: number): number {
  const base = Math.min(3600, 2 ** Math.max(0, attempts)) * 1000;
  const jitter = Math.floor(base * 0.2 * Math.random());
  return base + jitter;
}

export function eventKeyFor(event: WebhookEvent): string {
  return event.type === "logout"
    ? `logout:${event.jti}`
    : `revoke:${event.jti}:${event.validAfter}`;
}

export function createWebhookOutbox(
  db: Database,
  keys: Keys,
  options: WebhookOutboxOptions = {},
) {
  const maxAttempts = options.maxAttempts ?? 10;
  const leaseMs = options.leaseMs ?? 60_000;
  const now = options.now ?? (() => new Date());

  async function buildBody(event: WebhookEvent): Promise<URLSearchParams> {
    if (event.type === "logout") {
      const token = await keys.issueLogoutToken(event.userId, event.audience, event.jti);
      return new URLSearchParams({ logout_token: token });
    }
    if (!keys.issueAccessTokenRevocation) throw new Error("Revocation signing is unavailable");
    const token = await keys.issueAccessTokenRevocation({
      audience: event.audience,
      jti: event.jti,
      validAfter: event.validAfter,
      expiresAt: event.expiresAt,
    });
    return new URLSearchParams({
      action: "revoke_access_token",
      jti: event.jti,
      valid_after: String(event.validAfter),
      revocation_token: token,
    });
  }

  async function enqueue(event: WebhookEvent, uris: readonly string[]): Promise<string[]> {
    if (!uris.length) return [];
    const current = now();
    const eventKey = eventKeyFor(event);
    const inserted = await db.insert(webhookDeliveries).values(uris.map((uri) => ({
      id: randomUUID(),
      audience: event.audience,
      uri,
      eventType: event.type,
      eventKey,
      payload: event as unknown as Record<string, unknown>,
      attempts: 0,
      nextAttemptAt: current,
      status: "pending",
      createdAt: current,
      updatedAt: current,
    }))).onConflictDoNothing().returning({ id: webhookDeliveries.id });
    return inserted.map(({ id }) => id);
  }

  async function claim(id: string) {
    const current = now();
    const [claimed] = await db.update(webhookDeliveries).set({
      leaseUntil: new Date(current.getTime() + leaseMs),
      updatedAt: current,
    }).where(and(
      eq(webhookDeliveries.id, id),
      eq(webhookDeliveries.status, "pending"),
      lte(webhookDeliveries.nextAttemptAt, current),
      or(isNull(webhookDeliveries.leaseUntil), lte(webhookDeliveries.leaseUntil, current)),
    )).returning();
    return claimed;
  }

  async function attempt(id: string): Promise<boolean> {
    const row = await claim(id);
    if (!row) return false;
    const [resource] = await db.select({ uris: resourceServers.backchannelLogoutUris })
      .from(resourceServers).where(eq(resourceServers.audience, row.audience)).limit(1);
    const stillConfigured = Boolean(
      resource &&
      resource.uris.includes(row.uri) &&
      backchannelLogoutUriSchema.safeParse(row.uri).success,
    );
    if (!stillConfigured) {
      await db.update(webhookDeliveries).set({
        status: "cancelled",
        leaseUntil: null,
        lastError: "destination removed",
        updatedAt: now(),
      }).where(eq(webhookDeliveries.id, id));
      return false;
    }
    const event = row.payload as unknown as WebhookEvent;
    let delivered = false;
    try {
      const body = await buildBody(event);
      delivered = await postBackchannel(row.uri, body);
    } catch {
      delivered = false;
    }
    const current = now();
    if (delivered) {
      await db.update(webhookDeliveries).set({
        status: "delivered",
        deliveredAt: current,
        leaseUntil: null,
        attempts: row.attempts + 1,
        lastError: null,
        updatedAt: current,
      }).where(eq(webhookDeliveries.id, id));
      return true;
    }
    const attempts = row.attempts + 1;
    await db.update(webhookDeliveries).set({
      status: attempts >= maxAttempts ? "failed" : "pending",
      attempts,
      nextAttemptAt: new Date(current.getTime() + backoffMs(attempts)),
      leaseUntil: null,
      lastError: "delivery failed",
      updatedAt: current,
    }).where(eq(webhookDeliveries.id, id));
    return false;
  }

  async function dispatch(event: WebhookEvent, _uris: readonly string[]) {
    const eventKey = eventKeyFor(event);
    await enqueue(event, _uris);
    const rows = await db.select({
      id: webhookDeliveries.id,
      uri: webhookDeliveries.uri,
      status: webhookDeliveries.status,
      nextAttemptAt: webhookDeliveries.nextAttemptAt,
    }).from(webhookDeliveries).where(eq(webhookDeliveries.eventKey, eventKey));
    const state = rows.map((row) => ({ ...row, delivered: row.status === "delivered" }));
    let attempted = 0;
    await Promise.all(state.map(async (entry) => {
      if (entry.status !== "pending") return;
      attempted += 1;
      entry.delivered = await attempt(entry.id);
    }));
    const deliveredUris = state.filter((entry) => entry.delivered).map((entry) => entry.uri);
    return {
      delivered: deliveredUris.length > 0,
      deliveredAny: deliveredUris.length > 0,
      deliveredUris,
      attempted,
    };
  }

  async function retry(id: string): Promise<boolean> {
    const current = now();
    const [reset] = await db.update(webhookDeliveries).set({
      status: "pending",
      attempts: 0,
      nextAttemptAt: current,
      leaseUntil: null,
      lastError: null,
      updatedAt: current,
    }).where(eq(webhookDeliveries.id, id)).returning({ id: webhookDeliveries.id });
    if (!reset) return false;
    return attempt(id);
  }

  async function flush(limit = 20): Promise<number> {
    const current = now();
    const due = await db.select({ id: webhookDeliveries.id }).from(webhookDeliveries).where(and(
      eq(webhookDeliveries.status, "pending"),
      lte(webhookDeliveries.nextAttemptAt, current),
      or(isNull(webhookDeliveries.leaseUntil), lte(webhookDeliveries.leaseUntil, current)),
    )).orderBy(webhookDeliveries.nextAttemptAt).limit(limit);
    let delivered = 0;
    const queue = [...due];
    const workers = Array.from({ length: Math.min(5, queue.length) }, async () => {
      while (queue.length) {
        const item = queue.shift();
        if (item && await attempt(item.id)) delivered += 1;
      }
    });
    await Promise.all(workers);
    return delivered;
  }

  async function prune(retentionDays = 30): Promise<number> {
    const cutoff = new Date(now().getTime() - retentionDays * 24 * 60 * 60 * 1000);
    const deleted = await db.delete(webhookDeliveries).where(and(
      or(
        eq(webhookDeliveries.status, "delivered"),
        eq(webhookDeliveries.status, "failed"),
        eq(webhookDeliveries.status, "cancelled"),
      ),
      lte(webhookDeliveries.updatedAt, cutoff),
    )).returning({ id: webhookDeliveries.id });
    return deleted.length;
  }

  async function list(input: { limit?: number; audience?: string; status?: string } = {}) {
    const limit = Math.min(200, Math.max(1, input.limit ?? 50));
    const filters = [
      ...(input.audience ? [eq(webhookDeliveries.audience, input.audience)] : []),
      ...(input.status ? [eq(webhookDeliveries.status, input.status)] : []),
    ];
    const base = db.select().from(webhookDeliveries);
    return (filters.length ? base.where(and(...filters)) : base)
      .orderBy(sql`${webhookDeliveries.createdAt} desc`).limit(limit);
  }

  return { enqueue, attempt, retry, dispatch, flush, prune, list };
}

export type WebhookOutbox = ReturnType<typeof createWebhookOutbox>;
