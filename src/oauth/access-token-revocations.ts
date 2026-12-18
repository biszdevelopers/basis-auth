import { randomUUID } from "node:crypto";
import { and, eq, isNull, lte, or, sql } from "drizzle-orm";
import type { Database } from "../database/client.js";
import { accessTokenRevocations, resourceServers } from "../database/schema.js";
import type { KeyService } from "./keys.js";
import { backchannelLogoutUriSchema } from "../config.js";
import { createWebhookOutbox } from "./webhook-outbox.js";

const DELIVERY_RETRY_MS = 15_000;
const EXPIRATION_RETENTION_MS = 5 * 60 * 1000;

export async function recordAccessTokenRevocation(
  db: Pick<Database, "insert">,
  input: { jti: string; audience: string; expiresAt: Date | null },
  graceSeconds: number,
) {
  const nowSeconds = Math.floor(Date.now() / 1000);
  await db.insert(accessTokenRevocations).values({
    ...input,
    validAfter: new Date((nowSeconds + graceSeconds) * 1000),
    nextAttemptAt: new Date(nowSeconds * 1000),
  }).onConflictDoUpdate({
    target: accessTokenRevocations.jti,
    set: {
      validAfter: sql`excluded.valid_after`,
      nextAttemptAt: sql`excluded.next_attempt_at`,
      deliveredAt: null,
      deliveredUris: [],
    },
    where: sql`excluded.valid_after < ${accessTokenRevocations.validAfter}`,
  });
}

export async function isAccessTokenRevoked(db: Pick<Database, "select">, jti: string) {
  const [entry] = await db.select({ jti: accessTokenRevocations.jti }).from(accessTokenRevocations)
    .where(and(eq(accessTokenRevocations.jti, jti), lte(accessTokenRevocations.validAfter, new Date())));
  return Boolean(entry);
}

export function createAccessTokenRevocationDelivery(db: Database, keys: Pick<KeyService, "issueAccessTokenRevocation" | "issueLogoutToken">) {
  const outbox = createWebhookOutbox(db, keys);

  async function deliver(jti: string) {
    try {
      const now = new Date();
      const [event] = await db.update(accessTokenRevocations)
        .set({ nextAttemptAt: new Date(now.getTime() + DELIVERY_RETRY_MS) })
        .where(and(
          eq(accessTokenRevocations.jti, jti),
          isNull(accessTokenRevocations.deliveredAt),
          lte(accessTokenRevocations.nextAttemptAt, now),
        )).returning();
      if (!event) return;

      const [resource] = await db.select({ uris: resourceServers.backchannelLogoutUris }).from(resourceServers)
        .where(eq(resourceServers.audience, event.audience));
      const uris = (resource?.uris ?? []).filter((uri) => backchannelLogoutUriSchema.safeParse(uri).success);
      if (!uris.length) {
        await db.update(accessTokenRevocations).set({ deliveredAt: new Date() })
          .where(and(eq(accessTokenRevocations.jti, jti), eq(accessTokenRevocations.validAfter, event.validAfter)));
        return;
      }
      const alreadyDelivered = new Set(event.deliveredUris);
      const pending = uris.filter((uri) => !alreadyDelivered.has(uri));
      if (!pending.length) {
        await db.update(accessTokenRevocations).set({ deliveredAt: new Date() })
          .where(and(eq(accessTokenRevocations.jti, jti), eq(accessTokenRevocations.validAfter, event.validAfter)));
        return;
      }

      const validAfter = event.validAfter.getTime() / 1000;
      const expiresAt = event.expiresAt ? event.expiresAt.getTime() / 1000 : null;
      const result = await outbox.dispatch({
        type: "revocation",
        audience: event.audience,
        jti,
        validAfter,
        expiresAt,
      }, pending);
      const delivered = new Set([...alreadyDelivered, ...result.deliveredUris]);
      const allDelivered = uris.every((uri) => delivered.has(uri));
      await db.update(accessTokenRevocations).set({
        deliveredUris: [...delivered],
        deliveredAt: allDelivered ? new Date() : null,
      }).where(and(
        eq(accessTokenRevocations.jti, jti),
        eq(accessTokenRevocations.validAfter, event.validAfter),
      ));
    } catch (error) {
      // The event is persisted and can be retried by the delivery worker.
      console.warn("Access token revocation delivery failed", error instanceof Error ? error.name : "unknown error");
    }
  }

  async function flush() {
    const cutoff = new Date(Date.now() - EXPIRATION_RETENTION_MS);
    await db.delete(accessTokenRevocations)
      .where(or(
        lte(accessTokenRevocations.expiresAt, cutoff),
        and(isNull(accessTokenRevocations.expiresAt), lte(accessTokenRevocations.validAfter, cutoff)),
      ));
    const pending = await db.select({ jti: accessTokenRevocations.jti }).from(accessTokenRevocations)
      .where(and(isNull(accessTokenRevocations.deliveredAt), lte(accessTokenRevocations.nextAttemptAt, new Date())))
      .orderBy(accessTokenRevocations.nextAttemptAt).limit(10);
    await Promise.all(pending.map(({ jti }) => deliver(jti)));
    await outbox.flush(20);
  }

  return { deliver, flush };
}
