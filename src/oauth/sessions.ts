import { and, eq, gt } from "drizzle-orm";
import type { Database } from "../database/client.js";
import { authSessions } from "../database/schema.js";
import { hashToken, randomToken } from "./crypto.js";

const DEFAULT_IDLE_TIMEOUT_MS = 12 * 60 * 60 * 1000;
const DEFAULT_ABSOLUTE_MAX_MS = 30 * 24 * 60 * 60 * 1000;
const LAST_SEEN_UPDATE_INTERVAL_MS = 5 * 60 * 1000;

function positiveEnv(name: string, fallback: number): number {
  const value = Number(process.env[name]);
  return Number.isFinite(value) && value > 0 ? value : fallback;
}

export interface SessionOptions {
  idleTimeoutMs?: number;
  absoluteMaxMs?: number;
  now?: () => number;
}

export function createSessionService(db: Database, options: SessionOptions = {}) {
  const idleTimeoutMs = options.idleTimeoutMs ?? positiveEnv("SESSION_IDLE_TIMEOUT_MS", DEFAULT_IDLE_TIMEOUT_MS);
  const absoluteMaxMs = options.absoluteMaxMs ?? positiveEnv("SESSION_ABSOLUTE_MAX_MS", DEFAULT_ABSOLUTE_MAX_MS);
  const now = options.now ?? Date.now;

  async function create(userId: string, authMethods: string[] = ["microsoft"]) {
    const token = randomToken(48);
    const current = new Date(now());
    await db.insert(authSessions).values({
      idHash: hashToken(token),
      userId,
      authenticatedAt: current,
      authMethods,
      lastSeenAt: current,
      expiresAt: new Date(current.getTime() + absoluteMaxMs),
    });
    return token;
  }

  async function find(token: string | undefined) {
    if (!token) return undefined;
    const current = now();
    const [session] = await db
      .select()
      .from(authSessions)
      .where(
        and(
          eq(authSessions.idHash, hashToken(token)),
          gt(authSessions.expiresAt, new Date(current)),
        ),
      )
      .limit(1);
    if (!session) return undefined;
    if (current - session.lastSeenAt.getTime() > idleTimeoutMs) return undefined;
    if (current - session.lastSeenAt.getTime() > LAST_SEEN_UPDATE_INTERVAL_MS) {
      await db
        .update(authSessions)
        .set({ lastSeenAt: new Date(current) })
        .where(eq(authSessions.idHash, hashToken(token)));
    }
    return session;
  }

  async function destroy(token: string | undefined) {
    if (token) await db.delete(authSessions).where(eq(authSessions.idHash, hashToken(token)));
  }

  return { create, find, destroy, idleTimeoutMs, absoluteMaxMs };
}

export type SessionService = ReturnType<typeof createSessionService>;
