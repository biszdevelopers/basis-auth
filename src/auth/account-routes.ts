import { and, desc, eq, gt, isNull } from "drizzle-orm";
import { Hono, type Context, type MiddlewareHandler } from "hono";
import { deleteCookie, getCookie } from "hono/cookie";
import type { AppConfig } from "../config.js";
import type { Database } from "../database/client.js";
import {
  authSessions,
  authorizationConsents,
  authorizationSessions,
  federatedIdentities,
  oidcClients,
  passkeyCredentials,
  recoveryCodes,
  users,
} from "../database/schema.js";
import type { IdentityService } from "../identity.js";
import { recordAccessTokenRevocation } from "../oauth/access-token-revocations.js";
import type { SessionService } from "../oauth/sessions.js";
import { SSO_COOKIE } from "./routes.js";
import { ssoCookieOptions } from "./passkeys.js";
import { hasSameOrigin } from "../security/origin.js";
import { federationProviderAvailableForClient } from "./federation.js";

export interface AccountRouteDeps {
  config: AppConfig;
  db: Database;
  identity: IdentityService;
  sessions: SessionService;
}

export function createAccountRoutes(deps: AccountRouteDeps) {
  const { config, db, identity, sessions } = deps;
  const app = new Hono();
  const issuerOrigin = new URL(config.issuer).origin;

  const requireAccountCenter: MiddlewareHandler = async (c, next) => {
    if (!config.features.accountCenter) return c.json({ error: "not_found" }, 404);
    await next();
  };
  const sameOrigin: MiddlewareHandler = async (c, next) => {
    if (!hasSameOrigin(c, issuerOrigin)) return c.json({ error: "forbidden" }, 403);
    await next();
  };

  async function currentSession(c: Context) {
    const session = await sessions.find(getCookie(c, SSO_COOKIE));
    if (!session) return undefined;
    const [user] = await db.select().from(users).where(eq(users.id, session.userId)).limit(1);
    if (!user || user.disabled) return undefined;
    return { session, user };
  }

  app.get("/account/summary", requireAccountCenter, async (c) => {
    const current = await currentSession(c);
    if (!current) return c.json({ error: "unauthorized" }, 401);
    const { user } = current;
    const now = new Date();
    const [passkeys, recovery, sessions, consents] = await Promise.all([
      db.select({
        id: passkeyCredentials.id,
        nickname: passkeyCredentials.nickname,
        deviceType: passkeyCredentials.deviceType,
        backedUp: passkeyCredentials.backedUp,
        createdAt: passkeyCredentials.createdAt,
        lastUsedAt: passkeyCredentials.lastUsedAt,
      }).from(passkeyCredentials).where(and(
        eq(passkeyCredentials.userId, user.id),
        isNull(passkeyCredentials.revokedAt),
      )),
      db.select({ id: recoveryCodes.id }).from(recoveryCodes).where(and(
        eq(recoveryCodes.userId, user.id),
        isNull(recoveryCodes.usedAt),
        isNull(recoveryCodes.revokedAt),
      )),
      db.select({
        createdAt: authSessions.createdAt,
        authenticatedAt: authSessions.authenticatedAt,
        lastSeenAt: authSessions.lastSeenAt,
        expiresAt: authSessions.expiresAt,
        authMethods: authSessions.authMethods,
      }).from(authSessions).where(and(
        eq(authSessions.userId, user.id),
        gt(authSessions.expiresAt, now),
      )).orderBy(desc(authSessions.lastSeenAt)).limit(50),
      db.select({
        clientId: authorizationConsents.clientId,
        name: oidcClients.metadata,
        scopes: authorizationConsents.scopes,
        resources: authorizationConsents.resources,
        updatedAt: authorizationConsents.updatedAt,
      }).from(authorizationConsents)
        .innerJoin(oidcClients, eq(authorizationConsents.clientId, oidcClients.clientId))
        .where(eq(authorizationConsents.userId, user.id)),
    ]);
    const organization = await identity.organizationForUser(user.id);
    const linkedIdentities = config.features.federation
      ? await db.select({
          id: federatedIdentities.id,
          providerId: federatedIdentities.providerId,
          email: federatedIdentities.email,
          createdAt: federatedIdentities.createdAt,
          lastUsedAt: federatedIdentities.lastUsedAt,
        }).from(federatedIdentities).where(eq(federatedIdentities.userId, user.id))
      : [];
    const linkedProviderIds = new Set(linkedIdentities.map((entry) => entry.providerId));
    return c.json({
      user: {
        id: user.id,
        name: user.displayName,
        email: user.email,
        picture: user.picture && user.pictureContentType ? `/api/picture/${user.id}` : null,
      },
      enabled: {
        passkeys: config.features.passkeys,
        recoveryCodes: config.features.recoveryCodes,
        stepUp: config.features.stepUp,
        federation: config.features.federation,
      },
      passkeys,
      recoveryCodesRemaining: recovery.length,
      sessions: sessions.map((entry) => ({ ...entry, current: entry.createdAt.getTime() === current.session.createdAt.getTime() })),
      consents: consents.map((entry) => {
        const metadata = entry.name as { name?: string } | null;
        return {
          clientId: entry.clientId,
          name: metadata?.name || entry.clientId,
          scopes: entry.scopes,
          resources: entry.resources,
          updatedAt: entry.updatedAt,
        };
      }),
      federation: {
        linkedIdentities,
        providers: config.features.federation
          ? (config.federationProviders ?? [])
              .filter((provider) => !organization || federationProviderAvailableForClient(provider, [organization]))
              .map((provider) => ({
                id: provider.id,
                name: provider.name,
                linked: linkedProviderIds.has(provider.id),
              }))
          : [],
      },
    });
  });

  app.post("/account/sessions/revoke-all", requireAccountCenter, sameOrigin, async (c) => {
    const current = await currentSession(c);
    if (!current) return c.json({ error: "unauthorized" }, 401);
    const active = await db.select({
      clientId: authorizationSessions.clientId,
      jti: authorizationSessions.accessTokenJti,
      resource: authorizationSessions.resource,
      expiresAt: authorizationSessions.accessTokenExpiresAt,
    }).from(authorizationSessions).where(and(
      eq(authorizationSessions.userId, current.user.id),
      isNull(authorizationSessions.revokedAt),
    ));
    await db.transaction(async (tx) => {
      await tx.delete(authSessions).where(eq(authSessions.userId, current.user.id));
      await tx.update(authorizationSessions).set({ revokedAt: new Date() }).where(and(
        eq(authorizationSessions.userId, current.user.id),
        isNull(authorizationSessions.revokedAt),
      ));
      for (const session of active) {
        if (!session.jti) continue;
        await recordAccessTokenRevocation(tx, {
          jti: session.jti,
          audience: session.resource,
          expiresAt: session.expiresAt,
        }, config.accessTokenRevocationGraceSeconds);
      }
    });
    deleteCookie(c, SSO_COOKIE, {
      path: "/",
      ...(config.environment !== "production" ? { domain: "localhost" } : {}),
    });
    return c.json({ ok: true });
  });

  app.delete("/account/consents/:clientId", requireAccountCenter, sameOrigin, async (c) => {
    const current = await currentSession(c);
    if (!current) return c.json({ error: "unauthorized" }, 401);
    const clientId = c.req.param("clientId");
    const active = await db.select({
      jti: authorizationSessions.accessTokenJti,
      resource: authorizationSessions.resource,
      expiresAt: authorizationSessions.accessTokenExpiresAt,
    }).from(authorizationSessions).where(and(
      eq(authorizationSessions.userId, current.user.id),
      eq(authorizationSessions.clientId, clientId),
      isNull(authorizationSessions.revokedAt),
    ));
    await db.transaction(async (tx) => {
      await tx.delete(authorizationConsents).where(and(
        eq(authorizationConsents.userId, current.user.id),
        eq(authorizationConsents.clientId, clientId),
      ));
      await tx.update(authorizationSessions).set({ revokedAt: new Date() }).where(and(
        eq(authorizationSessions.userId, current.user.id),
        eq(authorizationSessions.clientId, clientId),
        isNull(authorizationSessions.revokedAt),
      ));
      for (const session of active) {
        if (!session.jti) continue;
        await recordAccessTokenRevocation(tx, {
          jti: session.jti,
          audience: session.resource,
          expiresAt: session.expiresAt,
        }, config.accessTokenRevocationGraceSeconds);
      }
    });
    return c.json({ ok: true });
  });

  return app;
}
