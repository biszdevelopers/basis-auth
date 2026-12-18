import { randomUUID } from "node:crypto";
import { and, eq, gt } from "drizzle-orm";
import { Hono, type Context, type MiddlewareHandler } from "hono";
import { getCookie, setCookie } from "hono/cookie";
import * as client from "openid-client";
import { z } from "zod";
import type { AppConfig, FederationProvider } from "../config.js";
import type { Database } from "../database/client.js";
import {
  emailDomainSuffixes,
  federatedIdentities,
  federationAuthRequests,
  organizations,
  users,
} from "../database/schema.js";
import { deriveBasisStudentDetails, type IdentityService } from "../identity.js";
import { log } from "../log.js";
import { OAuthError } from "../oauth/errors.js";
import { assertClientAllowsEmail, type OAuthService } from "../oauth/service.js";
import type { SessionService } from "../oauth/sessions.js";
import { hasSameOrigin } from "../security/origin.js";
import { BRIDGE_COOKIE, SSO_COOKIE } from "./routes.js";

const ERROR_COOKIE = "basis_bridge_error";
const FLOW_TTL_MS = 10 * 60 * 1000;

export interface FederationRouteDeps {
  config: AppConfig;
  db: Database;
  oauth: OAuthService;
  identity: IdentityService;
  sessions: SessionService;
}

function providerAllowedForOrganizations(
  provider: FederationProvider,
  organizationsOfUserOrClient: readonly { organizationId?: string | null }[],
): boolean {
  if (!provider.organizationIds?.length) return true;
  return organizationsOfUserOrClient.some((organization) =>
    Boolean(organization.organizationId && provider.organizationIds!.includes(organization.organizationId)),
  );
}

function baseCookieOptions(config: AppConfig) {
  return {
    httpOnly: true,
    secure: config.environment === "production",
    sameSite: "Lax" as const,
    ...(config.environment !== "production" ? { domain: "localhost" } : {}),
  };
}

function flowErrorPayload(error: OAuthError) {
  return Buffer.from(JSON.stringify(error.toJSON()), "utf8").toString("base64");
}

export function createFederationRoutes(deps: FederationRouteDeps) {
  const { config, db, oauth, identity, sessions } = deps;
  const providers = new Map(
    (config.federationProviders ?? []).map((provider) => [provider.id, provider]),
  );
  const app = new Hono();
  const iss = config.issuer;
  const issuerOrigin = new URL(config.issuer).origin;

  const discovered = new Map<string, Promise<client.Configuration>>();
  const requireEnabled: MiddlewareHandler = async (c, next) => {
    if (!config.features.federation) return c.json({ error: "not_found" }, 404);
    await next();
  };
  const sameOrigin: MiddlewareHandler = async (c, next) => {
    if (!hasSameOrigin(c, issuerOrigin)) return c.json({ error: "forbidden" }, 403);
    await next();
  };

  function providerConfiguration(provider: FederationProvider) {
    let configuration = discovered.get(provider.id);
    if (!configuration) {
      const server = new URL(provider.issuer);
      const localHttp = config.environment !== "production" && server.protocol === "http:" &&
        ["localhost", "127.0.0.1", "[::1]"].includes(server.hostname);
      configuration = localHttp
        ? client.discovery(server, provider.clientId, provider.clientSecret, undefined, {
            execute: [client.allowInsecureRequests],
          })
        : client.discovery(server, provider.clientId, provider.clientSecret);
      configuration.catch(() => {
        if (discovered.get(provider.id) === configuration) discovered.delete(provider.id);
      });
      discovered.set(provider.id, configuration);
    }
    return configuration;
  }

  async function flowError(c: Context, error: unknown) {
    if (!(error instanceof OAuthError)) {
      log.error(error, "Federated login failed");
    }
    const oauthError = error instanceof OAuthError
      ? error
      : new OAuthError("server_error", "Federated sign-in could not be completed", 500, 50041);
    let redirectTo = "/oauth/authorize";
    const bridgeToken = getCookie(c, BRIDGE_COOKIE);
    if (bridgeToken) {
      try {
        const request = await oauth.getAuthorization(bridgeToken);
        if (request.initialUri.startsWith("/oauth/authorize")) redirectTo = request.initialUri;
      } catch {
        // Use the default authorize endpoint.
      }
    }
    setCookie(c, ERROR_COOKIE, flowErrorPayload(oauthError), {
      ...baseCookieOptions(config),
      httpOnly: false,
      path: "/oauth",
      maxAge: 10 * 60,
    });
    return c.redirect(redirectTo, 303);
  }

  function linkError(c: Context, error: unknown) {
    if (!(error instanceof OAuthError)) log.error(error, "Federated account link failed");
    return c.redirect(`/account?error=${error instanceof OAuthError ? encodeURIComponent(error.error) : "link_failed"}`, 303);
  }

  async function sessionUser(c: Context) {
    const session = await sessions.find(getCookie(c, SSO_COOKIE));
    if (!session) return undefined;
    const user = await identity.findUser(session.userId);
    if (!user || user.disabled) return undefined;
    return user;
  }

  app.get("/oauth/federation/:providerId/start", requireEnabled, async (c) => {
    const provider = providers.get(c.req.param("providerId"));
    if (!provider) return c.json({ error: "not_found" }, 404);
    try {
      const bridgeToken = getCookie(c, BRIDGE_COOKIE);
      if (!bridgeToken) throw new OAuthError("invalid_request", "Interaction cookie is missing", 400, 2400);
      const request = await oauth.getAuthorization(bridgeToken);
      const oauthClient = await oauth.clientById(request.clientId);
      if (!oauthClient || !providerAllowedForOrganizations(provider, oauthClient.organizations)) {
        throw new OAuthError("invalid_request", "Federation provider is not available for this client", 403);
      }
      const configuration = await providerConfiguration(provider);
      const state = client.randomState();
      const nonce = client.randomNonce();
      const codeVerifier = client.randomPKCECodeVerifier();
      const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
      await db.insert(federationAuthRequests).values({
        state,
        providerId: provider.id,
        purpose: "login",
        authorizationRequestId: request.id,
        codeVerifier,
        nonce,
        expiresAt: new Date(Date.now() + FLOW_TTL_MS),
      });
      const authorizationUrl = await client.buildAuthorizationUrl(configuration, {
        redirect_uri: `${iss}/oauth/callback/federation/${provider.id}`,
        scope: provider.scopes,
        state,
        nonce,
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
      });
      return c.redirect(authorizationUrl.href, 302);
    } catch (error) {
      return flowError(c, error);
    }
  });

  app.get("/oauth/callback/federation/:providerId", requireEnabled, async (c) => {
    const provider = providers.get(c.req.param("providerId"));
    if (!provider) return c.json({ error: "not_found" }, 404);
    const state = c.req.query("state");
    if (!state) return flowError(c, new OAuthError("invalid_request", "Federated callback is missing state", 400));
    const [flow] = await db.delete(federationAuthRequests).where(and(
      eq(federationAuthRequests.state, state),
      eq(federationAuthRequests.providerId, provider.id),
      gt(federationAuthRequests.expiresAt, new Date()),
    )).returning();
    if (!flow) {
      return flowError(c, new OAuthError("invalid_request", "Federated login request is invalid or expired", 400));
    }
    const fail = (error: unknown) =>
      flow.purpose === "link" ? linkError(c, error) : flowError(c, error);
    try {
      if (c.req.query("error")) {
        throw new OAuthError("access_denied", "Federated sign-in was cancelled or denied", 403);
      }
      const configuration = await providerConfiguration(provider);
      const incoming = new URL(c.req.url);
      const callbackUrl = new URL(`${incoming.pathname}${incoming.search}`, iss);
      const tokens = await client.authorizationCodeGrant(configuration, callbackUrl, {
        pkceCodeVerifier: flow.codeVerifier,
        expectedState: state,
        expectedNonce: flow.nonce,
      });
      const claims = (tokens.claims() ?? {}) as Record<string, unknown>;
      if (typeof claims.sub !== "string" || !claims.sub) {
        throw new OAuthError("access_denied", "Federated identity response is missing a subject", 403);
      }
      let userInfo: Record<string, unknown> = {};
      if (tokens.access_token) {
        try {
          userInfo = await client.fetchUserInfo(
            configuration,
            tokens.access_token,
            claims.sub,
          ) as unknown as Record<string, unknown>;
        } catch {
          userInfo = {};
        }
      }
      const issuer = typeof claims.iss === "string" && claims.iss ? claims.iss : provider.issuer;
      const emailSource = typeof userInfo.email === "string" ? userInfo : claims;
      const emailValue = emailSource.email;
      const email = typeof emailValue === "string" ? emailValue.trim().toLowerCase() : undefined;
      const emailVerified = emailSource.email_verified === true;
      const displayNameValue = userInfo.name ?? claims.name;
      const displayName = typeof displayNameValue === "string" ? displayNameValue.slice(0, 200) : undefined;
      const subject = claims.sub;

      const [existingIdentity] = await db.select().from(federatedIdentities).where(and(
        eq(federatedIdentities.providerId, provider.id),
        eq(federatedIdentities.issuer, issuer),
        eq(federatedIdentities.subject, subject),
      )).limit(1);

      if (flow.purpose === "link") {
        const user = await sessionUser(c);
        if (!user || !flow.userId || user.id !== flow.userId) {
          throw new OAuthError("access_denied", "Sign in before linking a federated identity", 403);
        }
        const organization = await identity.organizationForUser(user.id);
        if (!organization || !providerAllowedForOrganizations(provider, [organization])) {
          throw new OAuthError("access_denied", "This sign-in provider is not allowed for your organization", 403);
        }
        if (existingIdentity && existingIdentity.userId !== user.id) {
          throw new OAuthError("invalid_request", "This federated identity is already linked to another account", 409);
        }
        if (existingIdentity) {
          await db.update(federatedIdentities).set({
            email: email ?? existingIdentity.email,
            lastUsedAt: new Date(),
          }).where(eq(federatedIdentities.id, existingIdentity.id));
        } else {
          await db.insert(federatedIdentities).values({
            id: randomUUID(),
            userId: user.id,
            providerId: provider.id,
            issuer,
            subject,
            email: email ?? user.email,
            lastUsedAt: new Date(),
          });
        }
        return c.redirect(`/account?linked=${encodeURIComponent(provider.id)}`, 303);
      }

      if (flow.purpose !== "login" || !flow.authorizationRequestId) {
        throw new OAuthError("invalid_request", "Federated request purpose is invalid", 400);
      }
      const bridgeToken = getCookie(c, BRIDGE_COOKIE);
      if (!bridgeToken) throw new OAuthError("invalid_request", "Interaction cookie is missing", 400, 2400);
      const { request, client: oauthClient } = await oauth.interaction(flow.authorizationRequestId, bridgeToken);
      let user: typeof users.$inferSelect | undefined;
      if (existingIdentity) {
        user = await identity.findUser(existingIdentity.userId);
        if (!user || user.disabled) {
          throw new OAuthError("access_denied", "This account is not allowed to sign in", 403);
        }
        await db.update(federatedIdentities).set({
          email: email ?? existingIdentity.email,
          lastUsedAt: new Date(),
        }).where(eq(federatedIdentities.id, existingIdentity.id));
      } else if (provider.autoProvision) {
        if (!email || !emailVerified) {
          throw new OAuthError("access_denied", "The federated account did not provide a verified email address", 403);
        }
        const domain = email.split("@")[1];
        const [mapped] = domain
          ? await db.select({
              suffixId: emailDomainSuffixes.id,
              organizationRecordId: organizations.id,
              organizationId: organizations.organizationId,
            }).from(emailDomainSuffixes)
            .innerJoin(organizations, eq(emailDomainSuffixes.organizationId, organizations.id))
            .where(eq(emailDomainSuffixes.suffix, domain)).limit(1)
          : [];
        if (!mapped) {
          throw new OAuthError("access_denied", "This email domain is not mapped to an organization", 403);
        }
        if (!providerAllowedForOrganizations(provider, [{ organizationId: mapped.organizationId }])) {
          throw new OAuthError("access_denied", "This sign-in provider is not allowed for your organization", 403);
        }
        const organizationAllowed = oauthClient.organizations.some((entry) => entry.id === mapped.organizationRecordId);
        if (!organizationAllowed) {
          throw new OAuthError("access_denied", "This account is not allowed to sign in to this application", 403);
        }
        const [sameEmail] = await db.select({ id: users.id }).from(users)
          .where(eq(users.email, email)).limit(1);
        if (sameEmail) {
          throw new OAuthError(
            "account_link_required",
            "An account with this email exists. Sign in with your existing method and link this provider in the account center.",
            403,
          );
        }
        assertClientAllowsEmail(oauthClient, email);
        const { studentId, schoolDistrict } = deriveBasisStudentDetails(email);
        const newUserId = randomUUID();
        await db.transaction(async (tx) => {
          await tx.insert(users).values({
            id: newUserId,
            provider: `federation:${provider.id}`,
            upstreamIssuer: issuer,
            upstreamSubject: subject,
            email,
            emailSuffixId: mapped.suffixId,
            studentId,
            schoolDistrict,
            displayName,
          });
          await tx.insert(federatedIdentities).values({
            id: randomUUID(),
            userId: newUserId,
            providerId: provider.id,
            issuer,
            subject,
            email,
            lastUsedAt: new Date(),
          });
        });
        user = await identity.findUser(newUserId);
      } else {
        throw new OAuthError(
          "account_link_required",
          "Link this sign-in provider from the account center before using it.",
          403,
        );
      }
      if (!user || user.disabled) {
        throw new OAuthError("access_denied", "This account is not allowed to sign in", 403);
      }
      assertClientAllowsEmail(oauthClient, user.email);
      const organization = await identity.organizationForUser(user.id);
      if (
        !organization ||
        !providerAllowedForOrganizations(provider, [organization]) ||
        !oauthClient.organizations.some((entry) => entry.id === organization.id)
      ) {
        throw new OAuthError("access_denied", "This account is not allowed to sign in to this application", 403);
      }
      await oauth.attachUser(request.id, user.id, new Date());
      const sessionToken = await sessions.create(user.id, [`federation:${provider.id}`]);
      setCookie(c, SSO_COOKIE, sessionToken, {
        ...baseCookieOptions(config),
        path: "/",
        maxAge: Math.floor(config.sessionAbsoluteMaxMs / 1000),
      });
      return c.redirect(request.initialUri, 303);
    } catch (error) {
      return fail(error);
    }
  });

  app.get("/account/linked-identities", requireEnabled, async (c) => {
    if (!config.features.accountCenter) return c.json({ error: "not_found" }, 404);
    const user = await sessionUser(c);
    if (!user) return c.json({ error: "unauthorized" }, 401);
    const organization = await identity.organizationForUser(user.id);
    const [linked] = await Promise.all([
      db.select({
        id: federatedIdentities.id,
        providerId: federatedIdentities.providerId,
        email: federatedIdentities.email,
        createdAt: federatedIdentities.createdAt,
        lastUsedAt: federatedIdentities.lastUsedAt,
      }).from(federatedIdentities).where(eq(federatedIdentities.userId, user.id)),
    ]);
    const linkedProviderIds = new Set(linked.map((entry) => entry.providerId));
    return c.json({
      identities: linked,
      providers: [...providers.values()]
        .filter((provider) => !organization || providerAllowedForOrganizations(provider, [organization]))
        .map((provider) => ({
          id: provider.id,
          name: provider.name,
          linked: linkedProviderIds.has(provider.id),
        })),
    });
  });

  app.post("/account/linked-identities/:providerId/start", requireEnabled, sameOrigin, async (c) => {
    if (!config.features.accountCenter) return c.json({ error: "not_found" }, 404);
    const user = await sessionUser(c);
    if (!user) return c.json({ error: "unauthorized" }, 401);
    const provider = providers.get(c.req.param("providerId"));
    if (!provider) return c.json({ error: "not_found" }, 404);
    const organization = await identity.organizationForUser(user.id);
    if (!organization || !providerAllowedForOrganizations(provider, [organization])) {
      return c.json({ error: "forbidden" }, 403);
    }
    const [existing] = await db.select({ id: federatedIdentities.id }).from(federatedIdentities).where(and(
      eq(federatedIdentities.userId, user.id),
      eq(federatedIdentities.providerId, provider.id),
    )).limit(1);
    if (existing) return c.json({ error: "conflict", error_description: "Provider already linked" }, 409);
    try {
      const configuration = await providerConfiguration(provider);
      const state = client.randomState();
      const nonce = client.randomNonce();
      const codeVerifier = client.randomPKCECodeVerifier();
      const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
      await db.insert(federationAuthRequests).values({
        state,
        providerId: provider.id,
        purpose: "link",
        userId: user.id,
        codeVerifier,
        nonce,
        expiresAt: new Date(Date.now() + FLOW_TTL_MS),
      });
      const authorizationUrl = await client.buildAuthorizationUrl(configuration, {
        redirect_uri: `${iss}/oauth/callback/federation/${provider.id}`,
        scope: provider.scopes,
        state,
        nonce,
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
      });
      return c.json({ redirectTo: authorizationUrl.href });
    } catch (error) {
      log.error(error, "Federated link start failed");
      return c.json({ error: "upstream_unavailable" }, 502);
    }
  });

  app.delete("/account/linked-identities/:id", requireEnabled, sameOrigin, async (c) => {
    if (!config.features.accountCenter) return c.json({ error: "not_found" }, 404);
    const user = await sessionUser(c);
    if (!user) return c.json({ error: "unauthorized" }, 401);
    const id = z.uuid().safeParse(c.req.param("id"));
    if (!id.success) return c.json({ error: "not_found" }, 404);
    const [identityRow] = await db.select().from(federatedIdentities).where(and(
      eq(federatedIdentities.id, id.data),
      eq(federatedIdentities.userId, user.id),
    )).limit(1);
    if (!identityRow) return c.json({ error: "not_found" }, 404);
    if (user.provider === `federation:${identityRow.providerId}`) {
      return c.json({
        error: "cannot_unlink_primary",
        error_description: "This federated provider is your primary sign-in method",
      }, 409);
    }
    await db.delete(federatedIdentities).where(eq(federatedIdentities.id, identityRow.id));
    return c.json({ ok: true });
  });

  return app;
}

export function federationProviderAvailableForClient(
  provider: FederationProvider,
  organizationsOfClient: readonly { organizationId?: string | null }[],
): boolean {
  return providerAllowedForOrganizations(provider, organizationsOfClient);
}
