import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { and, eq, gt, isNull, type SQL } from "drizzle-orm";
import { Hono, type Context, type MiddlewareHandler } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { z } from "zod";
import type { AppConfig } from "../config.js";
import type { Database } from "../database/client.js";
import {
  passkeyCredentials,
  preprovisionedEnrollments,
  recoveryCodes,
  webauthnChallenges,
} from "../database/schema.js";
import type { IdentityService } from "../identity.js";
import { hashToken, randomToken } from "../oauth/crypto.js";
import { OAuthError } from "../oauth/errors.js";
import { assertClientAllowsEmail, type OAuthService } from "../oauth/service.js";
import type { SessionService } from "../oauth/sessions.js";
import { hasSameOrigin } from "../security/origin.js";
import {
  generateRecoveryCodes,
  hashRecoveryCode,
  isUniqueViolation,
  normalizeRecoveryCode,
  sanitizeNickname,
  ssoCookieOptions,
  webauthnCookieDeleteOptions,
  webauthnCookieOptions,
} from "./passkeys.js";

export const SSO_COOKIE = "basis_sso";
export const BRIDGE_COOKIE = "basis_bridge_id";
export const WEBAUTHN_COOKIE = "basis_webauthn";

const CHALLENGE_TTL_MS = 5 * 60 * 1000;

const authenticationResponseSchema = z.looseObject({
  id: z.string().min(1),
  rawId: z.string().min(1),
  type: z.string().min(1),
  response: z.looseObject({
    clientDataJSON: z.string().min(1),
    authenticatorData: z.string().min(1),
    signature: z.string().min(1),
    userHandle: z.string().optional(),
  }),
  clientExtensionResults: z.looseObject({}).optional(),
});

const registrationResponseSchema = z.looseObject({
  id: z.string().min(1),
  rawId: z.string().min(1),
  type: z.string().min(1),
  response: z.looseObject({
    clientDataJSON: z.string().min(1),
    attestationObject: z.string().min(1),
  }),
  clientExtensionResults: z.looseObject({}).optional(),
});

const passkeyLoginSchema = z.object({
  response: authenticationResponseSchema,
});

const passkeyRegistrationSchema = z.object({
  response: registrationResponseSchema,
  nickname: z.unknown().optional(),
});

const recoveryLoginSchema = z.object({
  code: z.string().min(1),
});

const preprovisionTokenSchema = z.object({
  token: z.string().min(32).max(256),
});

const preprovisionEnrollSchema = z.object({
  token: z.string().min(32).max(256),
  response: registrationResponseSchema,
  nickname: z.unknown().optional(),
});

export interface PasskeyRouteDeps {
  config: AppConfig;
  db: Database;
  oauth: OAuthService;
  identity: IdentityService;
  sessions: SessionService;
}

async function parseJsonBody(c: Context) {
  try {
    return await c.req.json();
  } catch {
    return undefined;
  }
}

function passkeySummary(row: typeof passkeyCredentials.$inferSelect) {
  return {
    id: row.id,
    nickname: row.nickname,
    createdAt: row.createdAt,
    lastUsedAt: row.lastUsedAt,
    deviceType: row.deviceType,
    backedUp: row.backedUp,
  };
}

export function createPasskeyRoutes(deps: PasskeyRouteDeps) {
  const { config, db, oauth, identity, sessions } = deps;
  const issuerUrl = new URL(config.issuer);
  const rpID = issuerUrl.hostname;
  const expectedOrigin = issuerUrl.origin;
  const app = new Hono();

  const passkeysEnabled = config.features.passkeys;
  const recoveryCodesEnabled = config.features.recoveryCodes;
  const preprovisioningEnabled = config.features.preprovisioning && passkeysEnabled;

  const requireFeature = (enabled: boolean): MiddlewareHandler => async (c, next) => {
    if (!enabled) return c.json({ error: "not_found" }, 404);
    await next();
  };

  const sameOrigin: MiddlewareHandler = async (c, next) => {
    if (!hasSameOrigin(c, expectedOrigin)) {
      return c.json({ error: "forbidden" }, 403);
    }
    await next();
  };

  async function sessionUser(c: Context) {
    const session = await sessions.find(getCookie(c, SSO_COOKIE));
    if (!session) return undefined;
    const user = await identity.findUser(session.userId);
    if (!user || user.disabled) return undefined;
    return user;
  }

  async function listPasskeys(userId: string) {
    const rows = await db
      .select()
      .from(passkeyCredentials)
      .where(and(eq(passkeyCredentials.userId, userId), isNull(passkeyCredentials.revokedAt)));
    return rows.map(passkeySummary);
  }

  async function consumeChallenge(input: {
    bindingHash: string;
    purpose: "login" | "register" | "preprovision";
    authorizationRequestId?: string;
    userId?: string;
  }) {
    const conditions: SQL[] = [
      eq(webauthnChallenges.bindingHash, input.bindingHash),
      eq(webauthnChallenges.purpose, input.purpose),
      isNull(webauthnChallenges.consumedAt),
      gt(webauthnChallenges.expiresAt, new Date()),
    ];
    if (input.authorizationRequestId) {
      conditions.push(eq(webauthnChallenges.authorizationRequestId, input.authorizationRequestId));
    }
    if (input.userId) {
      conditions.push(eq(webauthnChallenges.userId, input.userId));
    }
    const [challenge] = await db
      .select()
      .from(webauthnChallenges)
      .where(and(...conditions))
      .limit(1);
    if (!challenge) return undefined;
    const [consumed] = await db
      .update(webauthnChallenges)
      .set({ consumedAt: new Date() })
      .where(and(eq(webauthnChallenges.id, challenge.id), isNull(webauthnChallenges.consumedAt)))
      .returning();
    return consumed;
  }

  async function authorizeLogin(
    requestId: string,
    bridgeToken: string,
    user: { id: string; email: string },
  ) {
    const { request, client } = await oauth.interaction(requestId, bridgeToken);
    assertClientAllowsEmail(client, user.email);
    const organization = await identity.organizationForUser(user.id);
    if (!organization || !client.organizations.some((entry) => entry.id === organization.id)) {
      throw new OAuthError(
        "access_denied",
        "This account is not allowed to sign in to this application.",
        403,
      );
    }
    return request;
  }

  app.get("/account/passkeys", requireFeature(passkeysEnabled), async (c) => {
    const user = await sessionUser(c);
    if (!user) return c.json({ error: "unauthorized" }, 401);
    return c.json({ passkeys: await listPasskeys(user.id) });
  });

  app.post(
    "/account/passkeys/options",
    requireFeature(passkeysEnabled),
    sameOrigin,
    async (c) => {
      const user = await sessionUser(c);
      if (!user) return c.json({ error: "unauthorized" }, 401);
      const existing = await db
        .select()
        .from(passkeyCredentials)
        .where(and(eq(passkeyCredentials.userId, user.id), isNull(passkeyCredentials.revokedAt)));
      const options = await generateRegistrationOptions({
        rpName: "Basis Auth",
        rpID,
        userName: user.email,
        userID: new TextEncoder().encode(user.id),
        excludeCredentials: existing.map((passkey) => ({
          id: passkey.credentialId,
          transports: passkey.transports,
        })),
        authenticatorSelection: {
          residentKey: "preferred",
          userVerification: "required",
        },
        attestationType: "none",
        timeout: 60000,
      });
      const bindingId = randomToken();
      await db.insert(webauthnChallenges).values({
        id: crypto.randomUUID(),
        challenge: options.challenge,
        purpose: "register",
        userId: user.id,
        bindingHash: hashToken(bindingId),
        expiresAt: new Date(Date.now() + CHALLENGE_TTL_MS),
      });
      setCookie(c, WEBAUTHN_COOKIE, bindingId, webauthnCookieOptions(config, "/account"));
      return c.json(options);
    },
  );

  app.post(
    "/account/passkeys",
    requireFeature(passkeysEnabled),
    sameOrigin,
    async (c) => {
      const user = await sessionUser(c);
      if (!user) return c.json({ error: "unauthorized" }, 401);
      const parsed = passkeyRegistrationSchema.safeParse(await parseJsonBody(c));
      if (!parsed.success) return c.json({ error: "invalid_request" }, 400);
      const bindingId = getCookie(c, WEBAUTHN_COOKIE);
      if (!bindingId) return c.json({ error: "invalid_request" }, 400);
      const challenge = await consumeChallenge({
        bindingHash: hashToken(bindingId),
        purpose: "register",
        userId: user.id,
      });
      if (!challenge) return c.json({ error: "invalid_challenge" }, 400);
      let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
      try {
        verification = await verifyRegistrationResponse({
          response: parsed.data.response as RegistrationResponseJSON,
          expectedChallenge: challenge.challenge,
          expectedOrigin,
          expectedRPID: rpID,
          requireUserVerification: true,
        });
      } catch {
        return c.json({ error: "registration_failed" }, 400);
      }
      if (!verification.verified || !verification.registrationInfo) {
        return c.json({ error: "registration_failed" }, 400);
      }
      const info = verification.registrationInfo;
      const credentialId = info.credential.id;
      const [existing] = await db
        .select()
        .from(passkeyCredentials)
        .where(eq(passkeyCredentials.credentialId, credentialId))
        .limit(1);
      if (existing) return c.json({ error: "credential_exists" }, 409);
      try {
        await db.insert(passkeyCredentials).values({
          id: crypto.randomUUID(),
          userId: user.id,
          credentialId,
          publicKey: Buffer.from(info.credential.publicKey).toString("base64url"),
          counter: info.credential.counter,
          transports: info.credential.transports ?? [],
          deviceType: info.credentialDeviceType,
          backedUp: info.credentialBackedUp,
          nickname: sanitizeNickname(parsed.data.nickname),
        });
      } catch (error) {
        if (isUniqueViolation(error)) return c.json({ error: "credential_exists" }, 409);
        throw error;
      }
      deleteCookie(c, WEBAUTHN_COOKIE, webauthnCookieDeleteOptions(config, "/account"));
      return c.json({ ok: true, passkeys: await listPasskeys(user.id) });
    },
  );

  app.delete("/account/passkeys/:id", requireFeature(passkeysEnabled), sameOrigin, async (c) => {
    const user = await sessionUser(c);
    if (!user) return c.json({ error: "unauthorized" }, 401);
    const id = c.req.param("id");
    if (!z.uuid().safeParse(id).success) return c.json({ error: "not_found" }, 404);
    const [revoked] = await db
      .update(passkeyCredentials)
      .set({ revokedAt: new Date() })
      .where(
        and(
          eq(passkeyCredentials.id, id),
          eq(passkeyCredentials.userId, user.id),
          isNull(passkeyCredentials.revokedAt),
        ),
      )
      .returning();
    if (!revoked) return c.json({ error: "not_found" }, 404);
    return c.json({ ok: true });
  });

  app.post(
    "/account/recovery-codes",
    requireFeature(recoveryCodesEnabled),
    sameOrigin,
    async (c) => {
      const user = await sessionUser(c);
      if (!user) return c.json({ error: "unauthorized" }, 401);
      const codes = generateRecoveryCodes(10);
      await db
        .update(recoveryCodes)
        .set({ revokedAt: new Date() })
        .where(
          and(
            eq(recoveryCodes.userId, user.id),
            isNull(recoveryCodes.usedAt),
            isNull(recoveryCodes.revokedAt),
          ),
        );
      await db.insert(recoveryCodes).values(
        codes.map((code) => ({
          id: crypto.randomUUID(),
          userId: user.id,
          codeHash: hashRecoveryCode(code),
        })),
      );
      return c.json({ codes });
    },
  );

  app.get("/account/recovery-codes", requireFeature(recoveryCodesEnabled), async (c) => {
    const user = await sessionUser(c);
    if (!user) return c.json({ error: "unauthorized" }, 401);
    const active = await db
      .select()
      .from(recoveryCodes)
      .where(
        and(
          eq(recoveryCodes.userId, user.id),
          isNull(recoveryCodes.usedAt),
          isNull(recoveryCodes.revokedAt),
        ),
      );
    return c.json({ remaining: active.length });
  });

  app.post("/oauth/passkey/options", requireFeature(passkeysEnabled), sameOrigin, async (c) => {
    const bridgeToken = getCookie(c, BRIDGE_COOKIE);
    if (!bridgeToken) return c.json({ error: "invalid_request" }, 400);
    const request = await oauth.getAuthorization(bridgeToken);
    const options = await generateAuthenticationOptions({
      rpID,
      userVerification: "required",
      timeout: 60000,
    });
    const bindingId = randomToken();
    await db.insert(webauthnChallenges).values({
      id: crypto.randomUUID(),
      challenge: options.challenge,
      purpose: "login",
      authorizationRequestId: request.id,
      bindingHash: hashToken(bindingId),
      expiresAt: new Date(Date.now() + CHALLENGE_TTL_MS),
    });
    setCookie(c, WEBAUTHN_COOKIE, bindingId, webauthnCookieOptions(config, "/oauth"));
    return c.json(options);
  });

  app.post("/oauth/passkey/login", requireFeature(passkeysEnabled), sameOrigin, async (c) => {
    const parsed = passkeyLoginSchema.safeParse(await parseJsonBody(c));
    if (!parsed.success) return c.json({ error: "invalid_request" }, 400);
    const bridgeToken = getCookie(c, BRIDGE_COOKIE);
    if (!bridgeToken) return c.json({ error: "invalid_request" }, 400);
    const bindingId = getCookie(c, WEBAUTHN_COOKIE);
    if (!bindingId) return c.json({ error: "passkey_failed" }, 401);

    const request = await oauth.getAuthorization(bridgeToken);
    const response = parsed.data.response as AuthenticationResponseJSON;
    const [stored] = await db
      .select()
      .from(passkeyCredentials)
      .where(
        and(
          eq(passkeyCredentials.credentialId, response.id),
          isNull(passkeyCredentials.revokedAt),
        ),
      )
      .limit(1);
    if (!stored) return c.json({ error: "passkey_failed" }, 401);
    const user = await identity.findUser(stored.userId);
    if (!user || user.disabled) return c.json({ error: "passkey_failed" }, 401);

    const challenge = await consumeChallenge({
      bindingHash: hashToken(bindingId),
      purpose: "login",
      authorizationRequestId: request.id,
    });
    if (!challenge) return c.json({ error: "passkey_failed" }, 401);

    let verification: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
    try {
      verification = await verifyAuthenticationResponse({
        response,
        expectedChallenge: challenge.challenge,
        expectedOrigin,
        expectedRPID: rpID,
        credential: {
          id: stored.credentialId,
          publicKey: Buffer.from(stored.publicKey, "base64url"),
          counter: stored.counter,
          transports: stored.transports,
        },
        requireUserVerification: true,
      });
    } catch {
      return c.json({ error: "passkey_failed" }, 401);
    }
    if (!verification.verified) return c.json({ error: "passkey_failed" }, 401);

    const authenticationInfo = verification.authenticationInfo;
    await db
      .update(passkeyCredentials)
      .set({
        counter: authenticationInfo.newCounter,
        lastUsedAt: new Date(),
        backedUp: authenticationInfo.credentialBackedUp,
        deviceType: authenticationInfo.credentialDeviceType,
      })
      .where(eq(passkeyCredentials.id, stored.id));

    const authRequest = await authorizeLogin(request.id, bridgeToken, user);
    await oauth.attachUser(authRequest.id, user.id, new Date());
    const sessionToken = await sessions.create(user.id, ["passkey"]);
    setCookie(c, SSO_COOKIE, sessionToken, ssoCookieOptions(config));
    deleteCookie(c, WEBAUTHN_COOKIE, webauthnCookieDeleteOptions(config, "/oauth"));
    return c.json({ ok: true });
  });

  app.post("/oauth/recovery/login", requireFeature(recoveryCodesEnabled), sameOrigin, async (c) => {
    const parsed = recoveryLoginSchema.safeParse(await parseJsonBody(c));
    if (!parsed.success) return c.json({ error: "invalid_request" }, 400);
    const bridgeToken = getCookie(c, BRIDGE_COOKIE);
    if (!bridgeToken) return c.json({ error: "invalid_request" }, 400);
    const request = await oauth.getAuthorization(bridgeToken);
    const normalized = normalizeRecoveryCode(parsed.data.code);
    if (!normalized) return c.json({ error: "recovery_failed" }, 401);

    const [code] = await db
      .select()
      .from(recoveryCodes)
      .where(
        and(
          eq(recoveryCodes.codeHash, hashRecoveryCode(normalized)),
          isNull(recoveryCodes.usedAt),
          isNull(recoveryCodes.revokedAt),
        ),
      )
      .limit(1);
    if (!code) return c.json({ error: "recovery_failed" }, 401);
    const [used] = await db
      .update(recoveryCodes)
      .set({ usedAt: new Date() })
      .where(and(eq(recoveryCodes.id, code.id), isNull(recoveryCodes.usedAt)))
      .returning();
    if (!used) return c.json({ error: "recovery_failed" }, 401);

    const user = await identity.findUser(used.userId);
    if (!user || user.disabled) return c.json({ error: "recovery_failed" }, 401);
    const authRequest = await authorizeLogin(request.id, bridgeToken, user);
    await oauth.attachUser(authRequest.id, user.id, new Date());
    const sessionToken = await sessions.create(user.id, ["recovery"]);
    setCookie(c, SSO_COOKIE, sessionToken, ssoCookieOptions(config));
    return c.json({ ok: true, requiresPasskeyEnrollment: true });
  });

  app.post("/oauth/preprovision/options", requireFeature(preprovisioningEnabled), async (c) => {
    const parsed = preprovisionTokenSchema.safeParse(await parseJsonBody(c));
    if (!parsed.success) return c.json({ error: "invalid_token" }, 400);
    const tokenHash = hashToken(parsed.data.token);
    const [enrollment] = await db.select().from(preprovisionedEnrollments).where(and(
      eq(preprovisionedEnrollments.tokenHash, tokenHash),
      isNull(preprovisionedEnrollments.consumedAt),
      gt(preprovisionedEnrollments.expiresAt, new Date()),
    )).limit(1);
    if (!enrollment) return c.json({ error: "invalid_token" }, 400);
    const user = await identity.findUser(enrollment.userId);
    if (!user || user.disabled) return c.json({ error: "invalid_token" }, 400);
    const options = await generateRegistrationOptions({
      rpName: "Basis Auth",
      rpID,
      userName: user.email,
      userID: new TextEncoder().encode(user.id),
      authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
      attestationType: "none",
      timeout: 60000,
    });
    await db.insert(webauthnChallenges).values({
      id: crypto.randomUUID(),
      challenge: options.challenge,
      purpose: "preprovision",
      userId: user.id,
      bindingHash: tokenHash,
      expiresAt: new Date(Date.now() + CHALLENGE_TTL_MS),
    });
    return c.json(options);
  });

  app.post("/oauth/preprovision/enroll", requireFeature(preprovisioningEnabled), async (c) => {
    const parsed = preprovisionEnrollSchema.safeParse(await parseJsonBody(c));
    if (!parsed.success) return c.json({ error: "invalid_request" }, 400);
    const tokenHash = hashToken(parsed.data.token);
    const [enrollment] = await db.select().from(preprovisionedEnrollments).where(and(
      eq(preprovisionedEnrollments.tokenHash, tokenHash),
      isNull(preprovisionedEnrollments.consumedAt),
      gt(preprovisionedEnrollments.expiresAt, new Date()),
    )).limit(1);
    if (!enrollment) return c.json({ error: "invalid_token" }, 400);
    const challenge = await consumeChallenge({
      bindingHash: tokenHash,
      purpose: "preprovision",
      userId: enrollment.userId,
    });
    if (!challenge) return c.json({ error: "invalid_token" }, 400);
    let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
    try {
      verification = await verifyRegistrationResponse({
        response: parsed.data.response as RegistrationResponseJSON,
        expectedChallenge: challenge.challenge,
        expectedOrigin,
        expectedRPID: rpID,
        requireUserVerification: true,
      });
    } catch {
      return c.json({ error: "registration_failed" }, 400);
    }
    if (!verification.verified || !verification.registrationInfo) {
      return c.json({ error: "registration_failed" }, 400);
    }
    const [consumedEnrollment] = await db.update(preprovisionedEnrollments)
      .set({ consumedAt: new Date() })
      .where(and(
        eq(preprovisionedEnrollments.id, enrollment.id),
        isNull(preprovisionedEnrollments.consumedAt),
        gt(preprovisionedEnrollments.expiresAt, new Date()),
      )).returning();
    if (!consumedEnrollment) return c.json({ error: "invalid_token" }, 400);
    const info = verification.registrationInfo;
    try {
      await db.insert(passkeyCredentials).values({
        id: crypto.randomUUID(),
        userId: enrollment.userId,
        credentialId: info.credential.id,
        publicKey: Buffer.from(info.credential.publicKey).toString("base64url"),
        counter: info.credential.counter,
        transports: info.credential.transports ?? [],
        deviceType: info.credentialDeviceType,
        backedUp: info.credentialBackedUp,
        nickname: sanitizeNickname(parsed.data.nickname),
      });
    } catch (error) {
      if (isUniqueViolation(error)) return c.json({ error: "credential_exists" }, 409);
      throw error;
    }
    return c.json({ ok: true });
  });

  app.onError((error, c) => {
    if (error instanceof OAuthError) {
      return c.json(error.toJSON(), error.status as 400);
    }
    return c.json(
      { error: "server_error", error_description: "The request could not be completed" },
      500,
    );
  });

  return app;
}
