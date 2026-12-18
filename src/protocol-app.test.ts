import { describe, expect, it, vi } from "vitest";
import { createApp } from "./app.js";
import { loadConfig, type AppConfig } from "./config.js";
import type { IdentityService } from "./identity.js";
import type { KeyService } from "./oauth/keys.js";
import type { OAuthService } from "./oauth/service.js";
import type { SessionService } from "./oauth/sessions.js";
import type { MicrosoftService } from "./microsoft.js";

const strongKeyA = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
const strongKeyB = "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2";

function productionEnv(overrides: Record<string, string> = {}) {
  return {
    NODE_ENV: "production",
    DATABASE_URL: "postgresql://user:pass@db.example.test:5432/auth?sslmode=require",
    MANAGEMENT_PORTAL_CLIENT_ID: "portal",
    MANAGEMENT_PORTAL_AUDIENCE: "devconnect://portal",
    OIDC_ISSUER: "https://auth.example.test",
    OIDC_COOKIE_KEYS: `${strongKeyA},${strongKeyB}`,
    OIDC_JWKS_JSON: JSON.stringify({ keys: [{ kty: "RSA", kid: "test" }] }),
    OIDC_RESOURCES_JSON: JSON.stringify([{ audience: "urn:test:api", scopes: ["records.read"] }]),
    OIDC_CLIENTS_JSON: JSON.stringify([{
      clientId: "client",
      clientSecret: "a-strong-random-client-secret-value",
      redirectUris: ["https://client.example.test/callback"],
      scopes: ["records.read"],
      resources: ["urn:test:api"],
    }]),
    MICROSOFT_ISSUER: "https://login.microsoftonline.com/common/v2.0",
    MICROSOFT_CLIENT_ID: "ms-client",
    MICROSOFT_CLIENT_SECRET: "ms-secret",
    ...overrides,
  };
}

describe("production configuration validation", () => {
  it("accepts a strong production configuration and defaults all feature flags off", async () => {
    const config = await loadConfig(productionEnv());
    expect(config.features).toEqual({
      passkeys: false,
      recoveryCodes: false,
      preprovisioning: false,
      accountCenter: false,
      stepUp: false,
      federation: false,
      dpop: false,
      par: false,
      jar: false,
      clientAssertions: false,
      introspection: false,
    });
    expect(config.sessionIdleTimeoutMs).toBe(12 * 60 * 60 * 1000);
    expect(config.trustedProxyCidrs).toEqual(["127.0.0.1/8", "::1/128"]);
  });

  it("rejects insecure issuers, duplicate cookie keys, weak secrets, and weak entropy", async () => {
    await expect(loadConfig(productionEnv({ OIDC_ISSUER: "http://auth.example.test" })))
      .rejects.toThrow("HTTPS");
    await expect(loadConfig(productionEnv({
      OIDC_COOKIE_KEYS: `${strongKeyA},${strongKeyA}`,
    }))).rejects.toThrow("duplicates");
    await expect(loadConfig(productionEnv({
      OIDC_COOKIE_KEYS: `${"a".repeat(32)},${"b".repeat(32)}`,
    }))).rejects.toThrow("character diversity");
    const weakClients = JSON.parse(productionEnv().OIDC_CLIENTS_JSON);
    weakClients[0].clientSecret = "1234567890123456";
    await expect(loadConfig(productionEnv({ OIDC_CLIENTS_JSON: JSON.stringify(weakClients) })))
      .rejects.toThrow("placeholder");
    await expect(loadConfig(productionEnv({ MICROSOFT_ISSUER: "http://login.example.test" })))
      .rejects.toThrow("MICROSOFT_ISSUER must use HTTPS");
    await expect(loadConfig(productionEnv({
      DATABASE_URL: "postgresql://user:pass@db.example.test:5432/auth",
    }))).rejects.toThrow("DATABASE_URL must enable TLS");
  });

  it("validates optional federation provider configuration", async () => {
    const provider = {
      id: "backup-idp",
      name: "Backup IdP",
      issuer: "https://idp.example.test",
      clientId: "client",
      clientSecret: "a-strong-federation-secret-value",
      scopes: "openid profile email",
      autoProvision: true,
    };
    const configured = await loadConfig(productionEnv({
      FEDERATION_PROVIDERS_JSON: JSON.stringify([provider]),
    }));
    expect(configured.federationProviders).toEqual([provider]);
    await expect(loadConfig(productionEnv({
      FEDERATION_PROVIDERS_JSON: JSON.stringify([{ ...provider, issuer: "http://idp.example.test" }]),
    }))).rejects.toThrow("HTTPS issuer");
    await expect(loadConfig(productionEnv({
      FEDERATION_PROVIDERS_JSON: JSON.stringify([provider, provider]),
    }))).rejects.toThrow("unique provider IDs");
    await expect(loadConfig(productionEnv({
      FEDERATION_PROVIDERS_JSON: JSON.stringify([{ ...provider, scopes: "profile email" }]),
    }))).rejects.toThrow("openid scope");
  });

  it("parses opt-in feature flags and proxy allowlists", async () => {
    const config = await loadConfig(productionEnv({
      FEATURE_PASSKEYS: "true",
      FEATURE_RECOVERY_CODES: "1",
      FEATURE_PAR: "yes",
      TRUSTED_PROXY_CIDRS: "127.0.0.1/8, 10.0.0.0/8",
      OUTBOUND_PRIVATE_ALLOWLIST: "localhost, 10.0.0.0/8",
    }));
    expect(config.features.passkeys).toBe(true);
    expect(config.features.recoveryCodes).toBe(true);
    expect(config.features.par).toBe(true);
    expect(config.features.dpop).toBe(false);
    expect(config.trustedProxyCidrs).toEqual(["127.0.0.1/8", "10.0.0.0/8"]);
    expect(config.outboundPrivateAllowlist).toBe("localhost, 10.0.0.0/8");
  });
});

function protocolApp(features: Partial<AppConfig["features"]>, oauthOverrides: Partial<OAuthService> = {}) {
  const config = {
    environment: "test",
    issuer: "https://auth.example.test",
    cookieKeys: [strongKeyA],
    microsoft: undefined,
    features: {
      passkeys: false,
      recoveryCodes: false,
      preprovisioning: false,
      accountCenter: false,
      stepUp: false,
      federation: false,
      dpop: false,
      par: false,
      jar: false,
      clientAssertions: false,
      introspection: false,
      ...features,
    },
  } as AppConfig;
  const oauth = oauthOverrides as OAuthService;
  const app = createApp(
    config,
    oauth,
    { publicJwks: { keys: [] } } as unknown as KeyService,
    {} as SessionService,
    {} as IdentityService,
    {} as MicrosoftService,
  );
  return { app, oauth };
}

describe("OAuth protocol extension endpoints", () => {
  it("does not expose PAR or introspection while disabled", async () => {
    const { app } = protocolApp({});
    expect((await app.request("/oauth/par", { method: "POST" })).status).toBe(404);
    expect((await app.request("/oauth/introspect", { method: "POST" })).status).toBe(404);
  });

  it("pushes authorization requests only after client authentication", async () => {
    const authenticateClientRequest = vi.fn().mockResolvedValue({ clientId: "client" });
    const pushAuthorizationRequest = vi.fn().mockResolvedValue({
      requestUri: "urn:ietf:params:oauth:request_uri:abc",
      expiresIn: 90,
    });
    const { app } = protocolApp({ par: true }, { authenticateClientRequest, pushAuthorizationRequest });
    const response = await app.request("/oauth/par", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: "client",
        client_secret: "secret",
        response_type: "code",
        redirect_uri: "https://client.example.test/callback",
        scope: "openid",
        state: "state",
        nonce: "nonce",
        code_challenge: "a".repeat(43),
        code_challenge_method: "S256",
      }),
    });
    expect(response.status).toBe(201);
    expect(await response.json()).toEqual({
      request_uri: "urn:ietf:params:oauth:request_uri:abc",
      expires_in: 90,
    });
    expect(authenticateClientRequest).toHaveBeenCalledWith(expect.objectContaining({
      clientId: "client",
      endpointPath: "/oauth/par",
    }));
    expect(pushAuthorizationRequest).toHaveBeenCalledWith("client", expect.objectContaining({
      client_id: "client",
      response_type: "code",
      redirect_uri: "https://client.example.test/callback",
    }));
  });

  it("requires and verifies a DPoP proof on token requests when enabled", async () => {
    const verifyDpop = vi.fn().mockResolvedValue("jkt-value");
    const exchangeClientCredentials = vi.fn().mockResolvedValue({ access_token: "token", token_type: "DPoP" });
    const { app } = protocolApp({ dpop: true }, { verifyDpop, exchangeClientCredentials });
    const response = await app.request("/oauth/token", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        DPoP: "proof-jwt",
      },
      body: "grant_type=client_credentials&client_id=client&client_secret=secret",
    });
    expect(response.status).toBe(200);
    expect(verifyDpop).toHaveBeenCalledWith({
      proof: "proof-jwt",
      method: "POST",
      url: "https://auth.example.test/oauth/token",
    });
    expect(exchangeClientCredentials).toHaveBeenCalledWith(expect.objectContaining({
      dpopJkt: "jkt-value",
    }));
  });

  it("introspects tokens for the authenticated client only", async () => {
    const authenticateClientRequest = vi.fn().mockResolvedValue({ clientId: "client" });
    const introspectToken = vi.fn().mockResolvedValue({ active: true, sub: "user" });
    const { app } = protocolApp({ introspection: true }, { authenticateClientRequest, introspectToken });
    const response = await app.request("/oauth/introspect", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "client_id=client&client_secret=secret&token=abc",
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ active: true, sub: "user" });
    expect(introspectToken).toHaveBeenCalledWith("abc", "client");
    expect(response.headers.get("cache-control")).toBe("no-store");
  });

  it("rejects oversized OAuth request bodies", async () => {
    const { app } = protocolApp({});
    const response = await app.request("/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "a".repeat(70 * 1024),
    });
    expect(response.status).toBe(413);
  });

  it("validates post_logout_redirect_uri before destroying the SSO session", async () => {
    const destroy = vi.fn();
    const config = {
      environment: "test",
      issuer: "https://auth.example.test",
      cookieKeys: [strongKeyA],
      features: {},
    } as unknown as AppConfig;
    const app = createApp(
      config,
      {} as OAuthService,
      { publicJwks: { keys: [] }, verifyIdTokenHint: vi.fn().mockResolvedValue({ aud: "client" }) } as unknown as KeyService,
      { find: vi.fn(), destroy } as unknown as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );
    const response = await app.request(
      "/oauth/logout?post_logout_redirect_uri=https%3A%2F%2Fevil.example%2F&id_token_hint=hint",
    );
    expect(response.status).toBe(400);
    expect(destroy).not.toHaveBeenCalled();
  });
});
