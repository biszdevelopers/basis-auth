import { createHmac } from "node:crypto";
import { APIError as SchemaAPIError } from "@basis/schema/api";
import { describe, expect, it, vi } from "vitest";
import { createApp } from "./app.js";
import type { AppConfig } from "./config.js";
import type { IdentityService } from "./identity.js";
import type { MicrosoftService } from "./microsoft.js";
import type { KeyService } from "./oauth/keys.js";
import type { OAuthService } from "./oauth/service.js";
import type { SessionService } from "./oauth/sessions.js";
import { OAuthError } from "./oauth/errors.js";

const config = {
  environment: "test",
  issuer: "https://auth.example.test",
  cookieKeys: ["a".repeat(32)],
  microsoft: undefined,
} as AppConfig;

const app = createApp(
  config,
  {} as OAuthService,
  { publicJwks: { keys: [{ kty: "RSA", kid: "test" }] } } as KeyService,
  {} as SessionService,
  {} as IdentityService,
  {} as MicrosoftService,
);

describe("health identity", () => {
  it("reports only a minimal public health response", async () => {
    const healthApp = createApp(
      {
        ...config,
        environment: "test",
        databaseUrl: "postgresql://basis_user:super-secret@db.example.test:6543/basis_auth",
      } as AppConfig,
      {} as OAuthService,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {} as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await healthApp.request("/health");
    const body = await response.json();

    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(body).toEqual({ status: "ok" });
    expect(response.headers.get("content-security-policy")).toContain("default-src 'self'");
  });
});

describe("protocol metadata", () => {
  it("publishes the configured /oauth endpoints", async () => {
    const response = await app.request("/.well-known/openid-configuration");
    expect(response.status).toBe(200);
    const metadata = await response.json();
    expect(metadata).toMatchObject({
      issuer: "https://auth.example.test",
      authorization_endpoint: "https://auth.example.test/oauth/authorize",
      token_endpoint: "https://auth.example.test/oauth/token",
      userinfo_endpoint: "https://auth.example.test/oauth/userinfo",
      jwks_uri: "https://auth.example.test/oauth/jwks",
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
      code_challenge_methods_supported: ["S256"],
    });
  });

  it("publishes only public JWK material", async () => {
    const response = await app.request("/oauth/jwks");
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ keys: [{ kty: "RSA", kid: "test" }] });
    expect(response.headers.get("cache-control")).toContain("max-age=300");
  });
});

it("returns the same UserInfo error for missing and rejected access tokens", async () => {
  const userInfo = vi.fn().mockRejectedValue(new OAuthError("invalid_token", "Access token has been revoked", 401));
  const userInfoApp = createApp(
    config,
    { userInfo } as unknown as OAuthService,
    {} as KeyService,
    {} as SessionService,
    {} as IdentityService,
    {} as MicrosoftService,
  );
  const missing = await userInfoApp.request("/oauth/userinfo");
  const rejected = await userInfoApp.request("/oauth/userinfo", { headers: { authorization: "Bearer rejected" } });
  expect([missing.status, rejected.status]).toEqual([401, 401]);
  expect(missing.headers.get("www-authenticate")).toBe('Bearer error="invalid_token"');
  expect(rejected.headers.get("www-authenticate")).toBe(missing.headers.get("www-authenticate"));
  const body = await missing.json();
  expect(body).toMatchObject({ error: "invalid_token", error_description: "Invalid access token" });
  expect(await rejected.json()).toEqual(body);
});

describe("root placeholder", () => {
  it("renders the shared Barry error page", async () => {
    const response = await app.request("/");

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/html");
    expect(await response.text()).toContain('go back home</a></h1>');
  });

  it("offers the self-test flow only in development", async () => {
    const devConfig = {
      ...config,
      environment: "development",
      issuer: "http://localhost:3000",
    } as AppConfig;
    const accessToken = [
      Buffer.from(JSON.stringify({ alg: "RS256", typ: "at+jwt" })).toString("base64url"),
      Buffer.from(JSON.stringify({ sub: "demo-user", aud: "http://localhost:3000/dev/demo", gty: "authorization_code" })).toString("base64url"),
      "access-signature",
    ].join(".");
    const exchangeAuthorizationCode = vi.fn().mockResolvedValue({
      access_token: accessToken,
      id_token: [
        Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url"),
        Buffer.from(JSON.stringify({ sub: "demo-user", aud: "basis-auth-dev-demo" })).toString("base64url"),
        "signature",
      ].join("."),
    });
    const devApp = createApp(
      devConfig,
      { exchangeAuthorizationCode } as unknown as OAuthService,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {} as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const rootResponse = await devApp.request("/");
    expect(await rootResponse.text()).toContain('href="/dev/demo"');

    const startResponse = await devApp.request("/dev/demo");
    expect(startResponse.status).toBe(302);
    const authorizationUrl = new URL(startResponse.headers.get("location")!);
    expect(authorizationUrl.pathname).toBe("/oauth/authorize");
    expect(authorizationUrl.searchParams.get("client_id")).toBe("basis-auth-dev-demo");
    expect(authorizationUrl.searchParams.get("redirect_uri")).toBe("http://localhost:3000/dev/demo/callback");
    expect(authorizationUrl.searchParams.get("code_challenge_method")).toBe("S256");

    const cookie = startResponse.headers.get("set-cookie")!.split(";", 1)[0]!;
    const callbackResponse = await devApp.request(
      `/dev/demo/callback?code=demo-code&state=${authorizationUrl.searchParams.get("state")}`,
      { headers: { Cookie: cookie } },
    );
    expect(callbackResponse.status).toBe(200);
    const callbackHtml = await callbackResponse.text();
    expect(callbackHtml).toContain("OIDC demo succeeded");
    expect(callbackHtml).toContain('&quot;sub&quot;: &quot;demo-user&quot;');
    expect(callbackHtml).toContain("Decoded access token");
    expect(callbackHtml).toContain('&quot;aud&quot;: &quot;http://localhost:3000/dev/demo&quot;');
    expect(callbackHtml).toContain("Raw access token");
    expect(callbackHtml).toContain(accessToken);
    expect(exchangeAuthorizationCode).toHaveBeenCalledWith(expect.objectContaining({
      code: "demo-code",
      clientId: "basis-auth-dev-demo",
      redirectUri: "http://localhost:3000/dev/demo/callback",
      codeVerifier: expect.any(String),
    }));
  });
});

describe("OAuth errors", () => {
  it("uses the standardized Basis API error without changing its payload", () => {
    const error = new OAuthError("invalid_request", "Request is invalid", 400, 14000);

    expect(error).toBeInstanceOf(SchemaAPIError);
    expect(error.toJSON()).toEqual({
      status: 400,
      code: 14000,
      error: "invalid_request",
      error_description: "Request is invalid",
    });
  });

  it("returns the specific token error without an ambiguous bearer challenge", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const oauth = {
      exchangeAuthorizationCode: vi
        .fn()
        .mockRejectedValue(new OAuthError("invalid_client", "Client authentication failed", 401, 14004)),
    } as unknown as OAuthService;
    const tokenApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {} as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await tokenApp.request("/oauth/token", {
      method: "POST",
      headers: {
        Authorization: `Basic ${Buffer.from("client-id:client-secret").toString("base64")}`,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: "grant_type=authorization_code&code=authorization-code",
    });

    expect(response.status).toBe(401);
    expect(response.headers.get("www-authenticate")).toBeNull();
    expect(await response.json()).toEqual({
      status: 401,
      error: "invalid_client",
      code: 14004,
      error_description: "Client authentication failed",
    });
    log.mockRestore();
  });
});

describe("client credentials grant", () => {
  it.each([
    [
      "application/x-www-form-urlencoded",
      "grant_type=client_credentials&client_id=application-id&client_secret=application-secret&scope=projects.read&resource=urn%3Abasis%3Aapi%3Aprojects",
    ],
    [
      "application/json",
      JSON.stringify({
        grant_type: "client_credentials",
        client_id: "application-id",
        client_secret: "application-secret",
        scope: "projects.read",
        resource: "urn:basis:api:projects",
      }),
    ],
  ])("accepts %s token requests using standard OAuth fields", async (contentType, body) => {
    const exchangeClientCredentials = vi.fn().mockResolvedValue({
      access_token: "application-access-token",
      token_type: "Bearer",
      expires_in: 600,
      scope: "projects.read",
    });
    const tokenApp = createApp(
      config,
      { exchangeClientCredentials } as unknown as OAuthService,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {} as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await tokenApp.request("/oauth/token", {
      method: "POST",
      headers: {
        "Content-Type": contentType,
      },
      body,
    });

    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ access_token: "application-access-token" });
    expect(exchangeClientCredentials).toHaveBeenCalledWith({
      clientId: "application-id",
      clientSecret: "application-secret",
      scope: "projects.read",
      resource: "urn:basis:api:projects",
    });
  });
});

describe("unexpected backend failures", () => {
  const brokenKeys = {} as KeyService;
  Object.defineProperty(brokenKeys, "publicJwks", {
    get() {
      throw new Error("test failure");
    },
  });
  const brokenApp = createApp(
    config,
    {} as OAuthService,
    brokenKeys,
    {} as SessionService,
    {} as IdentityService,
    {} as MicrosoftService,
  );

  it("renders a safe HTML error page for browser navigations", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const response = await brokenApp.request("/oauth/jwks", { headers: { Accept: "text/html" } });
    expect(response.status).toBe(500);
    expect(response.headers.get("content-type")).toContain("text/html");
    const html = await response.text();
    expect(html).toContain('go back home</a></h1>');
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("server_error");
    expect(html).not.toContain("test failure");
    log.mockRestore();
  });

  it("keeps API failures as OAuth-style JSON", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const response = await brokenApp.request("/oauth/jwks", { headers: { Accept: "application/json" } });
    expect(response.status).toBe(500);
    expect(await response.json()).toEqual({
      error: "server_error",
      error_description: "The request could not be completed",
    });
    log.mockRestore();
  });
});

describe("SSO account API", () => {
  const user = {
    id: "d2c3f635-527c-4c0a-bc1c-15d6af3f0946",
    provider: "basischina-microsoft",
    displayName: "Example User",
    email: "user@example.test",
    picture: Buffer.from([137, 80, 78, 71]),
    pictureContentType: "image/png",
  };
  const loginExpiresAt = new Date("2030-01-01T00:00:00.000Z");
  const accountApp = createApp(
    config,
    {} as OAuthService,
    { publicJwks: { keys: [] } } as unknown as KeyService,
    { find: vi.fn((token?: string) => (token ? { userId: user.id, expiresAt: loginExpiresAt } : undefined)) } as unknown as SessionService,
    { findUser: vi.fn((userId: string) => userId === user.id ? user : undefined) } as unknown as IdentityService,
    {} as MicrosoftService,
  );

  it("returns basic account data without embedding the profile picture", async () => {
    const response = await accountApp.request("/api/me", {
      headers: { Cookie: "basis_sso=session-token" },
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      id: user.id,
      provider: user.provider,
      name: user.displayName,
      email: user.email,
      loginExpiresAt: loginExpiresAt.toISOString(),
      picture: `/api/picture/${user.id}`,
    });
  });

  it("publicly streams a stored profile picture with a sandboxed CSP", async () => {
    const response = await accountApp.request(`/api/picture/${user.id}`);
    expect(response.status).toBe(200);
    expect(response.headers.get("cross-origin-resource-policy")).toBe("same-site");
    expect(response.headers.get("content-type")).toContain("image/png");
    expect(response.headers.get("content-security-policy")).toBe("default-src 'none'; sandbox");
    expect(Buffer.from(await response.arrayBuffer())).toEqual(user.picture);
  });

  it("returns not found when a public profile picture does not exist", async () => {
    const response = await accountApp.request("/api/picture/00000000-0000-4000-8000-000000000000");
    expect(response.status).toBe(404);
    expect(await response.json()).toEqual({ error: "not_found" });
  });

  it("rate limits public picture requests", async () => {
    let limited = false;
    for (let index = 0; index < 130; index += 1) {
      const response = await accountApp.request(`/api/picture/${user.id}`);
      if (response.status === 429) {
        limited = true;
        break;
      }
    }
    expect(limited).toBe(true);
  });
});

describe("discovery caching", () => {
  it("caches the OpenID configuration", async () => {
    const response = await app.request("/.well-known/openid-configuration");
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toContain("max-age=300");
  });
});

describe("public client information", () => {
  it("returns only the public client fields", async () => {
    const owners = [{
      id: "owner-id",
      name: "Owner Name",
      email: "owner@example.test",
      picture: "/api/picture/owner-id",
    }];
    const oauth = {
      getClientInformation: vi.fn().mockResolvedValue({ id: "client-id", name: "Example app", owners }),
    } as unknown as OAuthService;
    const clientApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {} as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await clientApp.request("/oauth/clients/client-id");

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ id: "client-id", name: "Example app", owners });
    expect(oauth.getClientInformation).toHaveBeenCalledWith("client-id");
  });

  it("returns not found for an unknown client", async () => {
    const clientApp = createApp(
      config,
      {
        getClientInformation: vi.fn().mockRejectedValue(
          new OAuthError("invalid_request", "Client not found", 404, 14001),
        ),
      } as unknown as OAuthService,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {} as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await clientApp.request("/oauth/clients/missing");

    expect(response.status).toBe(404);
    expect(await response.json()).toMatchObject({ error: "invalid_request" });
  });
});

describe("CORS", () => {
  const ORIGIN = "https://app.example.test";
  const previous = process.env.CORS_ALLOWED_ORIGINS;
  process.env.CORS_ALLOWED_ORIGINS = ORIGIN;
  const corsApp = createApp(
    config,
    {} as OAuthService,
    { publicJwks: { keys: [] } } as unknown as KeyService,
    {} as SessionService,
    {} as IdentityService,
    {} as MicrosoftService,
  );
  process.env.CORS_ALLOWED_ORIGINS = previous;

  it("echoes an allowed origin on CORS-enabled routes", async () => {
    const response = await corsApp.request("/oauth/userinfo", {
      headers: { Origin: ORIGIN },
    });
    expect(response.headers.get("access-control-allow-origin")).toBe(ORIGIN);
  });

  it("omits CORS headers for a disallowed origin", async () => {
    const response = await corsApp.request("/oauth/userinfo", {
      headers: { Origin: "https://evil.example.test" },
    });
    expect(response.headers.get("access-control-allow-origin")).toBeNull();
  });
});

describe("rate limiting", () => {
  it("rejects the token endpoint after the burst budget is exhausted", async () => {
    const oauth = {
      exchangeAuthorizationCode: vi.fn().mockResolvedValue({ access_token: "t" }),
    } as unknown as OAuthService;
    const limitedApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {} as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );
    let sawLimit = false;
    for (let i = 0; i < 200; i += 1) {
      const response = await limitedApp.request("/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: "grant_type=authorization_code",
      });
      if (response.status === 429) {
        sawLimit = true;
        break;
      }
    }
    expect(sawLimit).toBe(true);
  });
});

describe("authorization interactions", () => {
  const csrfToken = (uid: string) =>
    createHmac("sha256", config.cookieKeys[0]!).update(`interaction:${uid}`).digest("base64url");

  it("clears the SSO session and returns the interaction to login", async () => {
    const request = { id: "request-id" };
    const oauth = {
      getAuthorization: vi.fn().mockResolvedValue(request),
      clearInteractionUser: vi.fn().mockResolvedValue(undefined),
    } as unknown as OAuthService;
    const sessions = { destroy: vi.fn().mockResolvedValue(undefined) } as unknown as SessionService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      sessions,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await authorizationApp.request("/oauth/logout", {
      method: "POST",
      headers: {
        Origin: "https://auth.example.test",
        Accept: "application/json",
        Cookie: "basis_sso=session-token; basis_bridge_id=interaction-token",
      },
    });

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({});
    expect(sessions.destroy).toHaveBeenCalledWith("session-token");
    expect(oauth.clearInteractionUser).toHaveBeenCalledWith("request-id");
    expect(response.headers.getSetCookie().join("\n")).toContain("basis_sso=");
  });

  it("does not destroy the session for a cross-site logout without a matching hint", async () => {
    const destroy = vi.fn();
    const logoutApp = createApp(
      config,
      {} as OAuthService,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      { find: vi.fn(), destroy } as unknown as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );
    const response = await logoutApp.request("/oauth/logout", {
      headers: { "Sec-Fetch-Site": "cross-site" },
    });
    expect(response.status).toBe(400);
    expect(destroy).not.toHaveBeenCalled();
  });

  it("rejects a POST logout with missing browser-origin signals", async () => {
    const destroy = vi.fn();
    const logoutApp = createApp(
      config,
      {} as OAuthService,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      { find: vi.fn(), destroy } as unknown as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );
    const response = await logoutApp.request("/oauth/logout", { method: "POST" });
    expect(response.status).toBe(403);
    expect(destroy).not.toHaveBeenCalled();
  });

  it("auto-redirects silent prompt=none authorizations without an interaction cookie", async () => {
    const startAuthorization = vi.fn().mockResolvedValue({
      id: "request-id",
      interactionToken: "interaction-token",
      autoRedirect: "https://client.example.test/callback?code=code&state=state",
    });
    const silentApp = createApp(
      config,
      { startAuthorization } as unknown as OAuthService,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      { find: vi.fn().mockResolvedValue(undefined) } as unknown as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );
    const response = await silentApp.request("/oauth/authorize?client_id=client&prompt=none");
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe("https://client.example.test/callback?code=code&state=state");
    expect(response.headers.getSetCookie().join("\n")).not.toContain("basis_bridge_id=");
  });

  it("redirects browser logout requests to the original authorization URL", async () => {
    const request = { id: "request-id", initialUri: "/oauth/authorize?client_id=client&state=state" };
    const oauth = {
      getAuthorization: vi.fn().mockResolvedValue(request),
      clearInteractionUser: vi.fn().mockResolvedValue(undefined),
    } as unknown as OAuthService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      { destroy: vi.fn().mockResolvedValue(undefined) } as unknown as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await authorizationApp.request("/oauth/logout", {
      headers: { Cookie: "basis_bridge_id=interaction-token" },
    });

    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe(request.initialUri);
  });

  it("completes authorization when the user allows consent", async () => {
    const request = { id: "request-id" };
    const oauth = {
      interaction: vi.fn().mockResolvedValue({ request }),
      grantConsent: vi.fn().mockResolvedValue(undefined),
      completeAuthorization: vi.fn().mockResolvedValue("https://client.example.test/callback?code=code"),
    } as unknown as OAuthService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {} as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await authorizationApp.request("/oauth/interaction/request-id/consent", {
      method: "POST",
      headers: {
        Cookie: "basis_bridge_id=valid-interaction",
        "Content-Type": "application/json",
        "x-csrf-token": csrfToken("request-id"),
      },
      body: JSON.stringify({ action: "allow" }),
    });

    expect(await response.json()).toEqual({ redirectTo: "https://client.example.test/callback?code=code" });
    expect(oauth.grantConsent).toHaveBeenCalledWith(request);
  });

  it("returns the OAuth denial redirect when the user denies consent", async () => {
    const request = { id: "request-id" };
    const oauth = {
      interaction: vi.fn().mockResolvedValue({ request }),
      denyAuthorization: vi.fn().mockResolvedValue("https://client.example.test/callback?error=access_denied"),
    } as unknown as OAuthService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {} as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await authorizationApp.request("/oauth/interaction/request-id/consent", {
      method: "POST",
      headers: {
        Cookie: "basis_bridge_id=valid-interaction",
        "Content-Type": "application/json",
        "x-csrf-token": csrfToken("request-id"),
      },
      body: JSON.stringify({ action: "deny" }),
    });

    expect(await response.json()).toEqual({ redirectTo: "https://client.example.test/callback?error=access_denied" });
    expect(oauth.denyAuthorization).toHaveBeenCalledWith(request);
  });

  it("returns the Microsoft redirect URL to frontend requests", async () => {
    const linkedOrganizations = [
      { id: "organization-record-id", organizationId: "cbc6e1e2-a6bb-4002-bbdc-6da892a051a7" },
    ];
    const oauth = {
      interaction: vi.fn().mockResolvedValue({
        request: { id: "request-id" },
        client: { organizations: linkedOrganizations },
      }),
    } as unknown as OAuthService;
    const microsoft = {
      begin: vi.fn().mockResolvedValue(new URL("https://login.microsoftonline.com/authorize")),
    } as unknown as MicrosoftService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {} as SessionService,
      {} as IdentityService,
      microsoft,
    );

    const response = await authorizationApp.request("/oauth/upstream/microsoft?uid=request-id", {
      headers: { Accept: "application/json", Cookie: "basis_bridge_id=valid-interaction" },
    });

    expect(await response.json()).toEqual({ redirectTo: "https://login.microsoftonline.com/authorize" });
    expect(microsoft.begin).toHaveBeenCalledWith("request-id", linkedOrganizations);
  });

  it("sends upstream Microsoft failures back to the stored authorization URL", async () => {
    const oauth = {
      interaction: vi.fn().mockRejectedValue(new OAuthError("invalid_request", "Interaction is invalid", 400)),
      getAuthorization: vi.fn().mockResolvedValue({ initialUri: "/oauth/authorize?client_id=client" }),
    } as unknown as OAuthService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {} as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await authorizationApp.request("/oauth/upstream/microsoft?uid=request-id", {
      headers: { Accept: "application/json", Cookie: "basis_bridge_id=valid-interaction" },
    });

    expect(await response.json()).toEqual({ redirectTo: "/oauth/authorize?client_id=client" });
    expect(response.headers.get("set-cookie")).toContain("basis_bridge_error=");
  });

  it("identifies authenticated interactions as consent pages", async () => {
    const oauth = {
      getAuthorization: vi.fn().mockResolvedValue({
        id: "request-id",
        userId: "user-id",
        clientId: "client-id",
        scopes: ["openid"],
        resource: "resource-id",
      }),
    } as unknown as OAuthService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {} as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await authorizationApp.request("/oauth/interaction", {
      headers: { Cookie: "basis_bridge_id=valid-interaction" },
    });

    const body = await response.json();
    expect(body).toMatchObject({
      prompt: "consent",
      clientId: "client-id",
    });
    expect(body).not.toHaveProperty("client");
    expect(body).not.toHaveProperty("organizations");
  });

  it("reuses a valid interaction cookie", async () => {
    const oauth = {
      getAuthorization: vi.fn().mockResolvedValue({ id: "request-id", initialUri: "/oauth/authorize" }),
      startAuthorization: vi.fn(),
    } as unknown as OAuthService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {} as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await authorizationApp.request("/oauth/authorize", {
      headers: { Cookie: "basis_bridge_id=valid-interaction" },
    });

    expect(response.status).toBe(200);
    expect(oauth.getAuthorization).toHaveBeenCalledWith("valid-interaction");
    expect(oauth.startAuthorization).not.toHaveBeenCalled();
  });

  it("starts a new interaction when the authorization URI changes", async () => {
    const oauth = {
      getAuthorization: vi.fn().mockResolvedValue({
        id: "request-id",
        initialUri: "/oauth/authorize?client_id=previous-client",
      }),
      startAuthorization: vi.fn().mockResolvedValue({ id: "new-request", interactionToken: "new-interaction" }),
    } as unknown as OAuthService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      { find: vi.fn().mockResolvedValue(undefined) } as unknown as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await authorizationApp.request("/oauth/authorize?client_id=new-client", {
      headers: { Cookie: "basis_bridge_id=valid-interaction" },
    });

    expect(response.status).toBe(200);
    expect(oauth.startAuthorization).toHaveBeenCalledWith(
      expect.objectContaining({ initialUri: "/oauth/authorize?client_id=new-client" }),
    );
  });

  it("replaces an expired interaction cookie", async () => {
    const oauth = {
      getAuthorization: vi
        .fn()
        .mockRejectedValue(new OAuthError("invalid_request", "Authorization request is invalid or expired", 400)),
      startAuthorization: vi.fn().mockResolvedValue({ id: "request-id", interactionToken: "new-interaction" }),
    } as unknown as OAuthService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      { find: vi.fn().mockResolvedValue(undefined) } as unknown as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await authorizationApp.request("/oauth/authorize", {
      headers: { Cookie: "basis_bridge_id=expired-interaction" },
    });

    expect(response.status).toBe(200);
    expect(oauth.startAuthorization).toHaveBeenCalledOnce();
    expect(response.headers.get("set-cookie")).toContain("basis_bridge_id=new-interaction");
  });

  it("renders an existing bridge error instead of starting another interaction", async () => {
    const oauth = {
      getAuthorization: vi
        .fn()
        .mockRejectedValue(new OAuthError("invalid_request", "Authorization request is invalid or expired", 400)),
      startAuthorization: vi.fn(),
    } as unknown as OAuthService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {} as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await authorizationApp.request("/oauth/authorize", {
      headers: {
        Cookie: "basis_bridge_id=expired-interaction; basis_bridge_error=eyJlcnJvciI6ImludmFsaWRfcmVxdWVzdCJ9",
      },
    });

    expect(response.status).toBe(200);
    expect(oauth.startAuthorization).not.toHaveBeenCalled();
  });

  it("renders the client filter error when an existing SSO session is blocked", async () => {
    const oauth = {
      startAuthorization: vi.fn().mockRejectedValue(
        new OAuthError("access_denied", "This account is not allowed to sign in to this application.", 403),
      ),
    } as unknown as OAuthService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {
        find: vi.fn().mockResolvedValue({
          userId: "user-id",
          authenticatedAt: new Date("2026-01-01T00:00:00Z"),
        }),
      } as unknown as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await authorizationApp.request("/oauth/authorize?client_id=client", {
      headers: { Cookie: "basis_sso=valid-session" },
    });

    expect(response.status).toBe(200);
    expect(oauth.startAuthorization).toHaveBeenCalledWith(expect.objectContaining({
      session: {
        userId: "user-id",
        authenticatedAt: new Date("2026-01-01T00:00:00Z"),
      },
    }));
    const errorCookie = response.headers.get("set-cookie")?.match(/basis_bridge_error=([^;]+)/)?.[1];
    expect(errorCookie).toBeDefined();
    expect(JSON.parse(atob(decodeURIComponent(errorCookie!)))).toMatchObject({
      error: "access_denied",
      error_description: "This account is not allowed to sign in to this application.",
      status: 403,
    });
  });

  it("encodes non-Latin1 error text in the bridge cookie", async () => {
    const description = "This account is not allowed: 東京 café";
    const oauth = {
      startAuthorization: vi.fn().mockRejectedValue(
        new OAuthError("access_denied", description, 403),
      ),
    } as unknown as OAuthService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      { find: vi.fn().mockResolvedValue(undefined) } as unknown as SessionService,
      {} as IdentityService,
      {} as MicrosoftService,
    );

    const response = await authorizationApp.request("/oauth/authorize?client_id=client");

    expect(response.status).toBe(200);
    const errorCookie = response.headers.get("set-cookie")?.match(/basis_bridge_error=([^;]+)/)?.[1];
    const decoded = JSON.parse(
      Buffer.from(decodeURIComponent(errorCookie!), "base64").toString("utf8"),
    );
    expect(decoded).toMatchObject({ error: "access_denied", error_description: description });
  });

  it("redirects back to authorize after Microsoft login", async () => {
    const oauth = {
      interaction: vi.fn().mockResolvedValue({
        request: { id: "request-id", initialUri: "/oauth/authorize?client_id=client&state=state" },
        client: {
          filterMode: null,
          filterContent: [],
          organizations: [{ id: "organization-record-id" }],
        },
      }),
      attachUser: vi.fn().mockResolvedValue(undefined),
    } as unknown as OAuthService;
    const microsoft = {
      callback: vi.fn().mockResolvedValue({
        authorizationRequestId: "request-id",
        user: { id: "user-id", email: "user@example.test", disabled: false },
        organization: { id: "organization-record-id" },
      }),
    } as unknown as MicrosoftService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      { create: vi.fn().mockResolvedValue("session-token") } as unknown as SessionService,
      {} as IdentityService,
      microsoft,
    );

    const response = await authorizationApp.request("/oauth/callback/microsoft?code=code&state=state", {
      headers: { Cookie: "basis_bridge_id=valid-interaction" },
    });

    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe("/oauth/authorize?client_id=client&state=state");
    expect(oauth.attachUser).toHaveBeenCalledWith("request-id", "user-id", expect.any(Date));
  });

  it("returns a bridge error when a client blocks the Microsoft account", async () => {
    const oauth = {
      interaction: vi.fn().mockResolvedValue({
        request: { id: "request-id" },
        client: {
          filterMode: "whitelist",
          filterContent: ["allowed@example.test"],
          organizations: [{ id: "organization-record-id" }],
        },
      }),
      getAuthorization: vi.fn().mockResolvedValue({ initialUri: "/oauth/authorize?client_id=client" }),
      attachUser: vi.fn(),
    } as unknown as OAuthService;
    const sessions = { create: vi.fn() } as unknown as SessionService;
    const microsoft = {
      callback: vi.fn().mockResolvedValue({
        authorizationRequestId: "request-id",
        user: { id: "user-id", email: "blocked@example.test", disabled: false },
        organization: { id: "organization-record-id" },
      }),
    } as unknown as MicrosoftService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      sessions,
      {} as IdentityService,
      microsoft,
    );

    const response = await authorizationApp.request("/oauth/callback/microsoft?code=code&state=state", {
      headers: { Cookie: "basis_bridge_id=valid-interaction" },
    });

    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe("/oauth/authorize?client_id=client");
    expect(response.headers.get("set-cookie")).toContain("basis_bridge_error=");
    expect(sessions.create).not.toHaveBeenCalled();
    expect(oauth.attachUser).not.toHaveBeenCalled();
  });

  it("blocks a Microsoft account from an organization not linked to the client", async () => {
    const oauth = {
      interaction: vi.fn().mockResolvedValue({
        request: { id: "request-id" },
        client: {
          filterMode: null,
          filterContent: [],
          organizations: [{ id: "allowed-organization" }],
        },
      }),
      getAuthorization: vi.fn().mockResolvedValue({ initialUri: "/oauth/authorize?client_id=client" }),
      attachUser: vi.fn(),
    } as unknown as OAuthService;
    const sessions = { create: vi.fn() } as unknown as SessionService;
    const microsoft = {
      callback: vi.fn().mockResolvedValue({
        authorizationRequestId: "request-id",
        user: { id: "user-id", email: "user@example.test", disabled: false },
        organization: { id: "other-organization" },
      }),
    } as unknown as MicrosoftService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      sessions,
      {} as IdentityService,
      microsoft,
    );

    const response = await authorizationApp.request("/oauth/callback/microsoft?code=code&state=state", {
      headers: { Cookie: "basis_bridge_id=valid-interaction" },
    });

    expect(response.status).toBe(303);
    expect(response.headers.get("set-cookie")).toContain("basis_bridge_error=");
    expect(sessions.create).not.toHaveBeenCalled();
    expect(oauth.attachUser).not.toHaveBeenCalled();
  });

  it("sends Microsoft callback failures back to the stored authorization URL", async () => {
    const oauth = {
      getAuthorization: vi.fn().mockResolvedValue({ initialUri: "/oauth/authorize?client_id=client" }),
    } as unknown as OAuthService;
    const microsoft = {
      callback: vi.fn().mockRejectedValue(new Error("Microsoft callback failed")),
    } as unknown as MicrosoftService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {} as SessionService,
      {} as IdentityService,
      microsoft,
    );

    const response = await authorizationApp.request("/oauth/callback/microsoft?code=code&state=state", {
      headers: { Cookie: "basis_bridge_id=valid-interaction" },
    });

    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe("/oauth/authorize?client_id=client");
    expect(response.headers.get("set-cookie")).toContain("basis_bridge_error=");
  });

  it("returns an actionable message for a disabled Microsoft account", async () => {
    const oauth = {
      getAuthorization: vi.fn().mockResolvedValue({ initialUri: "/oauth/authorize?client_id=client" }),
    } as unknown as OAuthService;
    const upstreamError = Object.assign(new Error("Microsoft rejected the account"), {
      cause: {
        error: "access_denied",
        error_description: "AADSTS50057: The user account is disabled.",
        error_codes: [50057],
      },
    });
    const microsoft = {
      callback: vi.fn().mockRejectedValue(upstreamError),
    } as unknown as MicrosoftService;
    const authorizationApp = createApp(
      config,
      oauth,
      { publicJwks: { keys: [] } } as unknown as KeyService,
      {} as SessionService,
      {} as IdentityService,
      microsoft,
    );
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);

    const response = await authorizationApp.request("/oauth/callback/microsoft?code=code&state=state", {
      headers: { Cookie: "basis_bridge_id=valid-interaction" },
    });

    expect(response.status).toBe(303);
    const encodedError = response.headers.get("set-cookie")?.match(/basis_bridge_error=([^;]+)/)?.[1];
    const error = JSON.parse(Buffer.from(decodeURIComponent(encodedError!), "base64").toString("utf8"));
    expect(error.error_description).toBe(
      "Upstream Error: Your account has been disabled in your Microsoft tenant. Contact your tenant administrator.",
    );
    log.mockRestore();
  });
});

describe("not-found responses", () => {
  it("renders the shared Barry page for an unknown browser route", async () => {
    const response = await app.request("/missing", { headers: { Accept: "text/html" } });

    expect(response.status).toBe(404);
    expect(response.headers.get("content-type")).toContain("text/html");
    const html = await response.text();
    expect(html).toContain('go back home</a></h1>');
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("not_found");
  });

  it("returns JSON for an unknown API route", async () => {
    const response = await app.request("/oauth/missing", { headers: { Accept: "application/json" } });
    expect(response.status).toBe(404);
    expect(await response.json()).toEqual({
      error: "not_found",
      error_description: "The requested resource does not exist",
    });
  });
});
