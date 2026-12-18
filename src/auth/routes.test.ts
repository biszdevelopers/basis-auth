import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AppConfig } from "../config.js";
import type { Database } from "../database/client.js";
import type { IdentityService } from "../identity.js";
import { hashToken } from "../oauth/crypto.js";
import type { OAuthService } from "../oauth/service.js";
import type { SessionService } from "../oauth/sessions.js";
import { createPasskeyRoutes } from "./routes.js";
import { hashRecoveryCode } from "./passkeys.js";

const webauthn = vi.hoisted(() => ({
  generateAuthenticationOptions: vi.fn(),
  verifyAuthenticationResponse: vi.fn(),
  generateRegistrationOptions: vi.fn(),
  verifyRegistrationResponse: vi.fn(),
}));

vi.mock("@simplewebauthn/server", () => ({
  generateAuthenticationOptions: webauthn.generateAuthenticationOptions,
  verifyAuthenticationResponse: webauthn.verifyAuthenticationResponse,
  generateRegistrationOptions: webauthn.generateRegistrationOptions,
  verifyRegistrationResponse: webauthn.verifyRegistrationResponse,
}));

const user = {
  id: "11111111-1111-4111-8111-111111111111",
  email: "person@example.test",
  disabled: false,
};

const storedPasskey = {
  id: "22222222-2222-4222-8222-222222222222",
  userId: user.id,
  credentialId: "cred-1",
  publicKey: Buffer.from("public-key-bytes").toString("base64url"),
  counter: 3,
  transports: ["internal"],
  deviceType: "singleDevice",
  backedUp: false,
  nickname: "Laptop",
  createdAt: new Date("2026-01-01T00:00:00.000Z"),
  lastUsedAt: null,
  revokedAt: null,
};

const authResponse = {
  id: "cred-1",
  rawId: "cred-1",
  type: "public-key",
  response: {
    clientDataJSON: "client-data",
    authenticatorData: "authenticator-data",
    signature: "signature",
    userHandle: "user-handle",
  },
  clientExtensionResults: {},
};

const registrationResponse = {
  id: "cred-1",
  rawId: "cred-1",
  type: "public-key",
  response: {
    clientDataJSON: "client-data",
    attestationObject: "attestation-object",
    transports: ["internal"],
  },
  clientExtensionResults: {},
};

function makeConfig(options: {
  environment?: AppConfig["environment"];
  issuer?: string;
  passkeys?: boolean;
  recoveryCodes?: boolean;
  sessionAbsoluteMaxMs?: number;
} = {}): AppConfig {
  const environment = options.environment ?? "test";
  return {
    environment,
    issuer: options.issuer ?? (environment === "production" ? "https://auth.example.test" : "http://localhost:3000"),
    sessionAbsoluteMaxMs: options.sessionAbsoluteMaxMs ?? 30 * 24 * 60 * 60 * 1000,
    cookieKeys: ["a".repeat(32)],
    features: {
      passkeys: options.passkeys ?? true,
      recoveryCodes: options.recoveryCodes ?? true,
      preprovisioning: false,
      accountCenter: false,
      stepUp: false,
      federation: false,
      dpop: false,
      par: false,
      jar: false,
      clientAssertions: false,
      introspection: false,
    },
  } as AppConfig;
}

function queryResult<T>(value: T) {
  const promise = Promise.resolve(value);
  return Object.assign(promise, {
    limit: () => Promise.resolve(value),
    returning: () => Promise.resolve(value),
  });
}

function createFakeDb() {
  const selectResults: unknown[][] = [];
  const updateResults: unknown[][] = [];
  const inserted: Array<{ table: unknown; values: unknown }> = [];
  const updated: Array<{ table: unknown; values: unknown }> = [];
  const whereConditions: unknown[] = [];
  const spies = {
    select: vi.fn(() => ({
      from: vi.fn(() => ({
        where: vi.fn((condition: unknown) => {
          whereConditions.push(condition);
          return queryResult(selectResults.shift() ?? []);
        }),
      })),
    })),
    insert: vi.fn((table: unknown) => ({
      values: vi.fn((values: unknown) => {
        inserted.push({ table, values });
        return queryResult(undefined);
      }),
    })),
    update: vi.fn((table: unknown) => ({
      set: vi.fn((values: unknown) => {
        updated.push({ table, values });
        return {
          where: vi.fn((condition: unknown) => {
            whereConditions.push(condition);
            return queryResult(updateResults.shift() ?? []);
          }),
        };
      }),
    })),
  };
  return {
    db: spies as unknown as Database,
    spies,
    selectResults,
    updateResults,
    inserted,
    updated,
    whereConditions,
  };
}

function collectParamValues(value: unknown, out: unknown[] = []): unknown[] {
  if (!value || typeof value !== "object") return out;
  if (Array.isArray(value)) {
    for (const item of value) collectParamValues(item, out);
    return out;
  }
  if ("queryChunks" in value) {
    for (const chunk of (value as { queryChunks: unknown[] }).queryChunks) {
      collectParamValues(chunk, out);
    }
  }
  if ("value" in value) {
    out.push((value as { value?: unknown }).value);
  }
  return out;
}

function makeHarness(options: Parameters<typeof makeConfig>[0] = {}) {
  const fake = createFakeDb();
  const oauth = {
    getAuthorization: vi.fn().mockResolvedValue({ id: "req-1" }),
    interaction: vi.fn().mockResolvedValue({
      request: { id: "req-1" },
      client: {
        filterMode: null,
        filterContent: [],
        organizations: [{ id: "org-1" }],
      },
    }),
    attachUser: vi.fn().mockResolvedValue(undefined),
  };
  const identity = {
    findUser: vi.fn().mockResolvedValue(user),
    organizationForUser: vi.fn().mockResolvedValue({ id: "org-1" }),
  };
  const sessions = {
    find: vi.fn().mockResolvedValue(undefined),
    create: vi.fn().mockResolvedValue("session-token"),
    destroy: vi.fn(),
  };
  const config = makeConfig(options);
  const app = createPasskeyRoutes({
    config,
    db: fake.db,
    oauth: oauth as unknown as OAuthService,
    identity: identity as unknown as IdentityService,
    sessions: sessions as unknown as SessionService,
  });
  const request = app.request.bind(app);
  app.request = ((input: RequestInfo | URL, init?: RequestInit) => {
    const method = (init?.method ?? "GET").toUpperCase();
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      const headers = new Headers(init?.headers);
      if (!headers.has("origin") && !headers.has("sec-fetch-site")) {
        headers.set("origin", new URL(config.issuer).origin);
      }
      return request(input, { ...init, headers });
    }
    return request(input, init);
  }) as typeof app.request;
  return { app, config, oauth, identity, sessions, ...fake };
}

function signIn(harness: ReturnType<typeof makeHarness>) {
  harness.sessions.find.mockResolvedValue({ userId: user.id });
}

function cookieHeader(extra: string[] = []) {
  return ["basis_bridge_id=bridge-token", ...extra].join("; ");
}

function cookieValue(response: Response, name: string) {
  const header = response.headers.getSetCookie().find((value) => value.startsWith(`${name}=`));
  return header?.split(";", 1)[0]!.slice(name.length + 1);
}

beforeEach(() => {
  vi.clearAllMocks();
  webauthn.generateAuthenticationOptions.mockResolvedValue({
    challenge: "challenge-123",
    rpId: "localhost",
    timeout: 60000,
    userVerification: "required",
  });
  webauthn.generateRegistrationOptions.mockResolvedValue({
    challenge: "register-challenge",
    rp: { id: "localhost", name: "Basis Auth" },
  });
  webauthn.verifyAuthenticationResponse.mockResolvedValue({
    verified: true,
    authenticationInfo: {
      credentialID: "cred-1",
      newCounter: 4,
      userVerified: true,
      credentialDeviceType: "singleDevice",
      credentialBackedUp: false,
      origin: "http://localhost:3000",
      rpID: "localhost",
    },
  });
  webauthn.verifyRegistrationResponse.mockResolvedValue({
    verified: true,
    registrationInfo: {
      credential: {
        id: "cred-1",
        publicKey: new Uint8Array([1, 2, 3]),
        counter: 0,
        transports: ["internal"],
      },
      credentialDeviceType: "singleDevice",
      credentialBackedUp: false,
    },
  });
});

describe("feature flags", () => {
  it("returns 404 for every route when its feature is disabled", async () => {
    const harness = makeHarness({ passkeys: false, recoveryCodes: false });
    const requests: Array<[string, string, string?]> = [
      ["GET", "/account/passkeys"],
      ["POST", "/account/passkeys/options", "{}"],
      ["POST", "/account/passkeys", "{}"],
      ["DELETE", `/account/passkeys/${storedPasskey.id}`],
      ["POST", "/account/recovery-codes", "{}"],
      ["GET", "/account/recovery-codes"],
      ["POST", "/oauth/passkey/options", "{}"],
      ["POST", "/oauth/passkey/login", "{}"],
      ["POST", "/oauth/recovery/login", "{}"],
    ];
    for (const [method, path, body] of requests) {
      const response = await harness.app.request(path, {
        method,
        headers: {
          Cookie: "basis_sso=session-token; basis_bridge_id=bridge-token; basis_webauthn=binding-id",
          ...(body ? { "Content-Type": "application/json" } : {}),
        },
        body,
      });
      expect(response.status, `${method} ${path}`).toBe(404);
    }
    expect(harness.oauth.getAuthorization).not.toHaveBeenCalled();
    expect(harness.sessions.find).not.toHaveBeenCalled();
    expect(harness.spies.select).not.toHaveBeenCalled();
    expect(harness.spies.insert).not.toHaveBeenCalled();
    expect(harness.spies.update).not.toHaveBeenCalled();
  });
});

describe("passkey login options", () => {
  it("stores a challenge bound to the returned cookie and sets scoped cookie flags", async () => {
    const harness = makeHarness();
    const response = await harness.app.request("/oauth/passkey/options", {
      method: "POST",
      headers: { Cookie: cookieHeader() },
    });

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      challenge: "challenge-123",
      rpId: "localhost",
      timeout: 60000,
      userVerification: "required",
    });
    expect(harness.oauth.getAuthorization).toHaveBeenCalledWith("bridge-token");
    expect(webauthn.generateAuthenticationOptions).toHaveBeenCalledOnce();
    const optionsArg = webauthn.generateAuthenticationOptions.mock.calls[0]![0];
    expect(optionsArg).toEqual({
      rpID: "localhost",
      userVerification: "required",
      timeout: 60000,
    });
    expect(optionsArg).not.toHaveProperty("allowCredentials");

    const setCookie = response.headers.getSetCookie().find((value) => value.startsWith("basis_webauthn="))!;
    expect(setCookie).toContain("HttpOnly");
    expect(setCookie).toContain("SameSite=Lax");
    expect(setCookie).toContain("Path=/oauth");
    expect(setCookie).toContain("Max-Age=300");
    expect(setCookie).toContain("Domain=localhost");
    expect(setCookie).not.toContain("Secure");
    const bindingId = cookieValue(response, "basis_webauthn")!;
    expect(bindingId.length).toBeGreaterThan(20);

    expect(harness.inserted).toHaveLength(1);
    const stored = harness.inserted[0]!.values as Record<string, unknown>;
    expect(stored.challenge).toBe("challenge-123");
    expect(stored.purpose).toBe("login");
    expect(stored.authorizationRequestId).toBe("req-1");
    expect(stored.bindingHash).toBe(hashToken(bindingId));
    expect((stored.expiresAt as Date).getTime()).toBeGreaterThan(Date.now() + 4 * 60 * 1000);
  });

  it("uses production cookie flags and derives rpID from the issuer", async () => {
    const harness = makeHarness({ environment: "production", issuer: "https://auth.example.test" });
    const response = await harness.app.request("/oauth/passkey/options", {
      method: "POST",
      headers: { Cookie: cookieHeader() },
    });
    expect(response.status).toBe(200);
    expect(webauthn.generateAuthenticationOptions.mock.calls[0]![0]).toMatchObject({
      rpID: "auth.example.test",
    });
    const setCookie = response.headers.getSetCookie().find((value) => value.startsWith("basis_webauthn="))!;
    expect(setCookie).toContain("Secure");
    expect(setCookie).not.toContain("Domain=");
  });
});

describe("passkey login", () => {
  it("rejects a request without the webauthn binding cookie", async () => {
    const harness = makeHarness();
    const response = await harness.app.request("/oauth/passkey/login", {
      method: "POST",
      headers: { Cookie: cookieHeader(), "Content-Type": "application/json" },
      body: JSON.stringify({ response: authResponse }),
    });
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "passkey_failed" });
    expect(webauthn.verifyAuthenticationResponse).not.toHaveBeenCalled();
    expect(harness.sessions.create).not.toHaveBeenCalled();
  });

  it("rejects when no unconsumed challenge matches the binding", async () => {
    const harness = makeHarness();
    harness.selectResults.push([storedPasskey], []);
    const response = await harness.app.request("/oauth/passkey/login", {
      method: "POST",
      headers: {
        Cookie: cookieHeader(["basis_webauthn=binding-id"]),
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ response: authResponse }),
    });
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "passkey_failed" });
    const params = harness.whereConditions.flatMap((condition) => collectParamValues(condition));
    expect(params).toContain(hashToken("binding-id"));
    expect(params).toContain("login");
    expect(params).toContain("req-1");
    expect(webauthn.verifyAuthenticationResponse).not.toHaveBeenCalled();
  });

  it("rejects when the atomic challenge consume loses the race", async () => {
    const harness = makeHarness();
    harness.selectResults.push([storedPasskey], [{ id: "challenge-row", challenge: "challenge-123" }]);
    harness.updateResults.push([]);
    const response = await harness.app.request("/oauth/passkey/login", {
      method: "POST",
      headers: {
        Cookie: cookieHeader(["basis_webauthn=binding-id"]),
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ response: authResponse }),
    });
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "passkey_failed" });
    expect(webauthn.verifyAuthenticationResponse).not.toHaveBeenCalled();
  });

  it("denies policy failures with 403 without creating a session", async () => {
    const harness = makeHarness();
    harness.selectResults.push([storedPasskey], [{ id: "challenge-row", challenge: "challenge-123" }]);
    harness.updateResults.push([{ id: "challenge-row", challenge: "challenge-123" }], []);
    harness.oauth.interaction.mockResolvedValue({
      request: { id: "req-1" },
      client: {
        filterMode: "whitelist",
        filterContent: ["other@example.test"],
        organizations: [{ id: "org-1" }],
      },
    });
    const response = await harness.app.request("/oauth/passkey/login", {
      method: "POST",
      headers: {
        Cookie: cookieHeader(["basis_webauthn=binding-id"]),
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ response: authResponse }),
    });
    expect(response.status).toBe(403);
    expect((await response.json()).error).toBe("access_denied");
    expect(webauthn.verifyAuthenticationResponse).toHaveBeenCalledWith(expect.objectContaining({
      expectedChallenge: "challenge-123",
      expectedOrigin: "http://localhost:3000",
      expectedRPID: "localhost",
      requireUserVerification: true,
      credential: {
        id: "cred-1",
        publicKey: Buffer.from("public-key-bytes"),
        counter: 3,
        transports: ["internal"],
      },
    }));
    expect(harness.sessions.create).not.toHaveBeenCalled();
    expect(harness.oauth.attachUser).not.toHaveBeenCalled();
    expect(response.headers.getSetCookie().some((value) => value.startsWith("basis_sso="))).toBe(false);
  });

  it("denies users whose organization is not allowed for the client", async () => {
    const harness = makeHarness();
    harness.selectResults.push([storedPasskey], [{ id: "challenge-row", challenge: "challenge-123" }]);
    harness.updateResults.push([{ id: "challenge-row", challenge: "challenge-123" }], []);
    harness.identity.organizationForUser.mockResolvedValue({ id: "other-org" });
    const response = await harness.app.request("/oauth/passkey/login", {
      method: "POST",
      headers: {
        Cookie: cookieHeader(["basis_webauthn=binding-id"]),
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ response: authResponse }),
    });
    expect(response.status).toBe(403);
    expect((await response.json()).error).toBe("access_denied");
    expect(harness.sessions.create).not.toHaveBeenCalled();
  });

  it("creates a session, sets cookies, attaches the user, and updates the credential", async () => {
    const harness = makeHarness();
    harness.selectResults.push([storedPasskey], [{ id: "challenge-row", challenge: "challenge-123" }]);
    harness.updateResults.push([{ id: "challenge-row", challenge: "challenge-123" }], []);
    const response = await harness.app.request("/oauth/passkey/login", {
      method: "POST",
      headers: {
        Cookie: cookieHeader(["basis_webauthn=binding-id"]),
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ response: authResponse }),
    });

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true });
    expect(harness.sessions.create).toHaveBeenCalledWith(user.id, ["passkey"]);
    expect(harness.oauth.attachUser).toHaveBeenCalledWith("req-1", user.id, expect.any(Date));
    expect(harness.updated[1]!.values).toMatchObject({
      counter: 4,
      backedUp: false,
      deviceType: "singleDevice",
      lastUsedAt: expect.any(Date),
    });

    const setCookies = response.headers.getSetCookie();
    const ssoCookie = setCookies.find((value) => value.startsWith("basis_sso="))!;
    expect(ssoCookie).toContain("basis_sso=session-token");
    expect(ssoCookie).toContain("HttpOnly");
    expect(ssoCookie).toContain("SameSite=Lax");
    expect(ssoCookie).toContain("Path=/");
    expect(ssoCookie).toContain("Max-Age=2592000");
    expect(ssoCookie).toContain("Domain=localhost");
    expect(ssoCookie).not.toContain("Secure");

    const cleared = setCookies.find((value) => value.startsWith("basis_webauthn="))!;
    expect(cleared).toContain("basis_webauthn=;");
    expect(cleared).toContain("Max-Age=0");
    expect(cleared).toContain("Path=/oauth");
  });

  it("rejects expired or invalid assertions with a generic 401", async () => {
    const harness = makeHarness();
    harness.selectResults.push([storedPasskey], [{ id: "challenge-row", challenge: "challenge-123" }]);
    harness.updateResults.push([{ id: "challenge-row", challenge: "challenge-123" }]);
    webauthn.verifyAuthenticationResponse.mockRejectedValue(new Error("bad signature"));
    const response = await harness.app.request("/oauth/passkey/login", {
      method: "POST",
      headers: {
        Cookie: cookieHeader(["basis_webauthn=binding-id"]),
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ response: authResponse }),
    });
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "passkey_failed" });
    expect(harness.sessions.create).not.toHaveBeenCalled();
  });
});

describe("recovery login", () => {
  it("normalizes the code, consumes it atomically, and creates a recovery session", async () => {
    const harness = makeHarness();
    harness.selectResults.push([{ id: "rc-1", userId: user.id }]);
    harness.updateResults.push([{ id: "rc-1", userId: user.id, usedAt: new Date() }]);
    const response = await harness.app.request("/oauth/recovery/login", {
      method: "POST",
      headers: { Cookie: cookieHeader(), "Content-Type": "application/json" },
      body: JSON.stringify({ code: "ab12-cd34 ef56 7890 ab12-cd34 ef56 7890" }),
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true, requiresPasskeyEnrollment: true });
    const params = harness.whereConditions.flatMap((condition) => collectParamValues(condition));
    expect(params).toContain(hashRecoveryCode("AB12CD34EF567890AB12CD34EF567890"));
    expect(harness.updated[0]!.values).toMatchObject({ usedAt: expect.any(Date) });
    expect(harness.sessions.create).toHaveBeenCalledWith(user.id, ["recovery"]);
    expect(harness.oauth.attachUser).toHaveBeenCalledWith("req-1", user.id, expect.any(Date));
    const ssoCookie = response.headers.getSetCookie().find((value) => value.startsWith("basis_sso="))!;
    expect(ssoCookie).toContain("basis_sso=session-token");
    expect(ssoCookie).toContain("HttpOnly");
    expect(ssoCookie).toContain("Path=/");
  });

  it("returns a generic 401 when the code is used concurrently", async () => {
    const harness = makeHarness();
    harness.selectResults.push([{ id: "rc-1", userId: user.id }]);
    harness.updateResults.push([]);
    const response = await harness.app.request("/oauth/recovery/login", {
      method: "POST",
      headers: { Cookie: cookieHeader(), "Content-Type": "application/json" },
      body: JSON.stringify({ code: "AB12-CD34-EF56-7890-AB12-CD34-EF56-7890" }),
    });
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "recovery_failed" });
    expect(harness.sessions.create).not.toHaveBeenCalled();
  });

  it("denies policy failures without creating a session", async () => {
    const harness = makeHarness();
    harness.selectResults.push([{ id: "rc-1", userId: user.id }]);
    harness.updateResults.push([{ id: "rc-1", userId: user.id, usedAt: new Date() }]);
    harness.oauth.interaction.mockResolvedValue({
      request: { id: "req-1" },
      client: {
        filterMode: "whitelist",
        filterContent: ["other@example.test"],
        organizations: [{ id: "org-1" }],
      },
    });
    const response = await harness.app.request("/oauth/recovery/login", {
      method: "POST",
      headers: { Cookie: cookieHeader(), "Content-Type": "application/json" },
      body: JSON.stringify({ code: "AB12-CD34-EF56-7890-AB12-CD34-EF56-7890" }),
    });
    expect(response.status).toBe(403);
    expect((await response.json()).error).toBe("access_denied");
    expect(harness.sessions.create).not.toHaveBeenCalled();
  });
});

describe("account passkeys", () => {
  it("lists active passkeys for the signed-in user", async () => {
    const harness = makeHarness();
    signIn(harness);
    harness.selectResults.push([storedPasskey]);
    const response = await harness.app.request("/account/passkeys", {
      headers: { Cookie: "basis_sso=session-token" },
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      passkeys: [{
        id: storedPasskey.id,
        nickname: "Laptop",
        createdAt: "2026-01-01T00:00:00.000Z",
        lastUsedAt: null,
        deviceType: "singleDevice",
        backedUp: false,
      }],
    });
  });

  it("rejects cross-origin browser POSTs before touching state", async () => {
    const harness = makeHarness();
    const response = await harness.app.request("/account/passkeys/options", {
      method: "POST",
      headers: { Origin: "https://evil.example.test", Cookie: "basis_sso=session-token" },
    });
    expect(response.status).toBe(403);
    expect(harness.sessions.find).not.toHaveBeenCalled();
    expect(harness.spies.select).not.toHaveBeenCalled();
  });

  it("stores a registration challenge bound to the account cookie and excludes existing credentials", async () => {
    const harness = makeHarness();
    signIn(harness);
    harness.selectResults.push([storedPasskey]);
    const response = await harness.app.request("/account/passkeys/options", {
      method: "POST",
      headers: {
        Origin: "http://localhost:3000",
        Cookie: "basis_sso=session-token",
      },
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      challenge: "register-challenge",
      rp: { id: "localhost", name: "Basis Auth" },
    });
    const optionsArg = webauthn.generateRegistrationOptions.mock.calls[0]![0];
    expect(optionsArg).toMatchObject({
      rpName: "Basis Auth",
      rpID: "localhost",
      userName: user.email,
      excludeCredentials: [{ id: "cred-1", transports: ["internal"] }],
      authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
      attestationType: "none",
      timeout: 60000,
    });
    expect(Buffer.from(optionsArg.userID).toString()).toBe(user.id);

    const setCookie = response.headers.getSetCookie().find((value) => value.startsWith("basis_webauthn="))!;
    expect(setCookie).toContain("HttpOnly");
    expect(setCookie).toContain("SameSite=Lax");
    expect(setCookie).toContain("Path=/account");
    expect(setCookie).toContain("Max-Age=300");
    expect(setCookie).toContain("Domain=localhost");
    const bindingId = cookieValue(response, "basis_webauthn")!;
    const stored = harness.inserted[0]!.values as Record<string, unknown>;
    expect(stored.purpose).toBe("register");
    expect(stored.userId).toBe(user.id);
    expect(stored.challenge).toBe("register-challenge");
    expect(stored.bindingHash).toBe(hashToken(bindingId));
  });

  it("rejects duplicate credentials with 409 and checks the challenge binding", async () => {
    const harness = makeHarness();
    signIn(harness);
    harness.selectResults.push([{ id: "challenge-row", challenge: "register-challenge" }], [storedPasskey]);
    harness.updateResults.push([{ id: "challenge-row", challenge: "register-challenge" }]);
    const response = await harness.app.request("/account/passkeys", {
      method: "POST",
      headers: {
        Origin: "http://localhost:3000",
        Cookie: "basis_sso=session-token; basis_webauthn=binding-id",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ response: registrationResponse }),
    });
    expect(response.status).toBe(409);
    expect(await response.json()).toEqual({ error: "credential_exists" });
    expect(webauthn.verifyRegistrationResponse).toHaveBeenCalledWith(expect.objectContaining({
      expectedChallenge: "register-challenge",
      expectedOrigin: "http://localhost:3000",
      expectedRPID: "localhost",
      requireUserVerification: true,
    }));
    const params = harness.whereConditions.flatMap((condition) => collectParamValues(condition));
    expect(params).toContain(hashToken("binding-id"));
    expect(params).toContain("register");
    expect(params).toContain(user.id);
    expect(harness.inserted).toHaveLength(0);
  });

  it("registers a passkey with a sanitized nickname and returns the updated list", async () => {
    const harness = makeHarness();
    signIn(harness);
    const insertedPasskey = {
      ...storedPasskey,
      id: "33333333-3333-4333-8333-333333333333",
      nickname: "My Key",
    };
    harness.selectResults.push(
      [{ id: "challenge-row", challenge: "register-challenge" }],
      [],
      [insertedPasskey],
    );
    harness.updateResults.push([{ id: "challenge-row", challenge: "register-challenge" }]);
    const response = await harness.app.request("/account/passkeys", {
      method: "POST",
      headers: {
        Origin: "http://localhost:3000",
        Cookie: "basis_sso=session-token; basis_webauthn=binding-id",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ response: registrationResponse, nickname: "  My Key\u0007  " }),
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      passkeys: [{
        id: insertedPasskey.id,
        nickname: "My Key",
        createdAt: "2026-01-01T00:00:00.000Z",
        lastUsedAt: null,
        deviceType: "singleDevice",
        backedUp: false,
      }],
    });
    const stored = harness.inserted[0]!.values as Record<string, unknown>;
    expect(stored).toMatchObject({
      userId: user.id,
      credentialId: "cred-1",
      publicKey: Buffer.from([1, 2, 3]).toString("base64url"),
      counter: 0,
      transports: ["internal"],
      deviceType: "singleDevice",
      backedUp: false,
      nickname: "My Key",
    });
    const setCookies = response.headers.getSetCookie();
    const cleared = setCookies.find((value) => value.startsWith("basis_webauthn="))!;
    expect(cleared).toContain("basis_webauthn=;");
    expect(cleared).toContain("Path=/account");
  });

  it("revokes only passkeys owned by the signed-in user", async () => {
    const harness = makeHarness();
    signIn(harness);
    harness.updateResults.push([{ id: storedPasskey.id }]);
    const ok = await harness.app.request(`/account/passkeys/${storedPasskey.id}`, {
      method: "DELETE",
      headers: { Cookie: "basis_sso=session-token" },
    });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ ok: true });
    expect(harness.updated[0]!.values).toMatchObject({ revokedAt: expect.any(Date) });

    harness.updateResults.push([]);
    const missing = await harness.app.request("/account/passkeys/33333333-3333-4333-8333-333333333333", {
      method: "DELETE",
      headers: { Cookie: "basis_sso=session-token" },
    });
    expect(missing.status).toBe(404);
  });
});

describe("account recovery codes", () => {
  it("revokes prior codes, stores normalized hashes, and returns plaintext once", async () => {
    const harness = makeHarness();
    signIn(harness);
    const response = await harness.app.request("/account/recovery-codes", {
      method: "POST",
      headers: { Origin: "http://localhost:3000", Cookie: "basis_sso=session-token" },
    });
    expect(response.status).toBe(200);
    const body = await response.json() as { codes: string[] };
    expect(body.codes).toHaveLength(10);
    expect(new Set(body.codes).size).toBe(10);
    expect(harness.updated[0]!.values).toMatchObject({ revokedAt: expect.any(Date) });
    const insertedCodes = harness.inserted[0]!.values as Array<Record<string, unknown>>;
    expect(insertedCodes).toHaveLength(10);
    for (const [index, code] of body.codes.entries()) {
      expect(code).toMatch(/^[0-9A-F]{4}(?:-[0-9A-F]{4}){7}$/);
      expect(insertedCodes[index]).toMatchObject({
        userId: user.id,
        codeHash: hashRecoveryCode(code),
      });
      expect(insertedCodes[index]!.codeHash).not.toBe(code);
    }
  });

  it("rejects cross-origin recovery code rotation", async () => {
    const harness = makeHarness();
    const response = await harness.app.request("/account/recovery-codes", {
      method: "POST",
      headers: { Origin: "https://evil.example.test", Cookie: "basis_sso=session-token" },
    });
    expect(response.status).toBe(403);
    expect(harness.spies.update).not.toHaveBeenCalled();
    expect(harness.spies.insert).not.toHaveBeenCalled();
  });

  it("reports the number of active unused codes", async () => {
    const harness = makeHarness();
    signIn(harness);
    harness.selectResults.push([{ id: "1" }, { id: "2" }]);
    const response = await harness.app.request("/account/recovery-codes", {
      headers: { Cookie: "basis_sso=session-token" },
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ remaining: 2 });
  });
});
