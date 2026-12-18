import { createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify } from "jose";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resourceSchema, type AppConfig } from "../config.js";
import type { Database } from "../database/client.js";
import type { IdentityService } from "../identity.js";
import { createInternalApp } from "../internal/app.js";
import type { InternalUserService } from "../internal/users.js";
import { createKeyService } from "./keys.js";
import { createLogoutService } from "./logout.js";
import { safeFetch } from "../security/outbound.js";
import type { WebhookEvent } from "./webhook-outbox.js";

vi.mock("../security/outbound.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../security/outbound.js")>();
  return { ...actual, safeFetch: vi.fn() };
});

const safeFetchMock = vi.mocked(safeFetch);

beforeEach(() => {
  safeFetchMock.mockReset();
});

const userId = "d2c3f635-527c-4c0a-bc1c-15d6af3f0946";
const audience = "urn:basis:api:projects";
const issuer = "https://auth.example.test";
const uri = "https://projects.example.test/logout?source=auth";
const internalToken = "i".repeat(32);

function logoutApp(resources: { uris: string[] }[], issueLogoutToken = vi.fn().mockResolvedValue("token")) {
  const limit = vi.fn().mockResolvedValue(resources);
  const db = {
    select: () => ({ from: () => ({ where: () => ({ limit }) }) }),
  } as unknown as Database;
  const users = { findUser: vi.fn().mockResolvedValue({ id: userId }) } as unknown as InternalUserService;
  const outbox = {
    dispatch: vi.fn(async (event: WebhookEvent, uris: readonly string[]) => {
      if (event.type !== "logout") throw new Error("Unexpected event");
      const token = await (issueLogoutToken as (userId: string, audience: string, jti?: string) => Promise<string>)(
        event.userId,
        event.audience,
        event.jti,
      );
      const body = new URLSearchParams({ logout_token: token });
      const outcomes = await Promise.all(uris.map(async (target) => {
        try {
          const response = await safeFetchMock(target, { method: "POST", body, redirect: "error" }, {});
          await response.body?.cancel();
          return response.status === 200 || response.status === 204;
        } catch {
          return false;
        }
      }));
      const deliveredUris = uris.filter((_uri, index) => outcomes[index]);
      return {
        delivered: deliveredUris.length > 0,
        deliveredAny: deliveredUris.length > 0,
        deliveredUris,
        attempted: outcomes.length,
      };
    }),
  };
  const app = createInternalApp({
    verifyResource: async (id, secret) => id === audience && secret === internalToken,
  }, users, undefined, createLogoutService(db, { issueLogoutToken }, { outbox }));
  return { app, limit, issueLogoutToken };
}

function requestLogout(app: ReturnType<typeof createInternalApp>, authenticated = true, body: unknown = { audience }) {
  return app.request(`/internal/users/${userId}/logout`, {
    method: "POST",
    headers: authenticated ? { authorization: `Bearer ${internalToken}`, "x-basis-resource": encodeURIComponent(audience) } : {},
    body: JSON.stringify(body),
  });
}

afterEach(() => vi.unstubAllGlobals());

describe("internal back-channel logout", () => {
  it("sends a signed, short-lived logout token to the configured resource", async () => {
    const { privateKey } = await generateKeyPair("RS256", { extractable: true });
    const jwk = { ...await exportJWK(privateKey), kid: "test" };
    const keys = await createKeyService({ issuer, jwks: { keys: [jwk] } } as AppConfig, {} as IdentityService);
    const { app } = logoutApp([{ uris: [uri] }], vi.fn(keys.issueLogoutToken));
    safeFetchMock.mockResolvedValue(new Response(null, { status: 204 }));

    expect((await requestLogout(app)).status).toBe(204);
    expect(safeFetchMock).toHaveBeenCalledTimes(1);
    const [target, init] = safeFetchMock.mock.calls[0]!;
    expect(String(target)).toBe(uri);
    expect(init).toMatchObject({ method: "POST", redirect: "error" });
    expect(init?.body).toBeInstanceOf(URLSearchParams);
    const body = init?.body as URLSearchParams;
    const { payload } = await jwtVerify(String(body.get("logout_token")), createLocalJWKSet(keys.publicJwks), {
      issuer, audience, typ: "logout+jwt", algorithms: ["RS256"],
      requiredClaims: ["sub", "exp", "iat", "jti", "events"],
    });
    expect(payload).toMatchObject({
      sub: userId,
      events: { "http://schemas.openid.net/event/backchannel-logout": {} },
    });
    expect(payload.exp! - payload.iat!).toBe(120);
    expect(payload).not.toHaveProperty("nonce");
  });

  it("fans out the logout token to every configured webhook", async () => {
    const second = "https://projects.example.test/backup-logout";
    const { app } = logoutApp([{ uris: [uri, second] }]);
    safeFetchMock.mockResolvedValue(new Response(null, { status: 204 }));

    expect((await requestLogout(app)).status).toBe(204);
    expect(safeFetchMock).toHaveBeenCalledTimes(2);
    expect(safeFetchMock.mock.calls.map(([target]) => String(target))).toEqual([uri, second]);
  });

  it("requires the internal bearer token and a resource audience", async () => {
    const { app, limit } = logoutApp([{ uris: [uri] }]);
    expect((await requestLogout(app, false)).status).toBe(401);
    expect((await requestLogout(app, true, {})).status).toBe(400);
    expect((await requestLogout(app, true, { audience: "urn:basis:api:other" })).status).toBe(403);
    expect(limit).not.toHaveBeenCalled();
  });

  it.each([
    { resources: [], status: 404 },
    { resources: [{ uris: [] }], status: 409 },
    { resources: [{ uris: ["http://projects.example.test/logout"] }], status: 409 },
  ])("reports status $status without signing for an unavailable callback", async ({ resources, status }) => {
    const { app, issueLogoutToken } = logoutApp(resources);
    expect((await requestLogout(app)).status).toBe(status);
    expect(issueLogoutToken).not.toHaveBeenCalled();
  });

  it("reports receiver errors and network failures", async () => {
    const { app } = logoutApp([{ uris: [uri] }]);
    safeFetchMock
      .mockResolvedValueOnce(new Response(null, { status: 400 }))
      .mockRejectedValueOnce(new Error("network failure"));

    expect((await requestLogout(app)).status).toBe(502);
    expect((await requestLogout(app)).status).toBe(502);
    expect(safeFetchMock).toHaveBeenCalledTimes(2);
  });
});

describe("back-channel logout resource configuration", () => {
  it("accepts HTTPS and localhost HTTP endpoints without credentials or fragments", () => {
    expect(resourceSchema.parse({ audience, backchannelLogoutUris: [uri] }).backchannelLogoutUris).toEqual([uri]);
    expect(resourceSchema.parse({ audience, backchannelLogoutUri: uri }).backchannelLogoutUri).toBe(uri);
    const localhost = "http://localhost:4321/logout";
    expect(resourceSchema.parse({ audience, backchannelLogoutUris: [uri, localhost] }).backchannelLogoutUris)
      .toEqual([uri, localhost]);
    expect(resourceSchema.parse({ audience, backchannelLogoutUri: localhost }).backchannelLogoutUri).toBe(localhost);
    expect(resourceSchema.parse({ audience, backchannelLogoutUri: null }).backchannelLogoutUri).toBeNull();
    for (const value of [
      "http://example.test/logout",
      "http://localhost.example.test/logout",
      "http://127.0.0.1/logout",
      "http://[::1]/logout",
      "http://user@localhost/logout",
      "http://localhost/logout#",
      "https://user@example.test/logout",
      `${uri}#`,
    ]) {
      expect(resourceSchema.safeParse({ audience, backchannelLogoutUri: value }).success).toBe(false);
      expect(resourceSchema.safeParse({ audience, backchannelLogoutUris: [value] }).success).toBe(false);
    }
  });
});
