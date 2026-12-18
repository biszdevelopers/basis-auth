import { beforeAll, afterAll, describe, expect, it, vi } from "vitest";
import { createHmac } from "node:crypto";
import { createServer } from "node:http";
import { and, eq } from "drizzle-orm";
import { createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify, SignJWT } from "jose";
import { createApp } from "../app.js";
import { deriveAuditKey, deriveAuditKeys, createAuditService } from "../audit.js";
import { loadConfig, type AppConfig } from "../config.js";
import { createDatabase, type Database } from "../database/client.js";
import { migrateDatabase } from "../database/migrate.js";
import { seedConfiguration } from "../database/seed.js";
import { createEmailDomainService } from "../database/emailDomains.js";
import {
  accessTokenRevocations,
  auditEvents,
  authSessions,
  authorizationSessions,
  defaultPermissions,
  emailDomainSuffixes,
  federatedIdentities,
  oidcClientOrganizations,
  oidcClients,
  oidcPermissions,
  organizations,
  refreshTokens,
  resourceServerScopes,
  resourceServers,
  userApplications,
  userPermissions,
  users,
  webhookDeliveries,
} from "../database/schema.js";
import { createIdentityService, type IdentityService } from "../identity.js";
import { createInternalApplicationService } from "../internal/applications.js";
import { createInternalApp } from "../internal/app.js";
import { createBackchannelVerifier } from "../internal/backchannel.js";
import { createInternalUserService } from "../internal/users.js";
import { createResourceVerifier } from "../internal/resource-auth.js";
import { portalScopedDefaults } from "../internal/portal-permissions.js";
import { createKeyService, type KeyService } from "./keys.js";
import { hashToken } from "./crypto.js";
import { createSessionService } from "./sessions.js";
import { createLogoutService } from "./logout.js";
import { createOAuthService, type OAuthService } from "./service.js";
import { applyClientEdit, getClientDetail, listClients } from "../../scripts/clients.js";

const runIntegration =
  process.env.RUN_POSTGRES_TESTS === "1" && Boolean(process.env.DATABASE_URL);

async function startWebhookServer(
  responder: (path: string, attempt: number, body: URLSearchParams) => number,
): Promise<{
  baseUrl: string;
  requests: Array<{ path: string; body: URLSearchParams }>;
  close: () => Promise<void>;
}> {
  const requests: Array<{ path: string; body: URLSearchParams }> = [];
  const server = createServer(async (request, response) => {
    let raw = "";
    for await (const chunk of request) raw += String(chunk);
    const path = request.url ?? "/";
    const index = requests.length;
    const body = new URLSearchParams(raw);
    requests.push({ path, body });
    response.statusCode = responder(path, index, body);
    response.end();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Webhook test server did not bind");
  return {
    baseUrl: `http://localhost:${address.port}`,
    requests,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

interface MockIdpCode {
  nonce: string;
  sub: string;
  email: string;
  emailVerified: boolean;
  name?: string;
}

async function startMockIdp() {
  const { publicKey, privateKey } = await generateKeyPair("RS256", { extractable: true });
  const publicJwk = { ...(await exportJWK(publicKey)), kid: "mock-idp", alg: "RS256", use: "sig" };
  const codes = new Map<string, MockIdpCode>();
  let issuer = "";
  const server = createServer(async (request, response) => {
    const url = new URL(request.url ?? "/", "http://127.0.0.1");
    if (request.method === "GET" && url.pathname === "/.well-known/openid-configuration") {
      response.setHeader("content-type", "application/json");
      response.end(JSON.stringify({
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        userinfo_endpoint: `${issuer}/userinfo`,
        jwks_uri: `${issuer}/jwks`,
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
        token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
        scopes_supported: ["openid", "profile", "email"],
      }));
      return;
    }
    if (request.method === "GET" && url.pathname === "/jwks") {
      response.setHeader("content-type", "application/json");
      response.end(JSON.stringify({ keys: [publicJwk] }));
      return;
    }
    if (request.method === "POST" && url.pathname === "/token") {
      let raw = "";
      for await (const chunk of request) raw += String(chunk);
      const form = new URLSearchParams(raw);
      const codeValue = form.get("code") ?? "";
      const entry = codes.get(codeValue);
      codes.delete(codeValue);
      if (!entry) {
        response.statusCode = 400;
        response.setHeader("content-type", "application/json");
        response.end(JSON.stringify({ error: "invalid_grant" }));
        return;
      }
      const idToken = await new SignJWT({
        nonce: entry.nonce,
        email: entry.email,
        email_verified: entry.emailVerified,
        ...(entry.name ? { name: entry.name } : {}),
      })
        .setProtectedHeader({ alg: "RS256", kid: "mock-idp", typ: "JWT" })
        .setIssuer(issuer)
        .setAudience("mock-client")
        .setSubject(entry.sub)
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(privateKey);
      response.setHeader("content-type", "application/json");
      response.end(JSON.stringify({
        access_token: `mock-access-${entry.sub}`,
        token_type: "Bearer",
        expires_in: 300,
        id_token: idToken,
      }));
      return;
    }
    response.statusCode = 401;
    response.setHeader("content-type", "application/json");
    response.end(JSON.stringify({ error: "invalid_token" }));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Mock IdP did not bind");
  issuer = `http://localhost:${address.port}`;
  return {
    issuer,
    issueCode(entry: MockIdpCode) {
      const codeValue = `code-${crypto.randomUUID()}`;
      codes.set(codeValue, entry);
      return codeValue;
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe.skipIf(!runIntegration)("OAuth flow with PostgreSQL", () => {
  let db: Database;
  let close: () => Promise<void>;
  let config: AppConfig;
  let identity: IdentityService;
  let keys: KeyService;
  let oauth: OAuthService;
  let emailDomains: ReturnType<typeof createEmailDomainService>;
  let webhookServer: Awaited<ReturnType<typeof startWebhookServer>>;
  let webhookResponder: (path: string, attempt: number, body: URLSearchParams) => number = () => 204;

  const databaseUrl = process.env.DATABASE_URL!;

  beforeAll(async () => {
    config = await loadConfig({
      NODE_ENV: "test",
      DATABASE_URL: databaseUrl,
      MANAGEMENT_PORTAL_CLIENT_ID: "portal",
      MANAGEMENT_PORTAL_AUDIENCE: "devconnect://noesis",
      OIDC_ISSUER: "https://auth.example.test",
      OIDC_COOKIE_KEYS: "a".repeat(32),
      OIDC_RESOURCES_JSON: JSON.stringify([
        { audience: "urn:basis:api:projects", scopes: ["nethack.access"] },
      ]),
      OIDC_CLIENTS_JSON: JSON.stringify([
        {
          clientId: "portal",
          clientSecret: "portal-secret-long-enough",
          redirectUris: ["https://portal.example.test/callback"],
          public: false,
          scopes: ["nethack.access"],
          permissions: {
            "nethack.Projects.read": "View all projects",
            "integration.live-default": "A default added after first login",
          },
          defaultPermissions: ["nethack.Projects.read"],
          resources: ["urn:basis:api:projects"],
          requireConsent: false,
          organizationIds: ["cbc6e1e2-a6bb-4002-bbdc-6da892a051a7"],
        },
        {
          clientId: "other-app",
          clientSecret: "other-app-secret-long-enough",
          redirectUris: ["https://other.example.test/callback"],
          public: false,
          scopes: ["nethack.access"],
          permissions: { "other.Application.read": "Read the other app" },
          defaultPermissions: ["other.Application.read"],
          resources: ["urn:basis:api:projects"],
          requireConsent: false,
          organizationIds: ["cbc6e1e2-a6bb-4002-bbdc-6da892a051a7"],
        },
      ]),
    });
    await migrateDatabase(databaseUrl);
    const database = createDatabase(databaseUrl);
    db = database.db;
    close = () => database.pool.end();
    await seedConfiguration(db, config.clients, config.resources, { clientId: config.managementPortalClientId });
    emailDomains = createEmailDomainService(db);
    identity = createIdentityService(db, emailDomains, []);
    keys = await createKeyService(config, identity, db);
    oauth = createOAuthService(config, db, keys, identity);
    process.env.OUTBOUND_PRIVATE_ALLOWLIST = process.env.OUTBOUND_PRIVATE_ALLOWLIST
      ? `${process.env.OUTBOUND_PRIVATE_ALLOWLIST},localhost`
      : "localhost";
    webhookServer = await startWebhookServer((path, attempt, body) => webhookResponder(path, attempt, body));
  }, 120_000);

  afterAll(async () => {
    await webhookServer?.close();
    await close?.();
  });

  it("preserves upstream mappings for scopes retained by resource seeding", async () => {
    const audience = "urn:basis:api:scope-mapping-test";
    const loadScopes = () => db.select().from(resourceServerScopes)
      .where(eq(resourceServerScopes.audience, audience)).orderBy(resourceServerScopes.scope);
    try {
      await seedConfiguration(db, [], [{ audience, scopes: ["calendar.read"] }]);
      await expect(loadScopes()).resolves.toEqual([
        { audience, scope: "calendar.read", upstreamScope: null },
      ]);
      await db.update(resourceServerScopes).set({ upstreamScope: "Calendar.read" })
        .where(eq(resourceServerScopes.audience, audience));
      await seedConfiguration(db, [], [{ audience, scopes: ["calendar.read", "projects.read"] }]);
      await expect(loadScopes()).resolves.toEqual([
        { audience, scope: "calendar.read", upstreamScope: "Calendar.read" },
        { audience, scope: "projects.read", upstreamScope: null },
      ]);
      await seedConfiguration(db, [], [{ audience, scopes: ["calendar.read"] }]);
      await expect(loadScopes()).resolves.toEqual([
        { audience, scope: "calendar.read", upstreamScope: "Calendar.read" },
      ]);
    } finally {
      await db.delete(resourceServers).where(eq(resourceServers.audience, audience));
    }
    await expect(loadScopes()).resolves.toEqual([]);
  });

  it("verifies a configured webhook before saving it and preserves it unless explicitly cleared", async () => {
    const resource = { audience: "urn:basis:api:logout-test", scopes: [] };
    const uri = "https://projects.example.test/logout";
    const loadResource = () => db.select().from(resourceServers).where(eq(resourceServers.audience, resource.audience));
    const verifyDestination = vi.fn().mockResolvedValueOnce("rejected").mockResolvedValueOnce("verified");
    const applications = createInternalApplicationService(db, config.issuer, oauth.invalidateClient, {
      verifyDestination, validate: vi.fn(),
    });

    await seedConfiguration(db, [], [{ ...resource, backchannelLogoutUris: [uri] }]);
    await expect(loadResource()).resolves.toEqual([expect.objectContaining({ backchannelLogoutUris: [] })]);
    await expect(applications.reconcileConfiguredLogoutUris(resource.audience, [uri])).rejects.toMatchObject({ status: 502 });
    await expect(loadResource()).resolves.toEqual([expect.objectContaining({ backchannelLogoutUris: [] })]);
    await applications.reconcileConfiguredLogoutUris(resource.audience, [uri]);
    await applications.reconcileConfiguredLogoutUris(resource.audience, [uri]);
    expect(verifyDestination).toHaveBeenCalledTimes(2);
    await seedConfiguration(db, [], [resource]);
    await expect(loadResource()).resolves.toEqual([expect.objectContaining({ backchannelLogoutUris: [uri] })]);
    await seedConfiguration(db, [], [{ ...resource, backchannelLogoutUris: [] }]);
    await expect(loadResource()).resolves.toEqual([expect.objectContaining({ backchannelLogoutUris: [] })]);
  });

  it("checks resource ownership, active scope assignments, and the stored logout destination", async () => {
    const ownerId = crypto.randomUUID();
    const otherId = crypto.randomUUID();
    const ids = [ownerId, otherId];
    await db.insert(users).values(ids.map((id) => ({
      id, provider: "resource-integration", upstreamIssuer: "test", upstreamSubject: id, email: `${id}@example.test`,
    })));
    const backchannel = createBackchannelVerifier(db, 1000);
    const applications = createInternalApplicationService(db, config.issuer, oauth.invalidateClient, backchannel);
    const owner = {
      id: ownerId,
      permissions: [
        "BiszPortal.Applications.create",
        "BiszPortal.Applications.read.me",
        "BiszPortal.Applications.delete.me",
        "BiszPortal.ApplicationResources.manage",
        "BiszPortal.Resources.read.me",
        "BiszPortal.Resources.update.me",
        "BiszPortal.Resources.delete.me",
      ],
    };
    const settings = {
      name: "Resource test application",
      public: true,
      redirectUris: ["https://example.test/callback"],
      organizationIds: ["cbc6e1e2-a6bb-4002-bbdc-6da892a051a7"],
      requireConsent: false,
      filterMode: null,
      filterContent: [],
    };
    const { clientId } = await applications.createApplication(owner, settings);
    const resourceId = `urn:basis:api:${clientId}`;
    const othersOnly = {
      id: otherId,
      permissions: ["BiszPortal.Applications.read.others", "BiszPortal.Resources.read.others"],
    };
    const ownResource = { id: ownerId, permissions: othersOnly.permissions };
    const resourceWildcard = { id: otherId, permissions: ["BiszPortal.Resources.all"] };
    const logoutUri = `${webhookServer.baseUrl}/verify-logout`;
    const changedUri = `${webhookServer.baseUrl}/changed`;

    try {
      await expect(applications.list(othersOnly)).resolves.toContainEqual(expect.objectContaining({ clientId }));
      await expect(applications.detail(clientId, ownResource)).rejects.toMatchObject({ status: 404 });
      await expect(applications.detail(clientId, othersOnly)).resolves.toMatchObject({ role: null });
      await expect(applications.resourceDetail(resourceId, ownResource)).rejects.toMatchObject({ status: 404 });
      await expect(applications.listResources(owner)).resolves.toEqual([{ name: `${settings.name} API`, resourceId }]);
      await expect(applications.resourceDetail(resourceId, othersOnly)).resolves.toMatchObject({
        capabilities: { update: false, delete: false },
      });
      await expect(applications.setResourceLogoutUri(resourceId, othersOnly, logoutUri))
        .rejects.toMatchObject({ status: 403 });
      await expect(applications.listResources({ id: ownerId, permissions: [] })).rejects.toMatchObject({ status: 403 });

      const verifyResource = createResourceVerifier(db);
      await expect(verifyResource(resourceId, "sk-1")).resolves.toBe(false);
      const { resourceSecret: oldSecret } = await applications.rotateResourceSecret(resourceId, owner);
      await expect(verifyResource(resourceId, oldSecret)).resolves.toBe(true);
      await expect(applications.rotateResourceSecret(resourceId, othersOnly)).rejects.toMatchObject({ status: 403 });
      const { resourceSecret: newSecret } = await applications.rotateResourceSecret(resourceId, owner);
      expect(newSecret).toMatch(/^sk-[A-Za-z0-9_-]{43}$/);
      const [stored] = await db.select({ secretHash: resourceServers.secretHash }).from(resourceServers)
        .where(eq(resourceServers.audience, resourceId));
      expect(stored?.secretHash).toMatch(/^hmac-sha256:/);
      await expect(verifyResource(resourceId, oldSecret)).resolves.toBe(true);
      await db.update(resourceServers).set({ previousSecretExpiresAt: new Date(Date.now() - 1000) })
        .where(eq(resourceServers.audience, resourceId));
      await expect(verifyResource(resourceId, oldSecret)).resolves.toBe(false);
      await expect(verifyResource(resourceId, newSecret)).resolves.toBe(true);
      await expect(applications.resourceDetail(resourceId, owner)).resolves.not.toHaveProperty("resourceSecret");

      await expect(applications.updateResourceScope(resourceId, owner, {
        action: "add", scope: "test.read", upstreamScope: "Calendar.read",
      })).resolves.toMatchObject({ upstreamScopes: { "test.read": "Calendar.read" } });
      await applications.updateResourceScope(resourceId, owner, { action: "add", scope: "test.read" });
      await applications.updateResourceScope(resourceId, owner, { action: "add", scope: "test.all" });
      await applications.updateResource(clientId, owner, {
        resourceId,
        name: `${settings.name} API`,
        availableScopes: ["test.read", "test.all"],
        upstreamScopes: { "test.all": "Files.Read" },
      });
      await expect(applications.detail(clientId, owner)).resolves.toMatchObject({
        resources: [{ upstreamScopes: { "test.read": "Calendar.read", "test.all": "Files.Read" } }],
      });
      await expect(applications.updateResourceScope(resourceId, othersOnly, {
        action: "update", scope: "test.read", upstreamScope: null,
      })).rejects.toMatchObject({ status: 403 });
      await expect(applications.updateResourceScope(resourceId, owner, {
        action: "update", scope: "test.read", upstreamScope: null,
      })).resolves.toMatchObject({ upstreamScopes: { "test.read": null } });
      await expect(applications.updateResourceScope(resourceId, owner, {
        action: "update", scope: "test.missing", upstreamScope: "Calendar.read",
      })).rejects.toMatchObject({ status: 404, code: "scope_not_found" });
      await applications.updateScopes(clientId, owner, { [resourceId]: ["test.read"] });
      await expect(applications.updateResourceScope(resourceId, owner, { action: "remove", scope: "test.read" }))
        .rejects.toMatchObject({ status: 409, code: "scope_in_use" });
      await expect(applications.deleteResource(resourceId, owner)).rejects.toMatchObject({ status: 409, code: "resource_in_use" });
      await applications.updateScopes(clientId, owner, { [resourceId]: [] });
      await expect(applications.updateResourceScope(resourceId, owner, { action: "remove", scope: "test.read" }))
        .resolves.toMatchObject({ availableScopes: ["test.all"], upstreamScopes: { "test.all": "Files.Read" } });

      const internalApp = createInternalApp({ verifyResource }, createInternalUserService(db, emailDomains), {
        applications, keys, clientId: "portal", audience: config.managementPortalAudience, scope: config.managementPortalScope,
      });
      const validate = (nonce: string, hash: string, secret = newSecret) =>
        internalApp.request("/internal/backchannel/validate", {
          method: "POST",
          headers: { authorization: `Bearer ${secret}`, "x-basis-resource": encodeURIComponent(resourceId) },
          body: new URLSearchParams({ nonce, challenge_hash: hash }),
        });
      webhookServer.requests.length = 0;
      let changedCalls = 0;
      webhookResponder = (servedPath, _attempt, body) => {
        if (servedPath === "/changed") {
          changedCalls += 1;
          return changedCalls === 1 ? 200 : 202;
        }
        return body.get("action") === "test" ? 202 : 204;
      };
      const saving = applications.setResourceLogoutUri(resourceId, resourceWildcard, logoutUri);
      await vi.waitFor(() => expect(webhookServer.requests.some((entry) => entry.path === "/verify-logout")).toBe(true));
      const verificationRequest = webhookServer.requests.find((entry) => entry.path === "/verify-logout")!;
      expect(verificationRequest.body.get("action")).toBe("test");
      const nonce = verificationRequest.body.get("nonce")!;
      const hash = createHmac("sha256", newSecret)
        .update(verificationRequest.body.get("challenge")!).digest("hex");
      await expect(applications.resourceDetail(resourceId, owner)).resolves.toMatchObject({ backchannelLogoutUris: [] });
      expect((await validate(nonce, hash, oldSecret)).status).toBe(401);
      expect((await validate(nonce, "0".repeat(64))).status).toBe(400);
      expect(await backchannel.validate("wrong-audience", newSecret, nonce, hash)).toBe("invalid");
      const validation = await validate(nonce, hash);
      expect(validation.status).toBe(200);
      expect(await validation.json()).toEqual({ status: "successful" });
      await expect(saving).resolves.toEqual({ backchannelLogoutUris: [logoutUri] });
      expect((await validate(nonce, hash)).status).toBe(400);

      await expect(applications.setResourceLogoutUri(resourceId, owner, changedUri))
        .rejects.toMatchObject({ status: 502, code: "backchannel_test_failed" });
      await expect(applications.setResourceLogoutUri(resourceId, owner, changedUri))
        .rejects.toMatchObject({ status: 504, code: "backchannel_timeout" });
      const changedRequest = webhookServer.requests.filter((entry) => entry.path === "/changed").at(-1)!;
      const expiredHash = createHmac("sha256", newSecret)
        .update(changedRequest.body.get("challenge")!).digest("hex");
      const timeout = await validate(changedRequest.body.get("nonce")!, expiredHash);
      expect(timeout.status).toBe(408);
      expect(await timeout.json()).toEqual({ error: "timeout" });

      webhookServer.requests.length = 0;
      const logout = createLogoutService(db, { issueLogoutToken: vi.fn().mockResolvedValue("signed-token") });
      await expect(logout(ownerId, resourceId)).resolves.toBe("delivered");
      const delivered = webhookServer.requests.find((entry) => entry.path === "/verify-logout" && entry.body.has("logout_token"));
      expect(delivered?.body.get("logout_token")).toBe("signed-token");
      await applications.setResourceLogoutUri(resourceId, owner, null);
      await expect(logout(ownerId, resourceId)).resolves.toBe("logout_not_configured");

      await applications.deleteApplication(clientId, owner);
      await applications.deleteResource(resourceId, owner);
      await expect(applications.resourceDetail(resourceId, owner)).rejects.toMatchObject({ status: 404 });
    } finally {
      webhookResponder = () => 204;
      await db.delete(oidcClients).where(eq(oidcClients.clientId, clientId));
      await db.delete(resourceServers).where(eq(resourceServers.audience, resourceId));
      for (const id of ids) await db.delete(users).where(eq(users.id, id));
    }
  });

  it("stores permission definitions separately from client metadata", async () => {
    const [client] = await db.select({ metadata: oidcClients.metadata }).from(oidcClients).limit(1);

    expect(client?.metadata).toMatchObject({
      owners: [
        {
          id: "c6ba1588-03bb-4c61-a4e1-3c7c82e919b5",
          role: "role.ADMIN",
        },
      ],
    });
    expect(client?.metadata).not.toHaveProperty("permissions");
    await expect(db.select().from(oidcPermissions)).resolves.toEqual(expect.arrayContaining([
      expect.objectContaining({ clientId: "portal", permission: "nethack.Projects.read" }),
    ]));
  });

  it("stores application-specific defaults and starts without historical affiliations", async () => {
    const defaults = await db.select().from(defaultPermissions);
    expect(defaults).toEqual(expect.arrayContaining([
      expect.objectContaining({ applicationId: "portal", permission: "nethack.Projects.read" }),
    ]));
    await expect(db.select().from(userApplications)).resolves.toEqual([]);
  });

  it("manages default permissions atomically", async () => {
    const applications = createInternalApplicationService(
      db,
      config.issuer,
      () => undefined,
    );
    const actor = {
      id: "c6ba1588-03bb-4c61-a4e1-3c7c82e919b5",
      permissions: ["BiszPortal.ApplicationPermissions.manage", "BiszPortal.Applications.read.me"],
    };
    const selected = ["nethack.Projects.read", "integration.live-default"];

    await applications.updateDefaultPermissions("portal", actor, selected);
    await expect(applications.detail("portal", actor)).resolves.toMatchObject({
      defaultPermissions: [...selected].sort(),
    });

    await applications.updateDefaultPermissions("portal", actor, []);
    await expect(
      db.select().from(defaultPermissions).where(eq(defaultPermissions.applicationId, "portal")),
    ).resolves.toEqual([]);
    await expect(
      applications.updateDefaultPermissions("portal", actor, ["undefined.permission"]),
    ).rejects.toMatchObject({ status: 400, code: "invalid_default_permissions" });
    await expect(
      applications.updateDefaultPermissions("portal", actor, ["nethack.Projects.read", "nethack.Projects.read"]),
    ).rejects.toMatchObject({ status: 400, code: "invalid_default_permissions" });

    await applications.updateDefaultPermissions("portal", actor, ["nethack.Projects.read", ...portalScopedDefaults]);
  });

  it("seeds domains and clears user links when a suffix is deleted", async () => {
    const policies = await db.select().from(organizations);
    const suffixes = await db.select().from(emailDomainSuffixes);
    expect(policies).toEqual(expect.arrayContaining([
      expect.objectContaining({
        organizationId: "cbc6e1e2-a6bb-4002-bbdc-6da892a051a7",
        firstParty: true,
      }),
    ]));
    expect(suffixes.map((row) => row.suffix)).toEqual(expect.arrayContaining([
      "basis-global.com",
      "basischina.com",
    ]));

    const marker = crypto.randomUUID();
    const policy = await emailDomains.createPolicy({ organizationId: crypto.randomUUID(), firstParty: false });
    const suffix = await emailDomains.createSuffix({
      suffix: `${marker}.example.com`,
      organizationId: policy.id,
    });
    await expect(emailDomains.getSuffix(suffix.id)).resolves.toMatchObject({ suffix: `${marker}.example.com` });
    await emailDomains.updateSuffix(suffix.id, { suffix: `${marker}.example.org` });
    const user = await identity.upsertFromMicrosoft({
      provider: "integration-microsoft",
      issuer: "https://login.microsoftonline.com/organizations/v2.0",
      subject: marker,
      email: `person@${marker}.example.org`,
    });
    expect(user.emailSuffixId).toBe(suffix.id);

    await emailDomains.deleteSuffix(suffix.id);
    const [updated] = await db.select({ emailSuffixId: users.emailSuffixId }).from(users).where(eq(users.id, user.id));
    expect(updated?.emailSuffixId).toBeNull();
    await emailDomains.deletePolicy(policy.id);
  });

  it("issues audience-bound tokens, rejects code replay, and detects refresh reuse", async () => {
    const resourceAudience = "urn:basis:api:projects";
    const logoutUri = `${webhookServer.baseUrl}/logout`;
    const setLogoutUri = (backchannelLogoutUris: string[]) =>
      db.update(resourceServers).set({ backchannelLogoutUris })
        .where(eq(resourceServers.audience, resourceAudience));
    await setLogoutUri([]);
    const user = await identity.upsertFromMicrosoft({
      provider: "basischina-microsoft",
      issuer: "https://login.microsoftonline.com/tenant/v2.0",
      subject: "microsoft-subject",
      email: "user@basis-global.com",
      displayName: "Example User",
    });
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const started = await oauth.startAuthorization({
      initialUri: "/oauth/authorize",
      clientId: "portal",
      redirectUri: "https://portal.example.test/callback",
      responseType: "code",
      scope: "openid profile email offline_access nethack.access",
      resources: ["urn:basis:api:projects"],
      state: "state",
      nonce: "nonce",
      codeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      codeChallengeMethod: "S256",
      session: { userId: user.id, authenticatedAt: new Date() },
    });
    const redirect = new URL(await oauth.completeAuthorization(started.id));
    const code = redirect.searchParams.get("code")!;
    const exchangeRequest = {
      code,
      clientId: "portal",
      clientSecret: "portal-secret-long-enough",
      redirectUri: "https://portal.example.test/callback",
      codeVerifier: verifier,
    };
    const tokens = await oauth.exchangeAuthorizationCode(exchangeRequest);
    const access = await keys.verifyAccessToken(String(tokens.access_token));
    expect(tokens.expires_in).toBe(600);
    expect(access.exp - access.iat).toBe(600);
    const applicationTokens = await oauth.exchangeClientCredentials({
      clientId: "portal", clientSecret: "portal-secret-long-enough", resource: resourceAudience,
    });
    const applicationAccess = await keys.verifyAccessToken(applicationTokens.access_token);
    expect(applicationTokens.expires_in).toBe(600);
    expect(applicationAccess.exp - applicationAccess.iat).toBe(600);
    const expectedPortalPermissions = ["nethack.Projects.read", ...portalScopedDefaults].sort();
    expect(access).toMatchObject({
      sub: user.id,
      aud: "urn:basis:api:projects",
      client_id: "portal",
      permissions: expectedPortalPermissions,
      gty: "authorization_code",
    });
    const defaultRows = await db.select().from(userPermissions).where(eq(userPermissions.userId, user.id));
    expect(defaultRows).toEqual(expect.arrayContaining([
      expect.objectContaining({ applicationId: "portal", permission: "nethack.Projects.read" }),
    ]));

    await db.insert(defaultPermissions).values({
      applicationId: "portal",
      permission: "integration.live-default",
    }).onConflictDoNothing();
    await setLogoutUri([logoutUri]);
    const repeatPortalLogin = await oauth.startAuthorization({
      initialUri: "/oauth/authorize",
      clientId: "portal",
      redirectUri: "https://portal.example.test/callback",
      responseType: "code",
      scope: "openid profile email nethack.access",
      resources: ["urn:basis:api:projects"],
      state: "state-again",
      nonce: "nonce-again",
      codeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      codeChallengeMethod: "S256",
      session: { userId: user.id, authenticatedAt: new Date() },
    });
    const repeatCode = new URL(await oauth.completeAuthorization(repeatPortalLogin.id)).searchParams.get("code")!;
    const repeated = await oauth.exchangeAuthorizationCode({
      code: repeatCode,
      clientId: "portal",
      clientSecret: "portal-secret-long-enough",
      redirectUri: "https://portal.example.test/callback",
      codeVerifier: verifier,
    });
    const repeatAccess = await keys.verifyAccessToken(String(repeated.access_token));
    expect(repeated.expires_in).toBe(config.accessTokenLifetimeSeconds);
    expect(repeatAccess.exp - repeatAccess.iat).toBe(config.accessTokenLifetimeSeconds);
    expect(repeatAccess).toMatchObject({
      client_id: "portal",
      permissions: expectedPortalPermissions,
    });
    expect(repeated.refresh_token).toBeUndefined();
    await expect(db.select().from(authorizationSessions).where(eq(authorizationSessions.id, repeatPortalLogin.id)))
      .resolves.toEqual([expect.objectContaining({
        userId: user.id, clientId: "portal", refreshExpiresAt: null, accessTokenJti: repeatAccess.jti,
      })]);

    const otherLogin = await oauth.startAuthorization({
      initialUri: "/oauth/authorize",
      clientId: "other-app",
      redirectUri: "https://other.example.test/callback",
      responseType: "code",
      scope: "openid profile email offline_access nethack.access",
      resources: ["urn:basis:api:projects"],
      state: "other-state",
      nonce: "other-nonce",
      codeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      codeChallengeMethod: "S256",
      session: { userId: user.id, authenticatedAt: new Date() },
    });
    const otherCode = new URL(await oauth.completeAuthorization(otherLogin.id)).searchParams.get("code")!;
    const otherTokens = await oauth.exchangeAuthorizationCode({
      code: otherCode,
      clientId: "other-app",
      clientSecret: "other-app-secret-long-enough",
      redirectUri: "https://other.example.test/callback",
      codeVerifier: verifier,
    });
    await expect(keys.verifyAccessToken(String(otherTokens.access_token))).resolves.toMatchObject({
      client_id: "other-app",
      permissions: ["other.Application.read"],
    });
    // Simulate a session migrated from before access token JTIs were stored.
    await db.update(authorizationSessions).set({ accessTokenJti: null }).where(eq(authorizationSessions.id, otherLogin.id));
    await expect(oauth.exchangeRefreshToken({
      refreshToken: String(otherTokens.refresh_token),
      clientId: "other-app",
      clientSecret: "other-app-secret-long-enough",
    })).rejects.toMatchObject({ error: "invalid_grant" });
    await expect(db.select().from(refreshTokens).where(eq(refreshTokens.sessionId, otherLogin.id)))
      .resolves.toEqual([expect.objectContaining({
        tokenHash: hashToken(String(otherTokens.refresh_token)), consumedAt: null,
      })]);
    const firstRefresh = String(tokens.refresh_token);
    const refreshRequest = { refreshToken: firstRefresh, clientId: "portal", clientSecret: "portal-secret-long-enough" };
    const loadSession = () => db.select().from(authorizationSessions).where(eq(authorizationSessions.id, started.id));
    const [session] = await loadSession();
    expect(session).toMatchObject({
      userId: user.id, clientId: "portal", refreshExpiresAt: expect.any(Date), accessTokenJti: access.jti,
    });
    const beforeRefresh = Math.floor(Date.now() / 1000);
    webhookServer.requests.length = 0;
    webhookResponder = (_path, attempt) => attempt === 0 ? 500 : 204;
    const rotated = await oauth.exchangeRefreshToken(refreshRequest);
    expect(rotated.refresh_token).toEqual(expect.any(String));
    expect(rotated.refresh_token).not.toBe(firstRefresh);
    const rotatedAccess = await keys.verifyAccessToken(String(rotated.access_token));
    expect(rotated.expires_in).toBe(config.accessTokenLifetimeSeconds);
    expect(rotatedAccess.exp - rotatedAccess.iat).toBe(config.accessTokenLifetimeSeconds);
    expect(rotatedAccess.jti).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(rotatedAccess.jti).not.toBe(access.jti);
    await expect(loadSession()).resolves.toEqual([{
      ...session,
      accessTokenJti: rotatedAccess.jti,
      accessTokenExpiresAt: new Date(rotatedAccess.exp * 1000),
    }]);
    expect(webhookServer.requests).toHaveLength(1);
    expect(webhookServer.requests[0]!.path).toBe("/logout");
    const form = webhookServer.requests[0]!.body;
    expect(form.get("action")).toBe("revoke_access_token");
    expect(form.get("jti")).toBe(access.jti);
    const validAfter = Number(form.get("valid_after"));
    expect(validAfter).toBeGreaterThanOrEqual(beforeRefresh);
    expect(validAfter).toBeLessThanOrEqual(Math.floor(Date.now() / 1000));
    const { payload } = await jwtVerify(String(form.get("revocation_token")), createLocalJWKSet(keys.publicJwks), {
      issuer: config.issuer, audience: resourceAudience, typ: "at-revocation+jwt", algorithms: ["RS256"],
    });
    expect(payload).toMatchObject({ access_token_jti: access.jti, valid_after: validAfter, access_token_expires_at: access.exp });
    await expect(keys.verifyAccessToken(String(tokens.access_token))).rejects.toThrow("revoked");
    await db.update(accessTokenRevocations).set({ nextAttemptAt: new Date(0) }).where(eq(accessTokenRevocations.jti, access.jti));
    await db.update(webhookDeliveries).set({ nextAttemptAt: new Date(0) }).where(and(
      eq(webhookDeliveries.audience, resourceAudience),
      eq(webhookDeliveries.status, "pending"),
    ));
    await oauth.flushAccessTokenRevocations();
    expect(webhookServer.requests).toHaveLength(2);
    expect(webhookServer.requests[1]!.path).toBe("/logout");
    await expect(db.select().from(accessTokenRevocations).where(eq(accessTokenRevocations.jti, access.jti)))
      .resolves.toEqual([expect.objectContaining({ deliveredAt: expect.any(Date) })]);
    const sessionTokens = await db.select().from(refreshTokens).where(eq(refreshTokens.sessionId, session!.id));
    expect(sessionTokens).toHaveLength(2);
    expect(sessionTokens).toEqual(expect.arrayContaining([
      expect.objectContaining({ tokenHash: hashToken(firstRefresh), consumedAt: expect.any(Date) }),
      expect.objectContaining({ tokenHash: hashToken(String(rotated.refresh_token)), consumedAt: null }),
    ]));
    expect(rotatedAccess).toMatchObject({
      sub: user.id,
      client_id: "portal",
      gty: "refresh_token",
      permissions: expectedPortalPermissions,
    });
    await setLogoutUri([]);
    const capped = await oauth.exchangeRefreshToken({ ...refreshRequest, refreshToken: String(rotated.refresh_token) });
    const cappedAccess = await keys.verifyAccessToken(String(capped.access_token));
    expect(capped.expires_in).toBe(600);
    expect(cappedAccess.exp - cappedAccess.iat).toBe(600);
    await setLogoutUri([logoutUri]);
    await db
      .delete(defaultPermissions)
      .where(eq(defaultPermissions.applicationId, "portal"));
    await expect(
      oauth.exchangeRefreshToken({
        refreshToken: firstRefresh,
        clientId: "portal",
        clientSecret: "portal-secret-long-enough",
      }),
    ).rejects.toMatchObject({ error: "invalid_grant" });
    await expect(loadSession()).resolves.toEqual([expect.objectContaining({ revokedAt: expect.any(Date) })]);
    await expect(
      oauth.exchangeRefreshToken({
        refreshToken: String(capped.refresh_token),
        clientId: "portal",
        clientSecret: "portal-secret-long-enough",
      }),
    ).rejects.toMatchObject({ error: "invalid_grant" });
    expect(webhookServer.requests).toHaveLength(3);
    await setLogoutUri([]);
    await expect(
      oauth.exchangeAuthorizationCode({
        code,
        clientId: "portal",
        clientSecret: "portal-secret-long-enough",
        redirectUri: "https://portal.example.test/callback",
        codeVerifier: verifier,
      }),
    ).rejects.toMatchObject({ error: "invalid_grant" });
    await expect(loadSession()).resolves.toEqual([expect.objectContaining({ revokedAt: expect.any(Date) })]);
    webhookResponder = () => 204;
  });

  it("revokes an access token only for its issuing client and applies the configured grace period", async () => {
    const resource = "urn:basis:api:projects";
    const token = await keys.issueApplicationAccessToken({ clientId: "portal", resource, scopes: [] });
    const access = await keys.verifyAccessToken(token);
    webhookServer.requests.length = 0;
    webhookResponder = () => 204;
    const uri = `${webhookServer.baseUrl}/logout-grace`;
    await db.update(resourceServers).set({ backchannelLogoutUris: [uri] })
      .where(eq(resourceServers.audience, resource));
    const graceSeconds = 60;
    const withGrace = createOAuthService({ ...config, accessTokenRevocationGraceSeconds: graceSeconds }, db, keys, identity);
    try {
      await withGrace.revoke(token, "other-app", "other-app-secret-long-enough");
      expect(webhookServer.requests).toHaveLength(0);

      const start = Math.floor(Date.now() / 1000);
      await withGrace.revoke(token, "portal", "portal-secret-long-enough");
      expect(webhookServer.requests).toHaveLength(1);
      const form = webhookServer.requests[0]!.body;
      expect(form.get("jti")).toBe(access.jti);
      expect(Number(form.get("valid_after"))).toBeGreaterThanOrEqual(start + graceSeconds);
      await expect(keys.verifyAccessToken(token)).resolves.toMatchObject({ jti: access.jti });

      await db.update(accessTokenRevocations).set({ validAfter: new Date(0) }).where(eq(accessTokenRevocations.jti, access.jti));
      await expect(keys.verifyAccessToken(token)).rejects.toThrow("revoked");
      await withGrace.revoke(token, "portal", "portal-secret-long-enough");
      expect(webhookServer.requests).toHaveLength(1);
    } finally {
      await db.update(resourceServers).set({ backchannelLogoutUris: [] })
        .where(eq(resourceServers.audience, resource));
      await db.delete(accessTokenRevocations).where(eq(accessTokenRevocations.jti, access.jti));
    }
  });

  it("fans out access-token revocations and retries only failed webhooks", async () => {
    const resource = "urn:basis:api:projects";
    const first = `${webhookServer.baseUrl}/fanout-logout`;
    const second = `${webhookServer.baseUrl}/backup-logout`;
    await db.update(resourceServers).set({ backchannelLogoutUris: [first, second] })
      .where(eq(resourceServers.audience, resource));
    const token = await keys.issueApplicationAccessToken({ clientId: "portal", resource, scopes: [] });
    const access = await keys.verifyAccessToken(token);
    webhookServer.requests.length = 0;
    let backupAttempts = 0;
    webhookResponder = (path) => {
      if (path.includes("backup")) {
        backupAttempts += 1;
        return backupAttempts === 1 ? 500 : 204;
      }
      return 204;
    };
    try {
      const service = createOAuthService(config, db, keys, identity);
      await service.revoke(token, "portal", "portal-secret-long-enough");
      expect(webhookServer.requests.map((entry) => entry.path).sort())
        .toEqual(["/backup-logout", "/fanout-logout"]);

      const [pending] = await db.select().from(accessTokenRevocations)
        .where(eq(accessTokenRevocations.jti, access.jti));
      expect(pending).toMatchObject({ deliveredUris: [first], deliveredAt: null });

      await db.update(accessTokenRevocations).set({ nextAttemptAt: new Date(0) })
        .where(eq(accessTokenRevocations.jti, access.jti));
      await db.update(webhookDeliveries).set({ nextAttemptAt: new Date(0) })
        .where(and(eq(webhookDeliveries.audience, resource), eq(webhookDeliveries.status, "pending")));
      await service.flushAccessTokenRevocations();
      expect(webhookServer.requests).toHaveLength(3);
      expect(webhookServer.requests[2]!.path).toBe("/backup-logout");

      const [delivered] = await db.select().from(accessTokenRevocations)
        .where(eq(accessTokenRevocations.jti, access.jti));
      expect(delivered?.deliveredUris).toEqual(expect.arrayContaining([first, second]));
      expect(delivered?.deliveredAt).toBeInstanceOf(Date);
    } finally {
      webhookResponder = () => 204;
      await db.delete(accessTokenRevocations).where(eq(accessTokenRevocations.jti, access.jti));
      await db.delete(webhookDeliveries).where(eq(webhookDeliveries.audience, resource));
      await db.update(resourceServers).set({ backchannelLogoutUris: [] })
        .where(eq(resourceServers.audience, resource));
    }
  });

  it("moves client configuration and authorization state to a new client ID", async () => {
    const current = await getClientDetail(db, "other-app");
    const nextClientId = `renamed-${crypto.randomUUID()}`;
    const [user] = await db.select({ id: users.id }).from(users).limit(1);
    expect(user).toBeDefined();

    await db.insert(userPermissions).values({
      userId: user!.id,
      applicationId: "other-app",
      permission: "other.Application.read",
    }).onConflictDoNothing();
    await db.insert(userApplications).values({
      userId: user!.id,
      applicationId: "other-app",
    }).onConflictDoNothing();

    await applyClientEdit(db, "other-app", {
      ...current,
      clientId: nextClientId,
      newSecret: undefined,
      resourceScopes: new Map(current.resources.map((resource) => [resource, current.scopes])),
    });

    await expect(
      db.select().from(oidcClients).where(eq(oidcClients.clientId, "other-app")),
    ).resolves.toEqual([]);
    await expect(getClientDetail(db, nextClientId)).resolves.toMatchObject({
      clientId: nextClientId,
      name: current.name,
      public: current.public,
      redirectUris: current.redirectUris,
      resources: current.resources,
      organizationIds: current.organizationIds,
    });
    await expect(
      db.select().from(oidcPermissions).where(eq(oidcPermissions.clientId, nextClientId)),
    ).resolves.toEqual(expect.arrayContaining([
      expect.objectContaining({ permission: "other.Application.read" }),
    ]));
    await expect(
      db.select().from(defaultPermissions).where(eq(defaultPermissions.applicationId, nextClientId)),
    ).resolves.toEqual(expect.arrayContaining([
      expect.objectContaining({ permission: "other.Application.read" }),
    ]));
    await expect(
      db.select().from(userPermissions).where(eq(userPermissions.applicationId, nextClientId)),
    ).resolves.toEqual(expect.arrayContaining([expect.objectContaining({ userId: user!.id })]));
    await expect(
      db.select().from(userApplications).where(eq(userApplications.applicationId, nextClientId)),
    ).resolves.toEqual(expect.arrayContaining([expect.objectContaining({ userId: user!.id })]));
    await expect(
      db.select().from(oidcClientOrganizations).where(eq(oidcClientOrganizations.clientId, nextClientId)),
    ).resolves.toHaveLength(1);

    const listed = await listClients(db);
    expect(listed.some((client) => client.clientId === "other-app")).toBe(false);
    expect(listed.find((client) => client.clientId === nextClientId)).toMatchObject({
      hasSecret: true,
      updatedAt: expect.any(String),
    });
  });

  it("cancels queued webhook deliveries when a callback is removed", async () => {
    const resource = "urn:basis:api:projects";
    const first = `${webhookServer.baseUrl}/cancel-first`;
    const second = `${webhookServer.baseUrl}/cancel-second`;
    await db.update(resourceServers).set({ backchannelLogoutUris: [first, second] })
      .where(eq(resourceServers.audience, resource));
    const token = await keys.issueApplicationAccessToken({ clientId: "portal", resource, scopes: [] });
    const access = await keys.verifyAccessToken(token);
    webhookServer.requests.length = 0;
    webhookResponder = () => 500;
    try {
      const service = createOAuthService(config, db, keys, identity);
      await service.revoke(token, "portal", "portal-secret-long-enough");
      expect(webhookServer.requests).toHaveLength(2);

      await db.update(resourceServers).set({ backchannelLogoutUris: [first] })
        .where(eq(resourceServers.audience, resource));
      await db.update(webhookDeliveries).set({ nextAttemptAt: new Date(0) }).where(and(
        eq(webhookDeliveries.audience, resource),
        eq(webhookDeliveries.status, "pending"),
      ));
      await db.update(accessTokenRevocations).set({ nextAttemptAt: new Date(0) })
        .where(eq(accessTokenRevocations.jti, access.jti));
      webhookResponder = () => 204;
      await service.flushAccessTokenRevocations();

      expect(webhookServer.requests.filter((entry) => entry.path === "/cancel-second")).toHaveLength(1);
      expect(webhookServer.requests.filter((entry) => entry.path === "/cancel-first")).toHaveLength(2);
      const [cancelled] = await db.select().from(webhookDeliveries).where(and(
        eq(webhookDeliveries.audience, resource),
        eq(webhookDeliveries.uri, second),
      ));
      expect(cancelled?.status).toBe("cancelled");
      const [delivered] = await db.select().from(accessTokenRevocations)
        .where(eq(accessTokenRevocations.jti, access.jti));
      expect(delivered).toMatchObject({ deliveredUris: [first], deliveredAt: expect.any(Date) });
    } finally {
      webhookResponder = () => 204;
      await db.delete(webhookDeliveries).where(eq(webhookDeliveries.audience, resource));
      await db.delete(accessTokenRevocations).where(eq(accessTokenRevocations.jti, access.jti));
      await db.update(resourceServers).set({ backchannelLogoutUris: [] })
        .where(eq(resourceServers.audience, resource));
    }
  });

  it("delivers an earlier valid_after when a token is re-revoked during grace", async () => {
    const resource = "urn:basis:api:projects";
    const uri = `${webhookServer.baseUrl}/re-revoke`;
    await db.update(resourceServers).set({ backchannelLogoutUris: [uri] })
      .where(eq(resourceServers.audience, resource));
    const token = await keys.issueApplicationAccessToken({ clientId: "portal", resource, scopes: [] });
    const access = await keys.verifyAccessToken(token);
    webhookServer.requests.length = 0;
    webhookResponder = () => 204;
    try {
      const withGrace = createOAuthService({ ...config, accessTokenRevocationGraceSeconds: 60 }, db, keys, identity);
      await withGrace.revoke(token, "portal", "portal-secret-long-enough");
      expect(webhookServer.requests).toHaveLength(1);
      const firstValidAfter = Number(webhookServer.requests[0]!.body.get("valid_after"));

      await new Promise((resolve) => setTimeout(resolve, 1100));
      const immediate = createOAuthService({ ...config, accessTokenRevocationGraceSeconds: 0 }, db, keys, identity);
      await immediate.revoke(token, "portal", "portal-secret-long-enough");
      expect(webhookServer.requests).toHaveLength(2);
      const secondValidAfter = Number(webhookServer.requests[1]!.body.get("valid_after"));
      expect(secondValidAfter).toBeLessThan(firstValidAfter);
      const [delivered] = await db.select().from(accessTokenRevocations)
        .where(eq(accessTokenRevocations.jti, access.jti));
      expect(delivered).toMatchObject({ deliveredUris: [uri], deliveredAt: expect.any(Date) });
    } finally {
      await db.delete(webhookDeliveries).where(eq(webhookDeliveries.audience, resource));
      await db.delete(accessTokenRevocations).where(eq(accessTokenRevocations.jti, access.jti));
      await db.update(resourceServers).set({ backchannelLogoutUris: [] })
        .where(eq(resourceServers.audience, resource));
    }
  });

  it("federates login through a configured OIDC provider and links identities explicitly", async () => {
    const idp = await startMockIdp();
    const federationConfig: AppConfig = {
      ...config,
      features: { ...config.features, federation: true, accountCenter: true },
      federationProviders: [{
        id: "mockidp",
        name: "Mock IdP",
        issuer: idp.issuer,
        clientId: "mock-client",
        clientSecret: "mock-client-secret-value",
        scopes: "openid profile email",
        organizationIds: ["cbc6e1e2-a6bb-4002-bbdc-6da892a051a7"],
        autoProvision: true,
      }],
    };
    const fedSessions = createSessionService(db);
    const federationApp = createApp(
      federationConfig, oauth, keys, fedSessions, identity,
      {} as never, undefined, undefined, db,
    );
    const createdUserIds: string[] = [];
    try {
      const email = `fed-${crypto.randomUUID()}@basis-global.com`;
      const federationSubject = `fed-sub-${crypto.randomUUID()}`;
      const started = await oauth.startAuthorization({
        initialUri: "/oauth/authorize",
        clientId: "portal",
        redirectUri: "https://portal.example.test/callback",
        responseType: "code",
        scope: "openid profile email",
        resources: ["urn:basis:api:projects"],
        state: "federation-state",
        nonce: "federation-nonce",
        codeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        codeChallengeMethod: "S256",
      });
      const startResponse = await federationApp.request("/oauth/federation/mockidp/start", {
        headers: { Cookie: `basis_bridge_id=${started.interactionToken}` },
      });
      expect(startResponse.status).toBe(302);
      const authorizationUrl = new URL(startResponse.headers.get("location")!);
      expect(authorizationUrl.origin).toBe(idp.issuer);
      const state = authorizationUrl.searchParams.get("state")!;
      const nonce = authorizationUrl.searchParams.get("nonce")!;
      const code = idp.issueCode({
        nonce,
        sub: federationSubject,
        email,
        emailVerified: true,
        name: "Federated User",
      });
      const callback = await federationApp.request(
        `/oauth/callback/federation/mockidp?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`,
        { headers: { Cookie: `basis_bridge_id=${started.interactionToken}` } },
      );
      expect(callback.status).toBe(303);
      expect(callback.headers.get("location")).toBe("/oauth/authorize");
      const ssoCookie = callback.headers.getSetCookie().find((value) => value.startsWith("basis_sso="));
      expect(ssoCookie).toContain("HttpOnly");
      const [federatedUser] = await db.select().from(users).where(eq(users.email, email));
      expect(federatedUser).toMatchObject({ provider: "federation:mockidp", email });
      createdUserIds.push(federatedUser!.id);
      const [linkedIdentity] = await db.select().from(federatedIdentities).where(and(
        eq(federatedIdentities.providerId, "mockidp"),
        eq(federatedIdentities.subject, federationSubject),
      ));
      expect(linkedIdentity?.userId).toBe(federatedUser!.id);

      const replay = await federationApp.request(
        `/oauth/callback/federation/mockidp?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`,
        { headers: { Cookie: `basis_bridge_id=${started.interactionToken}` } },
      );
      expect(replay.status).toBe(303);
      expect(replay.headers.get("set-cookie") ?? "").not.toContain("basis_sso=");

      const linkEmail = `link-${crypto.randomUUID()}@basis-global.com`;
      const existingUser = await identity.upsertFromMicrosoft({
        provider: "basischina-microsoft",
        issuer: "https://login.microsoftonline.com/tenant/v2.0",
        subject: `ms-${crypto.randomUUID()}`,
        email: linkEmail,
        displayName: "Link User",
      });
      createdUserIds.push(existingUser.id);
      const ssoToken = await fedSessions.create(existingUser.id);
      const origin = new URL(config.issuer).origin;
      const linkStart = await federationApp.request("/account/linked-identities/mockidp/start", {
        method: "POST",
        headers: { Cookie: `basis_sso=${ssoToken}`, Origin: origin },
      });
      expect(linkStart.status).toBe(200);
      const { redirectTo } = await linkStart.json() as { redirectTo: string };
      const linkUrl = new URL(redirectTo);
      const linkState = linkUrl.searchParams.get("state")!;
      const linkNonce = linkUrl.searchParams.get("nonce")!;
      const linkSubject = `link-sub-${crypto.randomUUID()}`;
      const linkCode = idp.issueCode({
        nonce: linkNonce,
        sub: linkSubject,
        email: linkEmail,
        emailVerified: true,
      });
      const linkCallback = await federationApp.request(
        `/oauth/callback/federation/mockidp?code=${encodeURIComponent(linkCode)}&state=${encodeURIComponent(linkState)}`,
        { headers: { Cookie: `basis_sso=${ssoToken}` } },
      );
      expect(linkCallback.status).toBe(303);
      expect(linkCallback.headers.get("location")).toBe("/account?linked=mockidp");
      const [linked] = await db.select().from(federatedIdentities).where(and(
        eq(federatedIdentities.providerId, "mockidp"),
        eq(federatedIdentities.subject, linkSubject),
      ));
      expect(linked?.userId).toBe(existingUser.id);
      const summaryResponse = await federationApp.request("/account/summary", {
        headers: { Cookie: `basis_sso=${ssoToken}` },
      });
      expect(summaryResponse.status).toBe(200);
      const summary = await summaryResponse.json() as {
        federation: { linkedIdentities: Array<{ providerId: string; email: string; id: string }> };
      };
      expect(summary.federation.linkedIdentities).toEqual(expect.arrayContaining([
        expect.objectContaining({ providerId: "mockidp", email: linkEmail }),
      ]));
      const unlink = await federationApp.request(
        `/account/linked-identities/${linked!.id}`,
        { method: "DELETE", headers: { Cookie: `basis_sso=${ssoToken}`, Origin: origin } },
      );
      expect(unlink.status).toBe(200);
      await expect(db.select().from(federatedIdentities).where(eq(federatedIdentities.id, linked!.id)))
        .resolves.toEqual([]);
    } finally {
      for (const id of createdUserIds) await db.delete(users).where(eq(users.id, id));
      await idp.close();
    }
  });

  it("re-checks federation provider organization restrictions for login auto-provisioning", async () => {
    const idp = await startMockIdp();
    const organizationRecordId = crypto.randomUUID();
    const restrictedOrganizationId = crypto.randomUUID();
    const suffix = `restricted-${crypto.randomUUID()}.example.test`;
    const federationConfig: AppConfig = {
      ...config,
      features: { ...config.features, federation: true, accountCenter: true },
      federationProviders: [{
        id: "mockidp",
        name: "Mock IdP",
        issuer: idp.issuer,
        clientId: "mock-client",
        clientSecret: "mock-client-secret-value",
        scopes: "openid profile email",
        organizationIds: ["cbc6e1e2-a6bb-4002-bbdc-6da892a051a7"],
        autoProvision: true,
      }],
    };
    const fedSessions = createSessionService(db);
    const federationApp = createApp(
      federationConfig, oauth, keys, fedSessions, identity,
      {} as never, undefined, undefined, db,
    );
    try {
      await db.insert(organizations).values({
        id: organizationRecordId,
        organizationId: restrictedOrganizationId,
      });
      await db.insert(emailDomainSuffixes).values({
        id: crypto.randomUUID(),
        suffix,
        organizationId: organizationRecordId,
      });
      await db.insert(oidcClientOrganizations).values({
        clientId: "portal",
        organizationId: organizationRecordId,
      });
      oauth.invalidateClient("portal");
      const started = await oauth.startAuthorization({
        initialUri: "/oauth/authorize",
        clientId: "portal",
        redirectUri: "https://portal.example.test/callback",
        responseType: "code",
        scope: "openid profile email",
        resources: ["urn:basis:api:projects"],
        state: "restricted-state",
        nonce: "restricted-nonce",
        codeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        codeChallengeMethod: "S256",
      });
      const startResponse = await federationApp.request("/oauth/federation/mockidp/start", {
        headers: { Cookie: `basis_bridge_id=${started.interactionToken}` },
      });
      expect(startResponse.status).toBe(302);
      const authorizationUrl = new URL(startResponse.headers.get("location")!);
      const email = `restricted-${crypto.randomUUID()}@${suffix}`;
      const code = idp.issueCode({
        nonce: authorizationUrl.searchParams.get("nonce")!,
        sub: `restricted-sub-${crypto.randomUUID()}`,
        email,
        emailVerified: true,
      });
      const callback = await federationApp.request(
        `/oauth/callback/federation/mockidp?code=${encodeURIComponent(code)}&state=${encodeURIComponent(authorizationUrl.searchParams.get("state")!)}`,
        { headers: { Cookie: `basis_bridge_id=${started.interactionToken}` } },
      );
      expect(callback.status).toBe(303);
      expect(callback.headers.get("location")).toBe("/oauth/authorize");
      const errorCookie = callback.headers.getSetCookie()
        .find((value) => value.startsWith("basis_bridge_error="));
      const encoded = errorCookie?.match(/^basis_bridge_error=([^;]+)/)?.[1];
      const error = JSON.parse(Buffer.from(decodeURIComponent(encoded!), "base64").toString("utf8")) as { error: string };
      expect(error.error).toBe("access_denied");
      expect(callback.headers.getSetCookie().some((value) => value.startsWith("basis_sso="))).toBe(false);
      await expect(db.select().from(users).where(eq(users.email, email))).resolves.toEqual([]);
    } finally {
      await db.delete(oidcClientOrganizations).where(eq(oidcClientOrganizations.organizationId, organizationRecordId));
      await db.delete(emailDomainSuffixes).where(eq(emailDomainSuffixes.suffix, suffix));
      await db.delete(organizations).where(eq(organizations.id, organizationRecordId));
      oauth.invalidateClient("portal");
      await idp.close();
    }
  });

  it("anchors the audit chain with an external checkpoint and detects tampering", async () => {
    const audit = createAuditService(db, {
      key: deriveAuditKey(config.cookieKeys),
      verificationKeys: deriveAuditKeys(config.cookieKeys),
    });
    await audit.log({ actorType: "system", action: "integration.audit.one" });
    await audit.log({ actorType: "system", action: "integration.audit.two" });
    const checkpoint = await audit.checkpoint();
    expect(checkpoint.lastId).toBeGreaterThan(0);
    await expect(audit.verifyChain({ checkpoint: checkpoint.checkpoint }))
      .resolves.toEqual({ valid: true, checked: expect.any(Number) });
    await db.update(auditEvents).set({ metadata: { tampered: true } })
      .where(eq(auditEvents.id, checkpoint.lastId));
    expect((await audit.verifyChain({ checkpoint: checkpoint.checkpoint })).valid).toBe(false);
  });
});
