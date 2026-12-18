import "dotenv/config";
import { serve } from "@hono/node-server";
import { createAuditService, deriveAuditKeys } from "./audit.js";
import { createApp } from "./app.js";
import { configuredLogoutUris, loadConfig } from "./config.js";
import { createDatabase } from "./database/client.js";
import { createEmailDomainService } from "./database/emailDomains.js";
import { migrateDatabase } from "./database/migrate.js";
import { assertNoLegacyBootstrapSecrets, seedConfiguration } from "./database/seed.js";
import { createIdentityService } from "./identity.js";
import { runMaintenance } from "./maintenance.js";
import { createMicrosoftService } from "./microsoft.js";
import { createKeyService } from "./oauth/keys.js";
import { createLogoutService } from "./oauth/logout.js";
import { createWebhookOutbox } from "./oauth/webhook-outbox.js";
import { createOAuthService } from "./oauth/service.js";
import { createSessionService } from "./oauth/sessions.js";
import { createInternalUserService } from "./internal/users.js";
import { createInternalApp } from "./internal/app.js";
import { createResourceAuthenticator } from "./internal/resource-auth.js";
import { createInternalApplicationService, InternalApplicationError } from "./internal/applications.js";
import { serverIdentity } from "./serverIdentity.js";

const config = await loadConfig();
const startupIdentity = serverIdentity(config.environment, config.databaseUrl);
const database = startupIdentity.database
  ? `${startupIdentity.database.host}:${startupIdentity.database.port}/${startupIdentity.database.database ?? "unknown"}`
  : "unknown";
console.log(
  `basis-auth ${startupIdentity.version} (${startupIdentity.commit ?? "commit unknown"}) database ${database} pid ${startupIdentity.pid} started ${startupIdentity.startedAt}`,
);
await migrateDatabase(config.databaseUrl);
const { db, pool } = createDatabase(config.databaseUrl, {
  poolMax: config.databasePoolMax,
  idleTimeoutMs: config.databasePoolIdleTimeoutMs,
  connectionTimeoutMs: config.databaseConnectionTimeoutMs,
  statementTimeoutMs: config.databaseStatementTimeoutMs,
});
await assertNoLegacyBootstrapSecrets(db);
if (config.environment === "production" && !process.env.BASIS_RESOURCE_ROOT_USER_ID) {
  throw new Error("BASIS_RESOURCE_ROOT_USER_ID is required in production so seeded clients have an explicit owner");
}
await seedConfiguration(db, config.clients, config.resources, {
  clientId: config.managementPortalClientId,
  resourceRootUserId: process.env.BASIS_RESOURCE_ROOT_USER_ID || undefined,
  trustedResourceAudiences: config.internalUserReadResources,
});
const emailDomains = createEmailDomainService(db);
const identity = createIdentityService(
  db,
  emailDomains,
  config.bootstrapPermissionGrants,
);
const keys = await createKeyService(config, identity, db);
const derivedAuditKeys = deriveAuditKeys(config.cookieKeys);
const audit = createAuditService(db, {
  key: derivedAuditKeys[0]!,
  verificationKeys: derivedAuditKeys,
  retentionDays: config.auditRetentionDays,
});
const sessions = createSessionService(db, {
  idleTimeoutMs: config.sessionIdleTimeoutMs,
  absoluteMaxMs: config.sessionAbsoluteMaxMs,
});
const oauth = createOAuthService(config, db, keys, identity);
const microsoft = createMicrosoftService(config, db, identity);
const internalUsers = createInternalUserService(db, emailDomains, {
  accessTokenRevocationGraceSeconds: config.accessTokenRevocationGraceSeconds,
});
const internalApplications = createInternalApplicationService(db, config.issuer, oauth.invalidateClient);
const webhookOutbox = createWebhookOutbox(db, keys, {
  maxAttempts: config.webhookOutboxMaxAttempts,
});
const app = createApp(
  config,
  oauth,
  keys,
  sessions,
  identity,
  microsoft,
  audit,
  async () => {
    await pool.query("select 1");
    return true;
  },
  db,
);
const resourceAuthentication = createResourceAuthenticator(db, config.internalUserReadResources);
const internalApp = createInternalApp({
  verifyResource: resourceAuthentication.verifyResource,
  canReadUsers: resourceAuthentication.canReadUsers,
  userWriteResources: config.internalUserWriteResources,
}, internalUsers, {
  applications: internalApplications,
  keys,
  clientId: config.managementPortalClientId,
  audience: config.managementPortalAudience,
  scope: config.managementPortalScope,
  sessions: oauth,
  stepUpMaxAgeSeconds: config.features.stepUp ? config.stepUpMaxAgeSeconds : undefined,
  permissionsForActor: (userId) => identity.permissionsFor(userId, config.managementPortalClientId),
  preprovisioningEnabled: config.features.preprovisioning,
  outbox: webhookOutbox,
}, createLogoutService(db, keys, { outbox: webhookOutbox }), audit);

const server = serve({ fetch: app.fetch, port: config.port }, () => {
  console.log(`basis-auth listening on port ${config.port} for ${config.issuer} (pid ${process.pid})`);
  if (config.environment === "development") {
    console.log(`OIDC demo: ${config.issuer}/dev/demo`);
  }
});
const internalServer = serve(
  { fetch: internalApp.fetch, hostname: config.internalApiHost, port: config.internalApiPort },
  () => {
    console.log(`basis-auth internal API listening on http://${config.internalApiHost}:${config.internalApiPort} (pid ${process.pid})`);
    void reconcileConfiguredLogoutUris();
  },
);

let revocationFlush: Promise<void> | undefined;
function flushRevocations() {
  revocationFlush ??= oauth.flushAccessTokenRevocations()
    .catch(() => console.warn("Could not process pending access token revocations"))
    .finally(() => { revocationFlush = undefined; });
}
const revocationTimer = setInterval(flushRevocations, 5000).unref();
flushRevocations();
const maintenanceTimer = setInterval(() => {
  void runMaintenance(db, { auditRetentionDays: config.auditRetentionDays })
    .catch(() => console.warn("Could not run database maintenance"));
}, 60 * 60 * 1000).unref();

async function reconcileConfiguredLogoutUris() {
  for (const resource of config.resources) {
    const uris = configuredLogoutUris(resource);
    if (!uris?.length) continue;
    try {
      await internalApplications.reconcileConfiguredLogoutUris(resource.audience, uris);
    } catch (error) {
      const reason = error instanceof InternalApplicationError ? error.message : "Verification could not be completed";
      console.warn("Configured logout webhooks were not saved", resource.audience, reason);
    }
  }
}

async function shutdown(signal: string) {
  console.log(`Received ${signal}; shutting down`);
  clearInterval(revocationTimer);
  clearInterval(maintenanceTimer);
  await Promise.all([
    new Promise<void>((resolve) => server.close(() => resolve())),
    new Promise<void>((resolve) => internalServer.close(() => resolve())),
  ]);
  await revocationFlush;
  await pool.end();
  process.exit(0);
}

process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));
