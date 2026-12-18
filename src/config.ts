import { readFile } from "node:fs/promises";
import { generateKeyPair, exportJWK, type JWK } from "jose";
import { z } from "zod";

export const DEFAULT_ORGANIZATION_ID = "cbc6e1e2-a6bb-4002-bbdc-6da892a051a7";

export const permissionDefinitionsSchema = z
  .record(z.string().trim().min(1), z.string().trim().min(1))
  .superRefine((definitions, context) => {
    const seen = new Set<string>();
    for (const key of Object.keys(definitions)) {
      const normalized = key.toLocaleLowerCase("en-US");
      if (seen.has(normalized)) {
        context.addIssue({
          code: "custom",
          path: [key],
          message: "Permission keys must be unique (case-insensitively)",
        });
      }
      seen.add(normalized);
    }
  });

export const EPHEMERAL_LOCALHOST_REDIRECT_PREFIX = "http://localhost:*";

export function isEphemeralLocalhostRedirectUri(value: string): boolean {
  if (!value.startsWith(`${EPHEMERAL_LOCALHOST_REDIRECT_PREFIX}/`)) return false;
  const path = value.slice(EPHEMERAL_LOCALHOST_REDIRECT_PREFIX.length);
  return !path.includes("?") && !path.includes("#");
}

const redirectUriSchema = z.string().refine(
  (value) => {
    if (isEphemeralLocalhostRedirectUri(value)) return true;
    try {
      const url = new URL(value);
      return (url.protocol === "http:" || url.protocol === "https:") &&
        !url.username && !url.password;
    } catch {
      return false;
    }
  },
  "Redirect URI must be an http or https URL or an ephemeral localhost URI such as http://localhost:*/auth/callback",
);

const clientBaseSchema = z.object({
  clientId: z.string().min(1),
  name: z.string().min(1).optional(),
  clientSecret: z.string().min(16).optional(),
  redirectUris: z.array(redirectUriSchema).min(1),
  postLogoutRedirectUris: z.array(redirectUriSchema).optional(),
  public: z.boolean().default(false),
  // OIDC identity and refresh-token scopes are public. This list controls
  // only resource-owned scopes.
  scopes: z.array(z.string().min(1)).default([]),
  resourceScopes: z.record(z.string().min(1), z.array(z.string().min(1))).optional(),
  // Permission definitions belong to this application and validate its grants.
  permissions: permissionDefinitionsSchema.default({}),
  defaultPermissions: z.array(z.string().trim().min(1)).default([]),
  resources: z.array(z.string().min(1)).min(1, "Each client must use at least one resource"),
  mtlsCertificateThumbprints: z.array(
    z.string().regex(/^[a-fA-F0-9]{64}$/, "mTLS certificate thumbprints must be SHA-256 hex"),
  ).max(10).transform((values) => values.map((value) => value.toLowerCase())).optional(),
  jwks: z.object({
    keys: z.array(z.record(z.string(), z.unknown())).min(1).max(16),
  }).optional(),
  requireConsent: z.boolean().default(true),
  filterMode: z.enum(["whitelist", "blacklist"]).nullable().default(null),
  filterContent: z.array(z.string().min(1).transform((value) => value.trim().toLowerCase())).default([]),
  organizationIds: z.array(z.uuid()).min(1).refine(
    (values) => new Set(values).size === values.length,
    "Organization IDs must be unique",
  ).default([DEFAULT_ORGANIZATION_ID]),
});

function validateEphemeralRedirectUris(
  client: {
    public: boolean;
    redirectUris: string[];
    permissions: Record<string, string>;
    defaultPermissions: string[];
  },
  context: z.RefinementCtx,
): void {
  if (!client.public) {
    client.redirectUris.forEach((redirectUri, index) => {
      if (isEphemeralLocalhostRedirectUri(redirectUri)) {
        context.addIssue({
          code: "custom",
          path: ["redirectUris", index],
          message: "Ephemeral localhost redirect URIs are only supported for public clients",
        });
      }
    });
  }
  const defined = new Set(Object.keys(client.permissions));
  const seenDefaults = new Set<string>();
  client.defaultPermissions.forEach((permission, index) => {
    if (!defined.has(permission)) {
      context.addIssue({
        code: "custom",
        path: ["defaultPermissions", index],
        message: "Default permissions must be explicitly defined by this client",
      });
    }
    if (seenDefaults.has(permission)) {
      context.addIssue({
        code: "custom",
        path: ["defaultPermissions", index],
        message: "Default permissions must be unique",
      });
    }
    seenDefaults.add(permission);
  });
}

export const clientSchema = clientBaseSchema.superRefine(validateEphemeralRedirectUris);
export const clientInputSchema = clientBaseSchema
  .omit({ clientId: true })
  .superRefine(validateEphemeralRedirectUris);

export const backchannelLogoutUriSchema = z.url({ protocol: /^https?$/ }).refine((value) => {
  const url = new URL(value);
  const allowedTransport = url.protocol === "https:" || url.hostname === "localhost";
  return allowedTransport && !url.username && !url.password && !url.href.includes("#");
}, "Back-channel logout URI must use HTTPS or http://localhost, without credentials or a fragment");

export const resourceSchema = z.object({
  audience: z.string().min(1),
  name: z.string().trim().min(1).optional(),
  scopes: z.array(z.string().min(1)).default([]),
  backchannelLogoutUris: z.array(backchannelLogoutUriSchema).max(10).optional(),
  // Legacy single-URL form; prefer backchannelLogoutUris.
  backchannelLogoutUri: backchannelLogoutUriSchema.nullable().optional(),
});

export const federationProviderSchema = z.object({
  id: z.string().trim().regex(/^[a-z0-9][a-z0-9-]{1,39}$/, "Provider IDs must be lowercase letters, digits, or hyphens"),
  name: z.string().trim().min(1).max(80),
  issuer: z.url(),
  clientId: z.string().min(1),
  clientSecret: z.string().min(16),
  scopes: z.string().trim().min(1).default("openid profile email"),
  organizationIds: z.array(z.uuid()).min(1).optional(),
  autoProvision: z.boolean().default(false),
});

export type FederationProvider = z.infer<typeof federationProviderSchema>;

const bootstrapGrantSchema = z.object({
  email: z.email().transform((email) => email.toLowerCase()),
  applicationId: z.string().min(1),
  permissions: z.array(z.string().min(1)),
});

const optionalJsonArray = z.preprocess(
  (value) => value === "" ? undefined : value,
  z.string().default("[]"),
);

const booleanFlag = z.preprocess(
  (value) => {
    if (value === undefined || value === "") return false;
    if (typeof value === "string") {
      const normalized = value.trim().toLowerCase();
      if (["1", "true", "yes", "on"].includes(normalized)) return true;
      if (["0", "false", "no", "off"].includes(normalized)) return false;
    }
    return value;
  },
  z.boolean(),
);

const nonNegativeInt = (fallback: number) => z.coerce.number().int().nonnegative().default(fallback);
const positiveInt = (fallback: number) => z.coerce.number().int().positive().default(fallback);

const environmentSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  PORT: z.coerce.number().int().positive().default(3000),
  DATABASE_URL: z.string().min(1),
  DATABASE_POOL_MAX: positiveInt(10),
  DATABASE_POOL_IDLE_TIMEOUT_MS: nonNegativeInt(10_000),
  DATABASE_CONNECTION_TIMEOUT_MS: positiveInt(5_000),
  DATABASE_STATEMENT_TIMEOUT_MS: nonNegativeInt(0),
  INTERNAL_API_HOST: z.string().min(1).default("127.0.0.1"),
  INTERNAL_API_PORT: z.coerce.number().int().positive().default(3001),
  INTERNAL_USER_WRITE_RESOURCES_JSON: optionalJsonArray,
  INTERNAL_USER_READ_RESOURCES_JSON: optionalJsonArray,
  TRUSTED_PROXY_CIDRS: z.string().default("127.0.0.1/8,::1/128"),
  OUTBOUND_PRIVATE_ALLOWLIST: z.string().default(""),
  MTLS_CLIENT_CERT_HEADER: z.string().regex(/^[a-z0-9-]+$/i).max(64).optional(),
  MANAGEMENT_PORTAL_CLIENT_ID: z.string().min(1),
  MANAGEMENT_PORTAL_AUDIENCE: z.string().min(1),
  MANAGEMENT_PORTAL_SCOPE: z.string().min(1).default("noesis.access"),
  ACCESS_TOKEN_LIFETIME_MS: z.coerce.number().int().positive().multipleOf(1000).default(60 * 60 * 1000),
  ACCESS_TOKEN_REVOCATION_GRACE_SECONDS: z.coerce.number().int().nonnegative().default(0),
  SESSION_IDLE_TIMEOUT_MS: positiveInt(12 * 60 * 60 * 1000),
  SESSION_ABSOLUTE_MAX_MS: positiveInt(30 * 24 * 60 * 60 * 1000),
  OIDC_ISSUER: z.url().transform((issuer) => issuer.replace(/\/$/, "")),
  OIDC_COOKIE_KEYS: z.string().min(32),
  OIDC_JWKS_JSON: z.string().optional(),
  OIDC_JWKS_FILE: z.string().optional(),
  OIDC_CLIENTS_JSON: optionalJsonArray,
  OIDC_RESOURCES_JSON: optionalJsonArray,
  FEDERATION_PROVIDERS_JSON: optionalJsonArray,
  BOOTSTRAP_PERMISSION_GRANTS_JSON: optionalJsonArray,
  MICROSOFT_ISSUER: z.url().optional(),
  MICROSOFT_CLIENT_ID: z.string().min(1).optional(),
  MICROSOFT_CLIENT_SECRET: z.string().min(1).optional(),
  FEATURE_PASSKEYS: booleanFlag,
  FEATURE_RECOVERY_CODES: booleanFlag,
  FEATURE_PREPROVISIONING: booleanFlag,
  FEATURE_ACCOUNT_CENTER: booleanFlag,
  FEATURE_STEP_UP: booleanFlag,
  FEATURE_FEDERATION: booleanFlag,
  FEATURE_DPOP: booleanFlag,
  FEATURE_PAR: booleanFlag,
  FEATURE_JAR: booleanFlag,
  FEATURE_CLIENT_ASSERTIONS: booleanFlag,
  FEATURE_INTROSPECTION: booleanFlag,
  AUDIT_RETENTION_DAYS: positiveInt(365),
  STEP_UP_MAX_AGE_SECONDS: positiveInt(300),
  WEBHOOK_OUTBOX_MAX_ATTEMPTS: positiveInt(10),
});

export type ClientSeed = z.infer<typeof clientSchema>;
export type ResourceSeed = z.infer<typeof resourceSchema>;
export type PermissionDefinitions = z.infer<typeof permissionDefinitionsSchema>;
export type BootstrapPermissionGrant = z.infer<typeof bootstrapGrantSchema>;

export function configuredLogoutUris(resource: ResourceSeed): string[] | undefined {
  if (resource.backchannelLogoutUris !== undefined) {
    if (resource.backchannelLogoutUris.length > 10) {
      throw new Error(`Resource ${resource.audience} may configure at most 10 backchannel logout URIs`);
    }
    return [...new Set(resource.backchannelLogoutUris)];
  }
  if (resource.backchannelLogoutUri === null) return [];
  if (resource.backchannelLogoutUri !== undefined) return [resource.backchannelLogoutUri];
  return undefined;
}

export const DEVELOPMENT_DEMO_CLIENT_ID = "basis-auth-dev-demo";
export const DEVELOPMENT_DEMO_PATH = "/dev/demo";
export const DEVELOPMENT_DEMO_CALLBACK_PATH = `${DEVELOPMENT_DEMO_PATH}/callback`;

function developmentDemoConfiguration(issuer: string): {
  client: ClientSeed;
  resource: ResourceSeed;
} {
  const audience = `${issuer}${DEVELOPMENT_DEMO_PATH}`;
  return {
    client: {
      clientId: DEVELOPMENT_DEMO_CLIENT_ID,
      name: "basis-auth development demo",
      redirectUris: [`${issuer}${DEVELOPMENT_DEMO_CALLBACK_PATH}`],
      public: true,
      scopes: [],
      resourceScopes: { [audience]: [] },
      permissions: {},
      defaultPermissions: [],
      resources: [audience],
      requireConsent: true,
      filterMode: null,
      filterContent: [],
      organizationIds: [DEFAULT_ORGANIZATION_ID],
    },
    resource: { audience, name: "Basis Auth development demo", scopes: [] },
  };
}

export interface FeatureFlags {
  passkeys: boolean;
  recoveryCodes: boolean;
  preprovisioning: boolean;
  accountCenter: boolean;
  stepUp: boolean;
  federation: boolean;
  dpop: boolean;
  par: boolean;
  jar: boolean;
  clientAssertions: boolean;
  introspection: boolean;
}

export interface AppConfig {
  environment: "development" | "test" | "production";
  port: number;
  databaseUrl: string;
  databasePoolMax: number;
  databasePoolIdleTimeoutMs: number;
  databaseConnectionTimeoutMs: number;
  databaseStatementTimeoutMs: number;
  internalApiHost: string;
  internalApiPort: number;
  internalUserWriteResources: string[];
  internalUserReadResources: string[];
  trustedProxyCidrs: string[];
  outboundPrivateAllowlist: string;
  mtlsClientCertHeader?: string;
  managementPortalClientId: string;
  managementPortalAudience: string;
  managementPortalScope: string;
  accessTokenLifetimeSeconds: number;
  accessTokenRevocationGraceSeconds: number;
  sessionIdleTimeoutMs: number;
  sessionAbsoluteMaxMs: number;
  issuer: string;
  cookieKeys: string[];
  jwks: { keys: JWK[] };
  clients: ClientSeed[];
  resources: ResourceSeed[];
  bootstrapPermissionGrants: BootstrapPermissionGrant[];
  federationProviders: FederationProvider[];
  microsoft?: {
    issuer: string;
    clientId: string;
    clientSecret: string;
  };
  features: FeatureFlags;
  auditRetentionDays: number;
  stepUpMaxAgeSeconds: number;
  webhookOutboxMaxAttempts: number;
}

function parseJson<T>(name: string, value: string, schema: z.ZodType<T>): T {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new Error(`${name} must contain valid JSON`);
  }
  return schema.parse(parsed);
}

async function loadJwks(env: z.infer<typeof environmentSchema>): Promise<{ keys: JWK[] }> {
  let raw = env.OIDC_JWKS_JSON;
  if (!raw && env.OIDC_JWKS_FILE) raw = await readFile(env.OIDC_JWKS_FILE, "utf8");

  if (raw) {
    return parseJson(
      "OIDC_JWKS_JSON",
      raw,
      z.object({ keys: z.array(z.record(z.string(), z.unknown())).min(1) }),
    ) as { keys: JWK[] };
  }

  if (env.NODE_ENV === "production") {
    throw new Error("OIDC_JWKS_JSON or OIDC_JWKS_FILE is required in production");
  }

  const { privateKey } = await generateKeyPair("RS256", { extractable: true });
  const jwk = await exportJWK(privateKey);
  jwk.use = "sig";
  jwk.alg = "RS256";
  jwk.kid = crypto.randomUUID();
  return { keys: [jwk] };
}

export async function loadConfig(source: NodeJS.ProcessEnv = process.env): Promise<AppConfig> {
  const env = environmentSchema.parse(source);
  const issuerUrl = new URL(env.OIDC_ISSUER);
  if (issuerUrl.pathname !== "/" || issuerUrl.search || issuerUrl.hash) {
    throw new Error("OIDC_ISSUER must be an origin without a path, query, or fragment");
  }
  const issuerHost = issuerUrl.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (
    env.NODE_ENV === "production" &&
    !issuerUrl.protocol.startsWith("https")
  ) {
    throw new Error("OIDC_ISSUER must use HTTPS in production");
  }
  if (env.MICROSOFT_ISSUER && env.NODE_ENV === "production") {
    const microsoftIssuer = new URL(env.MICROSOFT_ISSUER);
    if (microsoftIssuer.protocol !== "https:") {
      throw new Error("MICROSOFT_ISSUER must use HTTPS in production");
    }
  }
  if (env.NODE_ENV === "production") {
    try {
      const databaseUrl = new URL(env.DATABASE_URL);
      const host = databaseUrl.hostname.toLowerCase();
      const local = host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host === "::1";
      if (!local && !["require", "verify-ca", "verify-full"].includes(databaseUrl.searchParams.get("sslmode") ?? "")) {
        throw new Error("DATABASE_URL must enable TLS with sslmode=require, verify-ca, or verify-full in production");
      }
    } catch (error) {
      if (error instanceof Error && error.message.includes("DATABASE_URL")) throw error;
      throw new Error("DATABASE_URL must be a valid PostgreSQL URL");
    }
  }
  if (env.NODE_ENV === "development" && issuerHost !== "localhost" && issuerHost !== "127.0.0.1" && issuerHost !== "::1") {
    throw new Error(
      `OIDC_ISSUER points at ${issuerHost} but NODE_ENV is development: development cookie settings ` +
        "(Domain=localhost) only work with a localhost issuer and browsers drop every session otherwise. " +
        "Set NODE_ENV=production with production secrets.",
    );
  }
  const microsoftValues = [
    env.MICROSOFT_ISSUER,
    env.MICROSOFT_CLIENT_ID,
    env.MICROSOFT_CLIENT_SECRET,
  ];
  const hasSomeMicrosoftConfig = microsoftValues.some(Boolean);
  const hasAllMicrosoftConfig = microsoftValues.every(Boolean);
  if (hasSomeMicrosoftConfig && !hasAllMicrosoftConfig) {
    throw new Error(
      "MICROSOFT_ISSUER, MICROSOFT_CLIENT_ID, and MICROSOFT_CLIENT_SECRET must be set together",
    );
  }
  if (env.NODE_ENV === "production" && !hasAllMicrosoftConfig) {
    throw new Error("Microsoft OIDC configuration is required in production");
  }

  const clients = parseJson("OIDC_CLIENTS_JSON", env.OIDC_CLIENTS_JSON, z.array(clientSchema));
  const weakSecretPattern = /^(?:1234567890123456|change-?me|changeme|replace-with|placeholder|secret)/i;
  for (const client of clients) {
    if (client.public && client.clientSecret) {
      throw new Error(`Public client ${client.clientId} must not define a client secret`);
    }
    if (!client.public && !client.clientSecret) {
      throw new Error(`Confidential client ${client.clientId} requires a client secret`);
    }
    if (env.NODE_ENV === "production" && client.clientSecret && weakSecretPattern.test(client.clientSecret)) {
      throw new Error(`Client ${client.clientId} uses a placeholder or example client secret`);
    }
    if (client.filterMode === null && client.filterContent.length > 0) {
      throw new Error(`Client ${client.clientId} requires filterMode when filterContent is set`);
    }
  }

  const resources = parseJson(
    "OIDC_RESOURCES_JSON",
    env.OIDC_RESOURCES_JSON,
    z.array(resourceSchema),
  );
  if (env.NODE_ENV === "development") {
    if (clients.some((client) => client.clientId === DEVELOPMENT_DEMO_CLIENT_ID)) {
      throw new Error(`${DEVELOPMENT_DEMO_CLIENT_ID} is reserved for the development demo client`);
    }
    const demoAudience = `${env.OIDC_ISSUER}${DEVELOPMENT_DEMO_PATH}`;
    if (resources.some((resource) => resource.audience === demoAudience)) {
      throw new Error(`${demoAudience} is reserved for the development demo resource`);
    }
  }
  const knownResources = new Set(resources.map((resource) => resource.audience));
  for (const configuredClient of clients) {
    for (const resource of configuredClient.resources) {
      if (!knownResources.has(resource)) {
        throw new Error(`Client ${configuredClient.clientId} references unknown resource ${resource}`);
      }
    }
    const resourceScopes = configuredClient.resourceScopes ?? Object.fromEntries(
      configuredClient.resources.map((resource) => [resource, configuredClient.scopes]),
    );
    for (const [audience, scopes] of Object.entries(resourceScopes)) {
      if (!configuredClient.resources.includes(audience)) {
        throw new Error(`Client ${configuredClient.clientId} declares scopes for an unclaimed resource`);
      }
      const resource = resources.find((candidate) => candidate.audience === audience);
      if (!resource || scopes.some((scope) => !resource.scopes.includes(scope))) {
        throw new Error(`Client ${configuredClient.clientId} declares scopes not registered by its resource ${audience}`);
      }
    }
  }

  const federationProviders = parseJson(
    "FEDERATION_PROVIDERS_JSON",
    env.FEDERATION_PROVIDERS_JSON,
    z.array(federationProviderSchema),
  );
  if (new Set(federationProviders.map((provider) => provider.id)).size !== federationProviders.length) {
    throw new Error("FEDERATION_PROVIDERS_JSON must use unique provider IDs");
  }
  for (const provider of federationProviders) {
    const providerIssuer = new URL(provider.issuer);
    if (env.NODE_ENV === "production" && providerIssuer.protocol !== "https:") {
      throw new Error(`Federation provider ${provider.id} must use an HTTPS issuer in production`);
    }
    if (!provider.scopes.split(/\s+/).includes("openid")) {
      throw new Error(`Federation provider ${provider.id} must request the openid scope`);
    }
    if (env.NODE_ENV === "production" && weakSecretPattern.test(provider.clientSecret)) {
      throw new Error(`Federation provider ${provider.id} uses a placeholder client secret`);
    }
  }
  const cookieKeys = env.OIDC_COOKIE_KEYS.split(",").map((value) => value.trim());
  if (cookieKeys.some((key) => key.length < 32)) {
    throw new Error("Every OIDC cookie key must be at least 32 characters");
  }
  const placeholderPattern = /replace-with|changeme|change-me|your-.+-here|placeholder/i;
  if (env.NODE_ENV !== "development" && cookieKeys.some((key) => placeholderPattern.test(key))) {
    throw new Error("OIDC_COOKIE_KEYS must be replaced with real randomly generated values");
  }
  if (env.NODE_ENV === "development" && cookieKeys.some((key) => placeholderPattern.test(key))) {
    console.warn("OIDC_COOKIE_KEYS still use placeholder values; replace them before any shared deployment");
  }
  if (env.NODE_ENV === "production" && cookieKeys.length < 2) {
    throw new Error("At least two OIDC cookie keys are required in production");
  }
  if (env.NODE_ENV === "production") {
    if (new Set(cookieKeys).size !== cookieKeys.length) {
      throw new Error("OIDC_COOKIE_KEYS must not contain duplicates");
    }
    if (cookieKeys.some((key) => new Set(key).size < 8)) {
      throw new Error("OIDC_COOKIE_KEYS entries must contain sufficient character diversity");
    }
  }

  const developmentDemo = env.NODE_ENV === "development"
    ? developmentDemoConfiguration(env.OIDC_ISSUER)
    : undefined;

  return {
    environment: env.NODE_ENV,
    port: env.PORT,
    databaseUrl: env.DATABASE_URL,
    databasePoolMax: env.DATABASE_POOL_MAX,
    databasePoolIdleTimeoutMs: env.DATABASE_POOL_IDLE_TIMEOUT_MS,
    databaseConnectionTimeoutMs: env.DATABASE_CONNECTION_TIMEOUT_MS,
    databaseStatementTimeoutMs: env.DATABASE_STATEMENT_TIMEOUT_MS,
    internalApiHost: env.INTERNAL_API_HOST,
    internalApiPort: env.INTERNAL_API_PORT,
    internalUserWriteResources: parseJson(
      "INTERNAL_USER_WRITE_RESOURCES_JSON",
      env.INTERNAL_USER_WRITE_RESOURCES_JSON,
      z.array(z.string().min(1)),
    ),
    internalUserReadResources: parseJson(
      "INTERNAL_USER_READ_RESOURCES_JSON",
      env.INTERNAL_USER_READ_RESOURCES_JSON,
      z.array(z.string().min(1)),
    ),
    trustedProxyCidrs: env.TRUSTED_PROXY_CIDRS.split(",").map((value) => value.trim()).filter(Boolean),
    outboundPrivateAllowlist: env.OUTBOUND_PRIVATE_ALLOWLIST,
    mtlsClientCertHeader: env.MTLS_CLIENT_CERT_HEADER,
    managementPortalClientId: env.MANAGEMENT_PORTAL_CLIENT_ID,
    managementPortalAudience: env.MANAGEMENT_PORTAL_AUDIENCE,
    managementPortalScope: env.MANAGEMENT_PORTAL_SCOPE,
    accessTokenLifetimeSeconds: env.ACCESS_TOKEN_LIFETIME_MS / 1000,
    accessTokenRevocationGraceSeconds: env.ACCESS_TOKEN_REVOCATION_GRACE_SECONDS,
    sessionIdleTimeoutMs: env.SESSION_IDLE_TIMEOUT_MS,
    sessionAbsoluteMaxMs: env.SESSION_ABSOLUTE_MAX_MS,
    issuer: env.OIDC_ISSUER,
    cookieKeys,
    jwks: await loadJwks(env),
    clients: developmentDemo ? [...clients, developmentDemo.client] : clients,
    resources: developmentDemo ? [...resources, developmentDemo.resource] : resources,
    bootstrapPermissionGrants: parseJson(
      "BOOTSTRAP_PERMISSION_GRANTS_JSON",
      env.BOOTSTRAP_PERMISSION_GRANTS_JSON,
      z.array(bootstrapGrantSchema),
    ),
    federationProviders,
    microsoft: hasAllMicrosoftConfig
      ? {
          issuer: env.MICROSOFT_ISSUER!,
          clientId: env.MICROSOFT_CLIENT_ID!,
          clientSecret: env.MICROSOFT_CLIENT_SECRET!,
        }
      : undefined,
    features: {
      passkeys: env.FEATURE_PASSKEYS,
      recoveryCodes: env.FEATURE_RECOVERY_CODES,
      preprovisioning: env.FEATURE_PREPROVISIONING,
      accountCenter: env.FEATURE_ACCOUNT_CENTER,
      stepUp: env.FEATURE_STEP_UP,
      federation: env.FEATURE_FEDERATION,
      dpop: env.FEATURE_DPOP,
      par: env.FEATURE_PAR,
      jar: env.FEATURE_JAR,
      clientAssertions: env.FEATURE_CLIENT_ASSERTIONS,
      introspection: env.FEATURE_INTROSPECTION,
    },
    auditRetentionDays: env.AUDIT_RETENTION_DAYS,
    stepUpMaxAgeSeconds: env.STEP_UP_MAX_AGE_SECONDS,
    webhookOutboxMaxAttempts: env.WEBHOOK_OUTBOX_MAX_ATTEMPTS,
  };
}
