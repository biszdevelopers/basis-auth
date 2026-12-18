import { randomBytes } from "node:crypto";
import { and, eq, inArray, notInArray, or, sql } from "drizzle-orm";
import { hashSecret, verifySecret } from "../security/secret-hash.js";
import type { ClientSeed, PermissionDefinitions, ResourceSeed } from "../config.js";
import { configuredLogoutUris } from "../config.js";
import type { Database } from "./client.js";
import { replaceResourceScopes } from "./resource-scopes.js";
import { defaultPermissions, oidcClientOrganizations, oidcClients, oidcPermissions, organizations, resourceServers, users } from "./schema.js";
import { portalScopedDefaults, portalScopedDefinitions, retiredPortalPermissions } from "../internal/portal-permissions.js";

const defaultClientOwnerId = "c6ba1588-03bb-4c61-a4e1-3c7c82e919b5";
export const LEGACY_BOOTSTRAP_RESOURCE_HASH =
  "scrypt:QVKYqX9NmjkoFbUQPnvCFQ:n1YzbC-n4aSwmrru5PNimc4UcGexLBVVGssdT3ivK7BljJs3dZUBQq6BMEPDT74ycM_7W_QCF6_bPFuN9YMvxg";
export const LEGACY_BOOTSTRAP_RESOURCE_SECRET = "sk-1";

export interface ClientOwner {
  id: string;
  role: "role.ADMIN" | "role.GENERAL";
}

export async function hashClientSecret(secret: string): Promise<string> {
  return hashSecret(secret);
}

export function generateSecret() {
  return `sk-${randomBytes(32).toString("base64url")}`;
}

export function hashNewResourceSecret() {
  return hashClientSecret(generateSecret());
}

export async function secretMatches(secret: string, encoded: string | null): Promise<boolean> {
  if (secret === LEGACY_BOOTSTRAP_RESOURCE_SECRET) return false;
  if (!encoded || encoded === LEGACY_BOOTSTRAP_RESOURCE_HASH) return false;
  return verifySecret(secret, encoded);
}

export interface StoredClientMetadata extends Record<string, unknown> {
  name: string;
  owners: ClientOwner[];
  redirectUris: string[];
  postLogoutRedirectUris?: string[];
  public: boolean;
  scopes: string[];
  resourceScopes?: Record<string, string[]>;
  mtlsCertificateThumbprints?: string[];
  jwks?: { keys: Array<Record<string, unknown>> };
  disabled?: boolean;
}

export async function syncPermissionCatalog(
  db: Database,
  clientId: string,
  definitions: PermissionDefinitions,
): Promise<void> {
  const existingDefinitions = await db
    .select({ permission: oidcPermissions.permission, description: oidcPermissions.description })
    .from(oidcPermissions)
    .where(eq(oidcPermissions.clientId, clientId));
  const oldDefinitions = new Map(existingDefinitions.map((item) => [item.permission, item.description]));
  const nextDefinitions = Object.entries(definitions);
  const changed = oldDefinitions.size !== nextDefinitions.length || nextDefinitions.some(
    ([permission, description]) => oldDefinitions.get(permission) !== description,
  );
  if (!changed) return;

  await db.transaction(async (tx) => {
    const nextPermissions = nextDefinitions.map(([permission]) => permission);
    if (nextPermissions.length) {
      await tx.delete(oidcPermissions).where(and(
        eq(oidcPermissions.clientId, clientId),
        notInArray(oidcPermissions.permission, nextPermissions),
      ));
    } else {
      await tx.delete(oidcPermissions).where(eq(oidcPermissions.clientId, clientId));
    }
    for (const [permission, description] of nextDefinitions) {
      await tx.insert(oidcPermissions).values({ clientId, permission, description })
        .onConflictDoUpdate({
          target: [oidcPermissions.clientId, oidcPermissions.permission],
          set: { description },
        });
    }
    await tx.update(oidcClients).set({
      permissionCatalogVersion: sql`${oidcClients.permissionCatalogVersion} + 1`,
      updatedAt: new Date(),
    }).where(eq(oidcClients.clientId, clientId));
  });
}

export async function assertNoLegacyBootstrapSecrets(db: Database): Promise<void> {
  const legacy = await db.select({ audience: resourceServers.audience })
    .from(resourceServers)
    .where(or(
      eq(resourceServers.secretHash, LEGACY_BOOTSTRAP_RESOURCE_HASH),
      eq(resourceServers.previousSecretHash, LEGACY_BOOTSTRAP_RESOURCE_HASH),
    ))
    .limit(1);
  if (legacy.length) {
    throw new Error(
      `Resource "${legacy[0]!.audience}" still uses the retired bootstrap secret sk-1. ` +
      "Rotate it with `bun run resources:rotate-secret '<audience>'` before starting this version.",
    );
  }
}

export async function seedConfiguration(
  db: Database,
  clients: ClientSeed[],
  resources: ResourceSeed[],
  portal?: {
    clientId: string;
    resourceRootUserId?: string;
    trustedResourceAudiences?: readonly string[];
  },
): Promise<void> {
  const [root] = portal?.resourceRootUserId
    ? await db.select({ id: users.id }).from(users).where(eq(users.id, portal.resourceRootUserId)).limit(1)
    : [];
  for (const resource of resources) {
    const configuredUris = configuredLogoutUris(resource);
    const settings = {
      name: resource.name ?? resource.audience,
      trustedInternalReader: true,
      ...(configuredUris !== undefined && configuredUris.length === 0
        ? { backchannelLogoutUris: [] }
        : {}),
    };
    const secretHash = await hashNewResourceSecret();
    await db.transaction(async (tx) => {
      await tx.insert(resourceServers)
        .values({
          audience: resource.audience,
          createdBy: root?.id,
          secretHash,
          backchannelLogoutUris: [],
          ...settings,
        })
        .onConflictDoUpdate({
          target: resourceServers.audience,
          set: { ...settings, updatedAt: new Date() },
        });
      await replaceResourceScopes(tx, resource.audience, resource.scopes);
    });
  }
  if (portal?.trustedResourceAudiences?.length) {
    await db.update(resourceServers)
      .set({ trustedInternalReader: true, updatedAt: new Date() })
      .where(inArray(resourceServers.audience, [...portal.trustedResourceAudiences]));
  }

  for (const client of clients) {
    const linkedOrganizations = await db
      .select({ id: organizations.id, organizationId: organizations.organizationId })
      .from(organizations)
      .where(inArray(organizations.organizationId, client.organizationIds));
    if (linkedOrganizations.length !== client.organizationIds.length) {
      const found = new Set(linkedOrganizations.map((organization) => organization.organizationId));
      const missing = client.organizationIds.filter((organizationId) => !found.has(organizationId));
      throw new Error(`Client ${client.clientId} references unknown organization(s): ${missing.join(", ")}`);
    }
    const [existing] = await db
      .select({ secretHash: oidcClients.secretHash, metadata: oidcClients.metadata })
      .from(oidcClients)
      .where(eq(oidcClients.clientId, client.clientId))
      .limit(1);
    const persistedSecretHash = existing?.secretHash ?? null;
    const existingMetadata = existing?.metadata as Partial<StoredClientMetadata> | undefined;
    const metadata: StoredClientMetadata = {
      name: client.name ?? client.clientId,
      owners: existingMetadata?.owners ?? [{ id: root?.id ?? defaultClientOwnerId, role: "role.ADMIN" }],
      redirectUris: client.redirectUris,
      ...(client.postLogoutRedirectUris ? { postLogoutRedirectUris: client.postLogoutRedirectUris } : {}),
      public: client.public,
      scopes: client.scopes,
      resourceScopes: client.resourceScopes ?? Object.fromEntries(
        client.resources.map((resource) => [resource, client.scopes]),
      ),
      ...(client.jwks ? { jwks: client.jwks } : {}),
      ...(client.mtlsCertificateThumbprints?.length
        ? { mtlsCertificateThumbprints: client.mtlsCertificateThumbprints }
        : {}),
      ...(existingMetadata?.disabled === true ? { disabled: true } : {}),
    };
    const secretHash = client.public
      ? null
      : persistedSecretHash ?? await hashClientSecret(client.clientSecret!);

    await db
      .insert(oidcClients)
      .values({
        clientId: client.clientId,
        metadata,
        secretHash,
        resources: client.resources,
        requireConsent: client.requireConsent,
        filterMode: client.filterMode,
        filterContent: client.filterContent,
      })
      .onConflictDoUpdate({
        target: oidcClients.clientId,
        set: {
          metadata,
          secretHash,
          resources: client.resources,
          requireConsent: client.requireConsent,
          filterMode: client.filterMode,
          filterContent: client.filterContent,
          updatedAt: new Date(),
        },
      });
    const isPortal = client.clientId === portal?.clientId;
    const definitions = isPortal
      ? {
          ...Object.fromEntries(Object.entries(client.permissions)
            .filter(([permission]) => !retiredPortalPermissions.has(permission.toLowerCase()))),
          ...portalScopedDefinitions,
        }
      : client.permissions;
    const defaults = isPortal
      ? [...new Set([
          ...client.defaultPermissions.filter((permission) => !retiredPortalPermissions.has(permission.toLowerCase())),
          ...portalScopedDefaults,
        ])]
      : client.defaultPermissions;
    await syncPermissionCatalog(db, client.clientId, definitions);
    const storedDefaults = await db.select({ permission: defaultPermissions.permission })
      .from(defaultPermissions).where(eq(defaultPermissions.applicationId, client.clientId));
    const currentDefaults = new Set(storedDefaults.map(({ permission }) => permission));
    const nextDefaults = new Set(defaults);
    if (
      currentDefaults.size !== nextDefaults.size ||
      [...nextDefaults].some((permission) => !currentDefaults.has(permission))
    ) {
      await db.transaction(async (tx) => {
        await tx.delete(defaultPermissions).where(eq(defaultPermissions.applicationId, client.clientId));
        if (defaults.length) {
          await tx.insert(defaultPermissions).values(defaults.map((permission) => ({
            applicationId: client.clientId,
            permission,
          })));
        }
      });
    }
    await db.delete(oidcClientOrganizations).where(eq(oidcClientOrganizations.clientId, client.clientId));
    await db.insert(oidcClientOrganizations).values(
      linkedOrganizations.map((organization) => ({
        clientId: client.clientId,
        organizationId: organization.id,
      })),
    );
  }
}
