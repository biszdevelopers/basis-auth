import { and, eq } from "drizzle-orm";
import type { Database } from "../database/client.js";
import { resourceServers } from "../database/schema.js";
import { hashClientSecret, secretMatches } from "../database/seed.js";
import { activeSecretKeyId } from "../security/secret-hash.js";

export function createResourceVerifier(db: Database) {
  return async (audience: string, secret: string) => {
    if (secret === "sk-1") return false;
    const [resource] = await db.select({
      secretHash: resourceServers.secretHash,
      previousSecretHash: resourceServers.previousSecretHash,
      previousSecretExpiresAt: resourceServers.previousSecretExpiresAt,
    }).from(resourceServers).where(eq(resourceServers.audience, audience)).limit(1);
    if (!resource) return false;
    if (await secretMatches(secret, resource.secretHash)) {
      if ((resource.secretHash.startsWith("scrypt:") || (
        resource.secretHash.startsWith("hmac-sha256:") &&
        resource.secretHash.split(":")[1] !== activeSecretKeyId()
      )) && typeof db.update === "function") {
        await db.update(resourceServers).set({
          secretHash: await hashClientSecret(secret),
          updatedAt: new Date(),
        }).where(and(
          eq(resourceServers.audience, audience),
          eq(resourceServers.secretHash, resource.secretHash),
        ));
      }
      return true;
    }
    return Boolean(
      resource.previousSecretHash &&
      resource.previousSecretExpiresAt &&
      resource.previousSecretExpiresAt.getTime() > Date.now() &&
      await secretMatches(secret, resource.previousSecretHash),
    );
  };
}

export function createResourceAuthenticator(
  db: Database,
  trustedReadAudiences: readonly string[] = [],
) {
  const verifyResource = createResourceVerifier(db);
  const configuredTrusted = new Set(trustedReadAudiences);
  return {
    verifyResource,
    async canReadUsers(audience: string) {
      if (configuredTrusted.has(audience)) return true;
      const [resource] = await db.select({ trusted: resourceServers.trustedInternalReader })
        .from(resourceServers).where(eq(resourceServers.audience, audience)).limit(1);
      return Boolean(resource?.trusted);
    },
  };
}
