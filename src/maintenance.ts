import { and, eq, isNull, lte, lt, or } from "drizzle-orm";
import type { Database } from "./database/client.js";
import {
  accessTokenRevocations,
  auditEvents,
  authorizationCodes,
  authorizationRequests,
  authorizationSessions,
  authSessions,
  backchannelVerifications,
  federationAuthRequests,
  oauthReplayKeys,
  preprovisionedEnrollments,
  pushedAuthorizationRequests,
  upstreamAuthRequests,
  webhookDeliveries,
  webauthnChallenges,
} from "./database/schema.js";

export interface MaintenanceOptions {
  now?: Date;
  auditRetentionDays?: number;
  webhookRetentionDays?: number;
}

export async function runMaintenance(db: Database, options: MaintenanceOptions = {}) {
  const now = options.now ?? new Date();
  const auditCutoff = new Date(now.getTime() - (options.auditRetentionDays ?? 365) * 86_400_000);
  const webhookCutoff = new Date(now.getTime() - (options.webhookRetentionDays ?? 30) * 86_400_000);
  const expiredRevocation = new Date(now.getTime() - 5 * 60 * 1000);

  const results = await Promise.all([
    db.delete(authorizationRequests)
      .where(and(lte(authorizationRequests.expiresAt, now), lt(authorizationRequests.createdAt, new Date(now.getTime() - 86_400_000))))
      .returning({ id: authorizationRequests.id }),
    db.delete(authorizationCodes).where(lte(authorizationCodes.expiresAt, now)).returning({ id: authorizationCodes.codeHash }),
    db.delete(upstreamAuthRequests).where(lte(upstreamAuthRequests.expiresAt, now)).returning({ id: upstreamAuthRequests.state }),
    db.delete(authSessions).where(lte(authSessions.expiresAt, now)).returning({ id: authSessions.idHash }),
    db.delete(webauthnChallenges).where(lte(webauthnChallenges.expiresAt, now)).returning({ id: webauthnChallenges.id }),
    db.delete(preprovisionedEnrollments).where(lte(preprovisionedEnrollments.expiresAt, now)).returning({ id: preprovisionedEnrollments.id }),
    db.delete(pushedAuthorizationRequests).where(lte(pushedAuthorizationRequests.expiresAt, now)).returning({ id: pushedAuthorizationRequests.requestUriHash }),
    db.delete(oauthReplayKeys).where(lte(oauthReplayKeys.expiresAt, now)).returning({ id: oauthReplayKeys.keyHash }),
    db.delete(backchannelVerifications).where(lte(backchannelVerifications.expiresAt, new Date(now.getTime() - 60_000))).returning({ id: backchannelVerifications.nonce }),
    db.delete(accessTokenRevocations).where(or(
      lte(accessTokenRevocations.expiresAt, expiredRevocation),
      and(isNull(accessTokenRevocations.expiresAt), lte(accessTokenRevocations.validAfter, expiredRevocation)),
    )).returning({ id: accessTokenRevocations.jti }),
    db.delete(authorizationSessions).where(and(
      or(lte(authorizationSessions.refreshExpiresAt, new Date(now.getTime() - 86_400_000)), isNull(authorizationSessions.refreshExpiresAt)),
      lte(authorizationSessions.createdAt, new Date(now.getTime() - 86_400_000)),
    )).returning({ id: authorizationSessions.id }),
    db.delete(webhookDeliveries).where(and(
      or(lte(webhookDeliveries.createdAt, webhookCutoff), lte(webhookDeliveries.updatedAt, webhookCutoff)),
      or(
        eq(webhookDeliveries.status, "failed"),
        eq(webhookDeliveries.status, "delivered"),
        eq(webhookDeliveries.status, "cancelled"),
      ),
    )).returning({ id: webhookDeliveries.id }),
    db.delete(auditEvents).where(lte(auditEvents.createdAt, auditCutoff)).returning({ id: auditEvents.id }),
    db.delete(federationAuthRequests).where(lte(federationAuthRequests.expiresAt, now)).returning({ id: federationAuthRequests.state }),
  ]);

  return {
    authorizationRequests: results[0]!.length,
    authorizationCodes: results[1]!.length,
    upstreamAuthRequests: results[2]!.length,
    authSessions: results[3]!.length,
    webauthnChallenges: results[4]!.length,
    preprovisionedEnrollments: results[5]!.length,
    pushedAuthorizationRequests: results[6]!.length,
    oauthReplayKeys: results[7]!.length,
    backchannelVerifications: results[8]!.length,
    accessTokenRevocations: results[9]!.length,
    authorizationSessions: results[10]!.length,
    webhookDeliveries: results[11]!.length,
    auditEvents: results[12]!.length,
    federationAuthRequests: results[13]!.length,
  };
}
