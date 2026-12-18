import { randomUUID } from "node:crypto";
import { eq } from "drizzle-orm";
import { safeFetch } from "../security/outbound.js";
import { getOutboundPolicyFromEnv } from "../security/outbound-policy.js";
import { backchannelLogoutUriSchema } from "../config.js";
import type { Database } from "../database/client.js";
import { resourceServers } from "../database/schema.js";
import type { KeyService } from "./keys.js";
import { createWebhookOutbox, type WebhookOutbox } from "./webhook-outbox.js";

export async function postBackchannel(uri: string, body: URLSearchParams) {
  if (!backchannelLogoutUriSchema.safeParse(uri).success) return false;
  try {
    const response = await safeFetch(uri, {
      method: "POST",
      body,
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    }, { ...getOutboundPolicyFromEnv(), timeoutMs: 5000, maxBytes: 1024 });
    await response.body?.cancel();
    return response.status === 200 || response.status === 204;
  } catch {
    return false;
  }
}

export function createLogoutService(
  db: Database,
  keys: Pick<KeyService, "issueLogoutToken">,
  options: { outbox?: Pick<WebhookOutbox, "dispatch"> } = {},
) {
  const outbox = options.outbox ?? createWebhookOutbox(db, keys);
  return async function executeLogout(userId: string, audience: string) {
    const [resource] = await db.select({ uris: resourceServers.backchannelLogoutUris })
      .from(resourceServers)
      .where(eq(resourceServers.audience, audience))
      .limit(1);
    if (!resource) return "unknown_resource";
    const uris = resource.uris.filter((uri) => backchannelLogoutUriSchema.safeParse(uri).success);
    if (!uris.length) return "logout_not_configured";

    const result = await outbox.dispatch({
      type: "logout",
      audience,
      userId,
      jti: randomUUID(),
    }, uris);
    return result.delivered ? "delivered" : "logout_delivery_failed";
  };
}
