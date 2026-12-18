import { parseOutboundPrivateAllowlist, type OutboundPolicy } from "./outbound.js";

let cachedRaw: string | undefined;
let cachedPolicy: OutboundPolicy | undefined;

export function getOutboundPolicyFromEnv(): OutboundPolicy {
  const raw = process.env.OUTBOUND_PRIVATE_ALLOWLIST ?? "";
  if (cachedPolicy && cachedRaw === raw) return cachedPolicy;
  const parsed = parseOutboundPrivateAllowlist(raw);
  cachedRaw = raw;
  cachedPolicy = {
    allowedPrivateHosts: parsed.hosts,
    allowedPrivateCidrs: parsed.cidrs,
  };
  return cachedPolicy;
}
