import { createHash } from "node:crypto";
import { calculateJwkThumbprint, decodeProtectedHeader, importJWK, jwtVerify, type JWK } from "jose";

const ALLOWED_ALGORITHMS = new Set(["ES256", "ES384", "EdDSA", "RS256"]);
const replayCache = new Map<string, number>();
const MAX_REPLAY_ENTRIES = 10_000;

function pruneReplay(nowSeconds: number) {
  for (const [key, expiresAt] of replayCache) {
    if (expiresAt <= nowSeconds) replayCache.delete(key);
  }
  if (replayCache.size > MAX_REPLAY_ENTRIES) {
    const oldest = replayCache.keys().next().value;
    if (oldest) replayCache.delete(oldest);
  }
}

function normalizedHtu(value: string) {
  const url = new URL(value);
  return `${url.protocol}//${url.host}${url.pathname}`;
}

export async function verifyDpopProof(input: {
  proof: string;
  method: string;
  url: string;
  accessToken?: string;
}): Promise<{ jkt: string }> {
  const header = decodeProtectedHeader(input.proof);
  if (header.typ !== "dpop+jwt" || !header.alg || !ALLOWED_ALGORITHMS.has(header.alg)) {
    throw new Error("Invalid DPoP header");
  }
  const jwk = header.jwk as JWK | undefined;
  if (!jwk || typeof jwk !== "object" || "d" in jwk || jwk.kty === "oct") {
    throw new Error("Invalid DPoP key");
  }
  const key = await importJWK(jwk, header.alg);
  const { payload } = await jwtVerify(input.proof, key, { algorithms: [header.alg] });
  const now = Math.floor(Date.now() / 1000);
  const iat = typeof payload.iat === "number" ? payload.iat : undefined;
  if (
    !iat || Math.abs(now - iat) > 120 ||
    typeof payload.jti !== "string" || !payload.jti || payload.jti.length > 256 ||
    typeof payload.htm !== "string" || payload.htm.toUpperCase() !== input.method.toUpperCase() ||
    typeof payload.htu !== "string" || normalizedHtu(payload.htu) !== normalizedHtu(input.url)
  ) {
    throw new Error("Invalid DPoP claims");
  }
  if (input.accessToken) {
    const expected = createHash("sha256").update(input.accessToken).digest("base64url");
    if (payload.ath !== expected) throw new Error("Invalid DPoP access-token hash");
  }
  pruneReplay(now);
  const jkt = await calculateJwkThumbprint(jwk, "sha256");
  const replayKey = `${jkt}:${payload.jti}`;
  if (replayCache.has(replayKey)) throw new Error("DPoP proof was already used");
  replayCache.set(replayKey, now + 120);
  return { jkt };
}
