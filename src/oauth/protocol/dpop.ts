import { createHash, timingSafeEqual } from "node:crypto";
import { decodeProtectedHeader, importJWK, jwtVerify, type JWK } from "jose";

const ALLOWED_ALGORITHMS = ["ES256", "ES384", "EdDSA", "RS256"] as const;
type AllowedAlgorithm = (typeof ALLOWED_ALGORITHMS)[number];

const PRIVATE_JWK_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"] as const;
const MAX_IAT_SKEW_SECONDS = 120;
const MAX_JTI_LENGTH = 256;

export class DpopProofError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DpopProofError";
  }
}

function fail(message: string): never {
  throw new DpopProofError(message);
}

function hasPrivateMembers(jwk: Record<string, unknown>): boolean {
  return PRIVATE_JWK_MEMBERS.some((member) => member in jwk);
}

function normalizedTarget(value: string): string | undefined {
  try {
    const url = new URL(value);
    if (url.protocol !== "http:" && url.protocol !== "https:") return undefined;
    return `${url.origin}${url.pathname}`;
  } catch {
    return undefined;
  }
}

export async function computeJwkThumbprint(jwk: JWK): Promise<string> {
  const key = jwk as unknown as Record<string, unknown>;
  let members: readonly string[];
  switch (key.kty) {
    case "EC":
      members = ["crv", "kty", "x", "y"];
      break;
    case "RSA":
      members = ["e", "kty", "n"];
      break;
    case "OKP":
      members = ["crv", "kty", "x"];
      break;
    default:
      fail("Unsupported JWK key type for thumbprint");
  }
  const canonical: Record<string, string> = {};
  for (const member of members) {
    const value = key[member];
    if (typeof value !== "string" || value.length === 0) {
      fail(`JWK is missing required member "${member}"`);
    }
    canonical[member] = value;
  }
  return createHash("sha256").update(JSON.stringify(canonical)).digest("base64url");
}

export async function verifyDpopProof(input: {
  proof: string;
  method: string;
  url: string;
  accessToken?: string;
  now?: () => number;
}): Promise<{ jkt: string; jti: string }> {
  const nowMs = (input.now ?? Date.now)();
  const nowSeconds = Math.floor(nowMs / 1000);

  let header: ReturnType<typeof decodeProtectedHeader>;
  try {
    header = decodeProtectedHeader(input.proof);
  } catch {
    fail("Malformed DPoP proof header");
  }

  if (typeof header.typ !== "string" || header.typ.toLowerCase() !== "dpop+jwt") {
    fail('DPoP proof typ header must be "dpop+jwt"');
  }
  if (
    typeof header.alg !== "string" ||
    !ALLOWED_ALGORITHMS.includes(header.alg as AllowedAlgorithm)
  ) {
    fail("DPoP proof algorithm is not allowed");
  }
  const alg = header.alg as AllowedAlgorithm;

  const rawJwk = (header as { jwk?: unknown }).jwk;
  if (!rawJwk || typeof rawJwk !== "object" || Array.isArray(rawJwk)) {
    fail("DPoP proof header must contain a public JWK");
  }
  const jwkRecord = rawJwk as Record<string, unknown>;
  if (hasPrivateMembers(jwkRecord)) {
    fail("DPoP proof JWK must not contain private key members");
  }
  if (jwkRecord.kty !== "EC" && jwkRecord.kty !== "RSA" && jwkRecord.kty !== "OKP") {
    fail("DPoP proof JWK must be an asymmetric public key");
  }
  if (jwkRecord.alg !== undefined && jwkRecord.alg !== alg) {
    fail("DPoP proof JWK algorithm does not match the header algorithm");
  }
  const jwk = rawJwk as JWK;

  let key: Awaited<ReturnType<typeof importJWK>>;
  try {
    key = await importJWK(jwk, alg);
  } catch {
    fail("DPoP proof JWK is not valid for the declared algorithm");
  }

  const jkt = await computeJwkThumbprint(jwk);

  let payload: Record<string, unknown>;
  try {
    ({ payload } = await jwtVerify(input.proof, key, {
      algorithms: [alg],
      currentDate: new Date(nowMs),
    }));
  } catch (error) {
    fail(
      `DPoP proof signature verification failed${error instanceof Error ? `: ${error.message}` : ""}`,
    );
  }

  if (typeof payload.htm !== "string" || payload.htm.toUpperCase() !== input.method.toUpperCase()) {
    fail("DPoP proof htm does not match the request method");
  }

  if (typeof payload.htu !== "string") {
    fail("DPoP proof htu must be a string");
  }
  const expectedTarget = normalizedTarget(input.url);
  const actualTarget = normalizedTarget(payload.htu);
  if (!expectedTarget || !actualTarget || expectedTarget !== actualTarget) {
    fail("DPoP proof htu does not match the request URL");
  }

  if (typeof payload.iat !== "number" || !Number.isInteger(payload.iat)) {
    fail("DPoP proof iat must be an integer");
  }
  if (Math.abs(nowSeconds - payload.iat) > MAX_IAT_SKEW_SECONDS) {
    fail("DPoP proof iat is outside the accepted window");
  }

  if (
    typeof payload.jti !== "string" ||
    payload.jti.length === 0 ||
    payload.jti.length > MAX_JTI_LENGTH
  ) {
    fail("DPoP proof jti must be a non-empty string of at most 256 characters");
  }

  if (input.accessToken !== undefined) {
    const expected = createHash("sha256").update(input.accessToken).digest("base64url");
    const actual = typeof payload.ath === "string" ? payload.ath : "";
    if (
      actual.length !== expected.length ||
      !timingSafeEqual(Buffer.from(actual), Buffer.from(expected))
    ) {
      fail("DPoP proof ath does not match the access token");
    }
  }

  return { jkt, jti: payload.jti };
}
