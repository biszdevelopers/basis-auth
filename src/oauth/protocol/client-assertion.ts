import { createLocalJWKSet, decodeProtectedHeader, jwtVerify, type JWK } from "jose";

const ALLOWED_ALGORITHMS = ["ES256", "ES384", "EdDSA", "RS256"] as const;
type AllowedAlgorithm = (typeof ALLOWED_ALGORITHMS)[number];

const PRIVATE_JWK_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"] as const;
const CLOCK_TOLERANCE_SECONDS = 30;
const MAX_IAT_SKEW_SECONDS = 300;
const MAX_JTI_LENGTH = 256;

export class ClientAssertionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ClientAssertionError";
  }
}

function fail(message: string): never {
  throw new ClientAssertionError(message);
}

function hasPrivateMembers(jwk: JWK): boolean {
  return PRIVATE_JWK_MEMBERS.some((member) => member in jwk);
}

function audienceMatches(audience: unknown, expected: string): boolean {
  if (typeof audience === "string") return audience === expected;
  if (!Array.isArray(audience)) return false;
  return audience.every((value) => typeof value === "string") && audience.includes(expected);
}

export async function verifyClientAssertion(input: {
  assertion: string;
  clientId: string;
  issuer: string;
  tokenEndpoint: string;
  clientJwks: readonly JWK[];
  now?: () => number;
}): Promise<{ jti: string; kid?: string }> {
  const nowMs = (input.now ?? Date.now)();
  const nowSeconds = Math.floor(nowMs / 1000);

  if (input.clientJwks.length === 0) {
    fail("Client JWKS must contain at least one key");
  }
  for (const jwk of input.clientJwks) {
    if (!jwk || typeof jwk !== "object" || hasPrivateMembers(jwk)) {
      fail("Client JWKS must contain only public keys");
    }
  }

  let header: ReturnType<typeof decodeProtectedHeader>;
  try {
    header = decodeProtectedHeader(input.assertion);
  } catch {
    fail("Malformed client assertion");
  }
  if (
    typeof header.alg !== "string" ||
    !ALLOWED_ALGORITHMS.includes(header.alg as AllowedAlgorithm)
  ) {
    fail("Client assertion algorithm is not allowed");
  }

  let payload: Record<string, unknown>;
  try {
    const jwks = createLocalJWKSet({ keys: [...input.clientJwks] });
    ({ payload } = await jwtVerify(input.assertion, jwks, {
      algorithms: [...ALLOWED_ALGORITHMS],
      clockTolerance: CLOCK_TOLERANCE_SECONDS,
      currentDate: new Date(nowMs),
    }));
  } catch (error) {
    if ((error as { code?: unknown }).code === "ERR_JWT_EXPIRED") {
      fail("Client assertion has expired");
    }
    fail(
      `Client assertion verification failed${error instanceof Error ? `: ${error.message}` : ""}`,
    );
  }

  if (payload.iss !== input.clientId) {
    fail("Client assertion issuer must match client_id");
  }
  if (payload.sub !== input.clientId) {
    fail("Client assertion subject must match client_id");
  }
  if (!audienceMatches(payload.aud, input.tokenEndpoint)) {
    fail("Client assertion audience must contain the token endpoint");
  }

  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
    fail("Client assertion exp is required");
  }
  if (payload.exp <= nowSeconds - CLOCK_TOLERANCE_SECONDS) {
    fail("Client assertion has expired");
  }

  if (typeof payload.iat !== "number" || !Number.isFinite(payload.iat)) {
    fail("Client assertion iat is required and must be a number");
  }
  if (Math.abs(nowSeconds - payload.iat) > MAX_IAT_SKEW_SECONDS) {
    fail("Client assertion iat is outside the accepted window");
  }

  if (
    typeof payload.jti !== "string" ||
    payload.jti.length === 0 ||
    payload.jti.length > MAX_JTI_LENGTH
  ) {
    fail("Client assertion jti must be a non-empty string of at most 256 characters");
  }

  const kid = typeof header.kid === "string" && header.kid.length > 0 ? header.kid : undefined;
  return kid ? { jti: payload.jti, kid } : { jti: payload.jti };
}
