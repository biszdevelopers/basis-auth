import { compactVerify, createLocalJWKSet, decodeProtectedHeader, type JWK } from "jose";

const ALLOWED_ALGORITHMS = ["ES256", "ES384", "EdDSA", "RS256"] as const;
type AllowedAlgorithm = (typeof ALLOWED_ALGORITHMS)[number];

const PRIVATE_JWK_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"] as const;
const REGISTERED_CLAIMS = new Set(["iss", "aud", "exp", "iat", "nbf", "jti"]);
const MAX_LIFETIME_SECONDS = 10 * 60;
const MAX_PARAM_COUNT = 64;
const MAX_SERIALIZED_PARAMS_BYTES = 16 * 1024;

export class RequestObjectError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RequestObjectError";
  }
}

function fail(message: string): never {
  throw new RequestObjectError(message);
}

function hasPrivateMembers(jwk: JWK): boolean {
  return PRIVATE_JWK_MEMBERS.some((member) => member in jwk);
}

function audienceMatches(audience: unknown, expected: string): boolean {
  if (typeof audience === "string") return audience === expected;
  if (!Array.isArray(audience)) return false;
  return audience.every((value) => typeof value === "string") && audience.includes(expected);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export async function verifyRequestObject(input: {
  requestObject: string;
  clientId: string;
  audience: string;
  clientJwks: readonly JWK[];
  now?: () => number;
}): Promise<Record<string, string | string[]>> {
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
    header = decodeProtectedHeader(input.requestObject);
  } catch {
    fail("Malformed request object");
  }
  if (
    typeof header.alg !== "string" ||
    !ALLOWED_ALGORITHMS.includes(header.alg as AllowedAlgorithm)
  ) {
    fail("Request object algorithm is not allowed");
  }

  let payloadBytes: Uint8Array;
  try {
    const jwks = createLocalJWKSet({ keys: [...input.clientJwks] });
    const verified = await compactVerify(input.requestObject, jwks, {
      algorithms: [...ALLOWED_ALGORITHMS],
    });
    payloadBytes = verified.payload;
  } catch (error) {
    fail(
      `Request object signature verification failed${error instanceof Error ? `: ${error.message}` : ""}`,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(payloadBytes));
  } catch {
    fail("Request object payload is not valid JSON");
  }
  if (!isRecord(parsed)) {
    fail("Request object payload must be a JSON object");
  }

  if (parsed.iss !== input.clientId) {
    fail("Request object issuer must match client_id");
  }
  if (!audienceMatches(parsed.aud, input.audience)) {
    fail("Request object audience must contain the issuer");
  }

  if (typeof parsed.exp !== "number" || !Number.isFinite(parsed.exp)) {
    fail("Request object exp is required");
  }
  if (parsed.exp <= nowSeconds) {
    fail("Request object has expired");
  }
  if (parsed.exp - nowSeconds > MAX_LIFETIME_SECONDS) {
    fail("Request object lifetime must not exceed 10 minutes");
  }
  if (parsed.iat !== undefined) {
    if (typeof parsed.iat !== "number" || !Number.isFinite(parsed.iat)) {
      fail("Request object iat must be a number");
    }
    if (parsed.iat > nowSeconds + 30) {
      fail("Request object iat is too far in the future");
    }
    if (parsed.iat > parsed.exp) {
      fail("Request object iat must not be after exp");
    }
    if (parsed.exp - parsed.iat > MAX_LIFETIME_SECONDS) {
      fail("Request object lifetime must not exceed 10 minutes");
    }
  }
  if (parsed.nbf !== undefined) {
    if (typeof parsed.nbf !== "number" || !Number.isFinite(parsed.nbf)) {
      fail("Request object nbf must be a number");
    }
    if (parsed.nbf > nowSeconds) {
      fail("Request object is not yet valid");
    }
  }
  if (Object.hasOwn(parsed, "request") || Object.hasOwn(parsed, "request_uri")) {
    fail("Request object must not contain request or request_uri");
  }

  const params: Record<string, string | string[]> = {};
  let parameterCount = 0;
  for (const [name, value] of Object.entries(parsed)) {
    if (REGISTERED_CLAIMS.has(name)) continue;
    if (typeof value === "string") {
      params[name] = value;
    } else if (Array.isArray(value) && value.every((item) => typeof item === "string")) {
      params[name] = value;
    } else {
      fail(`Request object parameter "${name}" must be a string or array of strings`);
    }
    parameterCount += 1;
    if (parameterCount > MAX_PARAM_COUNT) {
      fail("Request object contains too many parameters");
    }
  }

  const serialized = JSON.stringify(params);
  if (Buffer.byteLength(serialized, "utf8") > MAX_SERIALIZED_PARAMS_BYTES) {
    fail("Request object parameters exceed 16 KiB");
  }
  return params;
}
