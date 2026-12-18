import { exportJWK, generateKeyPair, SignJWT, type JWK } from "jose";
import { describe, expect, it } from "vitest";
import { ClientAssertionError, verifyClientAssertion } from "./client-assertion.js";

const CLIENT_ID = "client-123";
const ISSUER = "https://auth.example.test";
const TOKEN_ENDPOINT = "https://auth.example.test/token";
const NOW_SECONDS = 1_700_000_000;
const now = () => NOW_SECONDS * 1000;
const ALGORITHMS = ["ES256", "ES384", "EdDSA", "RS256"] as const;

type Algorithm = (typeof ALGORITHMS)[number];

async function makeKey(alg: Algorithm, kid = "client-key") {
  const pair = await generateKeyPair(alg, { extractable: true });
  const publicJwk = await exportJWK(pair.publicKey);
  const privateJwk = await exportJWK(pair.privateKey);
  publicJwk.kid = kid;
  return { alg, kid, ...pair, publicJwk, privateJwk };
}

type TestKey = Awaited<ReturnType<typeof makeKey>>;

function baseClaims(overrides: Record<string, unknown> = {}) {
  return {
    iss: CLIENT_ID,
    sub: CLIENT_ID,
    aud: TOKEN_ENDPOINT,
    iat: NOW_SECONDS,
    exp: NOW_SECONDS + 120,
    jti: "assertion-id",
    ...overrides,
  };
}

async function signAssertion(
  key: TestKey,
  claims: Record<string, unknown> = baseClaims(),
  header: Record<string, unknown> = {},
) {
  return new SignJWT(claims)
    .setProtectedHeader({
      alg: key.alg,
      kid: key.kid,
      ...header,
    })
    .sign(key.privateKey);
}

function unsignedToken(header: Record<string, unknown>, payload: Record<string, unknown>) {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
  return `${encode(header)}.${encode(payload)}.`;
}

function verify(
  assertion: string,
  overrides: Partial<Parameters<typeof verifyClientAssertion>[0]> = {},
) {
  return verifyClientAssertion({
    assertion,
    clientId: CLIENT_ID,
    issuer: ISSUER,
    tokenEndpoint: TOKEN_ENDPOINT,
    clientJwks: [],
    now,
    ...overrides,
  });
}

describe("verifyClientAssertion", () => {
  it.each(ALGORITHMS)("accepts a valid %s assertion", async (alg) => {
    const key = await makeKey(alg);
    const assertion = await signAssertion(key);

    await expect(verify(assertion, { clientJwks: [key.publicJwk] })).resolves.toEqual({
      jti: "assertion-id",
      kid: "client-key",
    });
  });

  it("accepts an audience array containing the token endpoint", async () => {
    const key = await makeKey("ES256");
    const assertion = await signAssertion(
      key,
      baseClaims({ aud: ["https://other.example.test", TOKEN_ENDPOINT] }),
    );
    await expect(verify(assertion, { clientJwks: [key.publicJwk] })).resolves.toMatchObject({
      jti: "assertion-id",
    });
  });

  it("omits kid when the protected header has no kid", async () => {
    const key = await makeKey("ES256");
    const assertion = await new SignJWT(baseClaims())
      .setProtectedHeader({ alg: "ES256" })
      .sign(key.privateKey);
    const result = await verify(assertion, { clientJwks: [key.publicJwk] });
    expect(result).toEqual({ jti: "assertion-id" });
    expect("kid" in result).toBe(false);
  });

  it("selects the matching key from a multi-key client JWKS", async () => {
    const first = await makeKey("ES256", "first");
    const second = await makeKey("EdDSA", "second");
    const assertion = await signAssertion(second);
    await expect(
      verify(assertion, { clientJwks: [first.publicJwk, second.publicJwk] }),
    ).resolves.toEqual({ jti: "assertion-id", kid: "second" });
  });

  it("rejects wrong issuer, subject, and audience", async () => {
    const key = await makeKey("ES256");
    const jwks = [key.publicJwk];

    const wrongIssuer = await signAssertion(key, baseClaims({ iss: ISSUER }));
    await expect(verify(wrongIssuer, { clientJwks: jwks })).rejects.toThrow(/issuer/i);

    const wrongSubject = await signAssertion(key, baseClaims({ sub: "other-client" }));
    await expect(verify(wrongSubject, { clientJwks: jwks })).rejects.toThrow(/subject/i);

    const wrongAudience = await signAssertion(
      key,
      baseClaims({ aud: "https://other.example.test/token" }),
    );
    await expect(verify(wrongAudience, { clientJwks: jwks })).rejects.toThrow(/audience/i);

    const missingAudience = await signAssertion(key, baseClaims({ aud: ["https://other.example.test"] }));
    await expect(verify(missingAudience, { clientJwks: jwks })).rejects.toThrow(/audience/i);

    const invalidAudience = await signAssertion(key, baseClaims({ aud: [TOKEN_ENDPOINT, 1] }));
    await expect(verify(invalidAudience, { clientJwks: jwks })).rejects.toThrow(/audience/i);
  });

  it("requires exp and enforces a 30 second clock tolerance", async () => {
    const key = await makeKey("ES256");
    const jwks = [key.publicJwk];

    const expired = await signAssertion(key, baseClaims({ exp: NOW_SECONDS - 60 }));
    await expect(verify(expired, { clientJwks: jwks })).rejects.toThrow(/expired/i);

    const withinTolerance = await signAssertion(key, baseClaims({ exp: NOW_SECONDS - 10 }));
    await expect(verify(withinTolerance, { clientJwks: jwks })).resolves.toMatchObject({
      jti: "assertion-id",
    });

    const beyondTolerance = await signAssertion(key, baseClaims({ exp: NOW_SECONDS - 31 }));
    await expect(verify(beyondTolerance, { clientJwks: jwks })).rejects.toThrow(
      ClientAssertionError,
    );

    const missingExp = await signAssertion(key, baseClaims({ exp: undefined }));
    await expect(verify(missingExp, { clientJwks: jwks })).rejects.toThrow(ClientAssertionError);
  });

  it("requires iat within 300 seconds", async () => {
    const key = await makeKey("ES256");
    const jwks = [key.publicJwk];

    for (const offset of [0, 300, -300]) {
      const assertion = await signAssertion(key, baseClaims({ iat: NOW_SECONDS + offset }));
      await expect(verify(assertion, { clientJwks: jwks })).resolves.toMatchObject({
        jti: "assertion-id",
      });
    }
    for (const offset of [301, -301]) {
      const assertion = await signAssertion(key, baseClaims({ iat: NOW_SECONDS + offset }));
      await expect(verify(assertion, { clientJwks: jwks })).rejects.toThrow(/iat/);
    }
    const nonNumeric = await signAssertion(key, baseClaims({ iat: "now" }));
    await expect(verify(nonNumeric, { clientJwks: jwks })).rejects.toThrow(/iat/);
    const missing = await signAssertion(key, baseClaims({ iat: undefined }));
    await expect(verify(missing, { clientJwks: jwks })).rejects.toThrow(/iat/);
  });

  it("requires jti to be a non-empty string of at most 256 characters", async () => {
    const key = await makeKey("ES256");
    const jwks = [key.publicJwk];

    const longest = await signAssertion(key, baseClaims({ jti: "j".repeat(256) }));
    await expect(verify(longest, { clientJwks: jwks })).resolves.toEqual({
      jti: "j".repeat(256),
      kid: "client-key",
    });
    for (const jti of ["", "j".repeat(257), undefined, 42]) {
      const assertion = await signAssertion(key, baseClaims({ jti }));
      await expect(verify(assertion, { clientJwks: jwks })).rejects.toThrow(/jti/);
    }
  });

  it("rejects private keys or an empty set in the client JWKS", async () => {
    const key = await makeKey("ES256");
    const assertion = await signAssertion(key);

    await expect(verify(assertion, { clientJwks: [key.privateJwk as JWK] })).rejects.toThrow(
      /public keys/i,
    );
    await expect(verify(assertion, { clientJwks: [] })).rejects.toThrow(/at least one/i);
  });

  it("rejects alg none, disallowed algorithms, and unmatched keys", async () => {
    const key = await makeKey("ES256");
    const other = await makeKey("ES256");
    const claims = baseClaims();

    const none = unsignedToken({ alg: "none", kid: key.kid }, claims);
    await expect(verify(none, { clientJwks: [key.publicJwk] })).rejects.toThrow(/algorithm/i);

    const hs256 = unsignedToken({ alg: "HS256", kid: key.kid }, claims);
    await expect(verify(hs256, { clientJwks: [key.publicJwk] })).rejects.toThrow(/algorithm/i);

    const signedByOther = await new SignJWT(claims)
      .setProtectedHeader({ alg: "ES256", kid: key.kid })
      .sign(other.privateKey);
    await expect(verify(signedByOther, { clientJwks: [key.publicJwk] })).rejects.toThrow(
      ClientAssertionError,
    );

    const unknownKid = await new SignJWT(claims)
      .setProtectedHeader({ alg: "ES256", kid: "missing" })
      .sign(key.privateKey);
    await expect(verify(unknownKid, { clientJwks: [key.publicJwk] })).rejects.toThrow(
      ClientAssertionError,
    );

    await expect(verify("not-a-jwt", { clientJwks: [key.publicJwk] })).rejects.toBeInstanceOf(
      ClientAssertionError,
    );
  });
});
