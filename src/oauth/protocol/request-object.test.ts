import { exportJWK, generateKeyPair, SignJWT, type JWK } from "jose";
import { describe, expect, it } from "vitest";
import { RequestObjectError, verifyRequestObject } from "./request-object.js";

const CLIENT_ID = "client-123";
const ISSUER = "https://auth.example.test";
const AUDIENCE = ISSUER;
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
    aud: AUDIENCE,
    iat: NOW_SECONDS,
    exp: NOW_SECONDS + 300,
    jti: "request-id",
    client_id: CLIENT_ID,
    response_type: "code",
    redirect_uri: "https://client.example.test/callback",
    scope: "openid profile",
    state: "state-value",
    resource: ["https://api.example.test/one", "https://api.example.test/two"],
    ...overrides,
  };
}

async function signRequestObject(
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
  requestObject: string,
  overrides: Partial<Parameters<typeof verifyRequestObject>[0]> = {},
) {
  return verifyRequestObject({
    requestObject,
    clientId: CLIENT_ID,
    audience: AUDIENCE,
    clientJwks: [],
    now,
    ...overrides,
  });
}

describe("verifyRequestObject", () => {
  it.each(ALGORITHMS)("accepts a valid %s request object", async (alg) => {
    const key = await makeKey(alg);
    const requestObject = await signRequestObject(key);

    await expect(verify(requestObject, { clientJwks: [key.publicJwk] })).resolves.toEqual({
      client_id: CLIENT_ID,
      response_type: "code",
      redirect_uri: "https://client.example.test/callback",
      scope: "openid profile",
      state: "state-value",
      resource: ["https://api.example.test/one", "https://api.example.test/two"],
    });
  });

  it("excludes all registered JWT claims from the returned parameters", async () => {
    const key = await makeKey("ES256");
    const requestObject = await signRequestObject(
      key,
      baseClaims({ nbf: NOW_SECONDS - 10 }),
    );
    const params = await verify(requestObject, { clientJwks: [key.publicJwk] });
    for (const claim of ["iss", "aud", "exp", "iat", "nbf", "jti"]) {
      expect(params).not.toHaveProperty(claim);
    }
  });

  it("accepts an audience array containing the issuer audience", async () => {
    const key = await makeKey("ES256");
    const requestObject = await signRequestObject(
      key,
      baseClaims({ aud: ["https://other.example.test", AUDIENCE] }),
    );
    await expect(verify(requestObject, { clientJwks: [key.publicJwk] })).resolves.toMatchObject({
      scope: "openid profile",
    });
  });

  it("rejects wrong or missing issuer and audience", async () => {
    const key = await makeKey("ES256");
    const jwks = [key.publicJwk];

    for (const iss of ["other-client", undefined]) {
      const requestObject = await signRequestObject(key, baseClaims({ iss }));
      await expect(verify(requestObject, { clientJwks: jwks })).rejects.toThrow(/issuer/i);
    }
    for (const aud of ["https://wrong.example.test", ["https://other.example.test"], undefined, [AUDIENCE, 1]]) {
      const requestObject = await signRequestObject(key, baseClaims({ aud }));
      await expect(verify(requestObject, { clientJwks: jwks })).rejects.toThrow(/audience/i);
    }
  });

  it("requires exp to be present, unexpired, and at most 10 minutes long", async () => {
    const key = await makeKey("ES256");
    const jwks = [key.publicJwk];

    for (const exp of [undefined, NOW_SECONDS, NOW_SECONDS - 1, "later"]) {
      const requestObject = await signRequestObject(key, baseClaims({ exp }));
      await expect(verify(requestObject, { clientJwks: jwks })).rejects.toThrow(/exp/i);
    }

    const maxLifetime = await signRequestObject(key, baseClaims({ exp: NOW_SECONDS + 600 }));
    await expect(verify(maxLifetime, { clientJwks: jwks })).resolves.toMatchObject({
      client_id: CLIENT_ID,
    });

    const tooLong = await signRequestObject(key, baseClaims({ exp: NOW_SECONDS + 601 }));
    await expect(verify(tooLong, { clientJwks: jwks })).rejects.toThrow(/10 minutes/);

    const oldIatButWithinLifetime = await signRequestObject(
      key,
      baseClaims({ iat: NOW_SECONDS - 550, exp: NOW_SECONDS + 50 }),
    );
    await expect(verify(oldIatButWithinLifetime, { clientJwks: jwks })).resolves.toMatchObject({
      client_id: CLIENT_ID,
    });

    const lifetimeTooLong = await signRequestObject(
      key,
      baseClaims({ iat: NOW_SECONDS - 550, exp: NOW_SECONDS + 51 }),
    );
    await expect(verify(lifetimeTooLong, { clientJwks: jwks })).rejects.toThrow(/10 minutes/);

    const noIatTooLong = await signRequestObject(key, baseClaims({ iat: undefined, exp: NOW_SECONDS + 601 }));
    await expect(verify(noIatTooLong, { clientJwks: jwks })).rejects.toThrow(/10 minutes/);

    const iatAfterExp = await signRequestObject(
      key,
      baseClaims({ iat: NOW_SECONDS + 100, exp: NOW_SECONDS + 50 }),
    );
    await expect(verify(iatAfterExp, { clientJwks: jwks })).rejects.toThrow(/iat/);

    const futureIatWithinLifetime = await signRequestObject(
      key,
      baseClaims({ iat: NOW_SECONDS + 100, exp: NOW_SECONDS + 600 }),
    );
    await expect(verify(futureIatWithinLifetime, { clientJwks: jwks })).rejects.toThrow(/future/);

    const badIat = await signRequestObject(key, baseClaims({ iat: "now" }));
    await expect(verify(badIat, { clientJwks: jwks })).rejects.toThrow(/iat/);
  });

  it("rejects nbf in the future and accepts and strips nbf in the past", async () => {
    const key = await makeKey("ES256");
    const jwks = [key.publicJwk];

    const future = await signRequestObject(key, baseClaims({ nbf: NOW_SECONDS + 1 }));
    await expect(verify(future, { clientJwks: jwks })).rejects.toThrow(/not yet valid/);

    const bad = await signRequestObject(key, baseClaims({ nbf: "soon" }));
    await expect(verify(bad, { clientJwks: jwks })).rejects.toThrow(/nbf/);

    const past = await signRequestObject(key, baseClaims({ nbf: NOW_SECONDS }));
    const params = await verify(past, { clientJwks: jwks });
    expect(params).not.toHaveProperty("nbf");
  });

  it("rejects nested request and request_uri parameters", async () => {
    const key = await makeKey("ES256");
    const jwks = [key.publicJwk];

    for (const nested of [
      { request: "https://client.example.test/request.jwt" },
      { request_uri: "https://client.example.test/request.jwt" },
    ]) {
      const requestObject = await signRequestObject(key, baseClaims(nested));
      await expect(verify(requestObject, { clientJwks: jwks })).rejects.toThrow(
        /request or request_uri/,
      );
    }
  });

  it("rejects parameter values that are not strings or string arrays", async () => {
    const key = await makeKey("ES256");
    const jwks = [key.publicJwk];

    for (const value of [42, true, null, { nested: "value" }, ["ok", 7], [null]]) {
      const requestObject = await signRequestObject(key, baseClaims({ custom: value }));
      await expect(verify(requestObject, { clientJwks: jwks })).rejects.toThrow(/string/i);
    }
  });

  it("caps parameters at 64 entries", async () => {
    const key = await makeKey("ES256");
    const jwks = [key.publicJwk];

    const atLimit: Record<string, unknown> = {};
    for (let index = 0; index < 64; index += 1) atLimit[`p${index}`] = "v";
    const accepted = await signRequestObject(
      key,
      baseClaims({
        client_id: undefined,
        response_type: undefined,
        redirect_uri: undefined,
        scope: undefined,
        state: undefined,
        resource: undefined,
        ...atLimit,
      }),
    );
    const params = await verify(accepted, { clientJwks: jwks });
    expect(Object.keys(params)).toHaveLength(64);

    const rejected = await signRequestObject(key, baseClaims({ ...atLimit, p64: "v" }));
    await expect(verify(rejected, { clientJwks: jwks })).rejects.toThrow(/too many parameters/);
  });

  it("caps serialized parameters at 16 KiB", async () => {
    const key = await makeKey("ES256");
    const jwks = [key.publicJwk];

    const oversized = await signRequestObject(
      key,
      { iss: CLIENT_ID, aud: AUDIENCE, exp: NOW_SECONDS + 300, state: "a".repeat(16 * 1024) },
    );
    await expect(verify(oversized, { clientJwks: jwks })).rejects.toThrow(/16 KiB/);

    const fits = await signRequestObject(
      key,
      { iss: CLIENT_ID, aud: AUDIENCE, exp: NOW_SECONDS + 300, state: "a".repeat(16 * 1024 - 32) },
    );
    await expect(verify(fits, { clientJwks: jwks })).resolves.toMatchObject({
      state: "a".repeat(16 * 1024 - 32),
    });
  });

  it("rejects private keys or an empty set in the client JWKS", async () => {
    const key = await makeKey("ES256");
    const requestObject = await signRequestObject(key);

    await expect(
      verify(requestObject, { clientJwks: [key.privateJwk as JWK] }),
    ).rejects.toThrow(/public keys/i);
    await expect(verify(requestObject, { clientJwks: [] })).rejects.toThrow(/at least one/i);
  });

  it("rejects alg none, disallowed algorithms, bad signatures, and malformed tokens", async () => {
    const key = await makeKey("ES256");
    const other = await makeKey("ES256");
    const jwks = [key.publicJwk];
    const claims = baseClaims();

    const none = unsignedToken({ alg: "none", kid: key.kid }, claims);
    await expect(verify(none, { clientJwks: jwks })).rejects.toThrow(/algorithm/i);

    const hs256 = unsignedToken({ alg: "HS256", kid: key.kid }, claims);
    await expect(verify(hs256, { clientJwks: jwks })).rejects.toThrow(/algorithm/i);

    const signedByOther = await new SignJWT(claims)
      .setProtectedHeader({ alg: "ES256", kid: key.kid })
      .sign(other.privateKey);
    await expect(verify(signedByOther, { clientJwks: jwks })).rejects.toBeInstanceOf(
      RequestObjectError,
    );

    await expect(verify("not-a-jwt", { clientJwks: jwks })).rejects.toBeInstanceOf(
      RequestObjectError,
    );
  });
});
