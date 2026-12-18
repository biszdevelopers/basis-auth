import { createHash } from "node:crypto";
import { calculateJwkThumbprint, exportJWK, generateKeyPair, SignJWT, type JWK } from "jose";
import { describe, expect, it } from "vitest";
import { computeJwkThumbprint, DpopProofError, verifyDpopProof } from "./dpop.js";

const NOW_SECONDS = 1_700_000_000;
const now = () => NOW_SECONDS * 1000;
const METHOD = "POST";
const URL = "https://auth.example.test/token";
const ALGORITHMS = ["ES256", "ES384", "EdDSA", "RS256"] as const;

type Algorithm = (typeof ALGORITHMS)[number];

async function makeKey(alg: Algorithm) {
  const pair = await generateKeyPair(alg, { extractable: true });
  const publicJwk = await exportJWK(pair.publicKey);
  const privateJwk = await exportJWK(pair.privateKey);
  return { alg, ...pair, publicJwk, privateJwk };
}

type TestKey = Awaited<ReturnType<typeof makeKey>>;

async function makeProof(
  key: TestKey,
  options: {
    alg?: string;
    typ?: string;
    jwk?: unknown;
    method?: string;
    url?: string;
    iat?: number;
    jti?: string;
    ath?: string;
    claims?: Record<string, unknown>;
    header?: Record<string, unknown>;
  } = {},
) {
  const payload: Record<string, unknown> = {
    htm: options.method ?? METHOD,
    htu: options.url ?? URL,
    iat: options.iat ?? NOW_SECONDS,
    jti: options.jti ?? "proof-id",
    ...(options.ath !== undefined ? { ath: options.ath } : {}),
    ...options.claims,
  };
  return new SignJWT(payload)
    .setProtectedHeader({
      alg: options.alg ?? key.alg,
      typ: "typ" in options ? options.typ : "dpop+jwt",
      jwk: (options.jwk ?? key.publicJwk) as never,
      ...options.header,
    })
    .sign(key.privateKey);
}

function unsignedToken(header: Record<string, unknown>, payload: Record<string, unknown>) {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
  return `${encode(header)}.${encode(payload)}.`;
}

describe("computeJwkThumbprint", () => {
  it("matches the RFC 7638 RSA thumbprint example and ignores extra members", async () => {
    const jwk = {
      kty: "RSA",
      n: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
      e: "AQAB",
      alg: "RS256",
      kid: "2011-04-29",
    } as JWK;

    await expect(computeJwkThumbprint(jwk)).resolves.toBe(
      "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
    );
  });

  it("matches jose for EC and OKP public keys", async () => {
    for (const alg of ["ES256", "EdDSA"] as const) {
      const key = await makeKey(alg);
      await expect(computeJwkThumbprint(key.publicJwk)).resolves.toBe(
        await calculateJwkThumbprint(key.publicJwk),
      );
    }
  });

  it("rejects unsupported key types and missing required members", async () => {
    await expect(
      computeJwkThumbprint({ kty: "oct", k: "c2VjcmV0" } as JWK),
    ).rejects.toBeInstanceOf(DpopProofError);
    await expect(
      computeJwkThumbprint({ kty: "EC", crv: "P-256", x: "x" } as JWK),
    ).rejects.toBeInstanceOf(DpopProofError);
    await expect(
      computeJwkThumbprint({ kty: "EC", crv: "P-256", x: "", y: "y" } as JWK),
    ).rejects.toBeInstanceOf(DpopProofError);
  });
});

describe("verifyDpopProof", () => {
  it.each(ALGORITHMS)("accepts a valid %s proof and returns jkt and jti", async (alg) => {
    const key = await makeKey(alg);
    const proof = await makeProof(key);

    const result = await verifyDpopProof({ proof, method: METHOD, url: URL, now });

    expect(result.jti).toBe("proof-id");
    expect(result.jkt).toBe(
      createHash("sha256")
        .update(
          JSON.stringify(
            Object.fromEntries(
              Object.entries(key.publicJwk)
                .filter(([name]) => ["crv", "e", "kty", "n", "x", "y"].includes(name))
                .sort(([a], [b]) => a.localeCompare(b)),
            ),
          ),
        )
        .digest("base64url"),
    );
    expect(result.jkt).toBe(await computeJwkThumbprint(key.publicJwk));
  });

  it("returns the jti so callers can enforce replay protection", async () => {
    const key = await makeKey("ES256");
    const proof = await makeProof(key, { jti: "one-time" });
    const first = await verifyDpopProof({ proof, method: METHOD, url: URL, now });
    const second = await verifyDpopProof({ proof, method: METHOD, url: URL, now });
    expect(first.jti).toBe("one-time");
    expect(second.jti).toBe(first.jti);
  });

  it("normalizes scheme, host, port, and path while ignoring query and fragment", async () => {
    const key = await makeKey("ES256");
    const proof = await makeProof(key, {
      url: "https://AUTH.EXAMPLE.TEST:443/token",
      method: "post",
    });
    await expect(
      verifyDpopProof({
        proof,
        method: "POST",
        url: "https://auth.example.test/token?state=1#fragment",
        now,
      }),
    ).resolves.toMatchObject({ jti: "proof-id" });
  });

  it("treats method comparison as case-insensitive", async () => {
    const key = await makeKey("EdDSA");
    const proof = await makeProof(key, { method: "post" });
    await expect(verifyDpopProof({ proof, method: "POST", url: URL, now })).resolves.toHaveProperty(
      "jti",
    );
  });

  it("rejects an incorrect typ header", async () => {
    const key = await makeKey("ES256");
    for (const typ of ["JWT", "dpop+jwt+extra", undefined]) {
      const proof = await makeProof(key, { typ });
      await expect(verifyDpopProof({ proof, method: METHOD, url: URL, now })).rejects.toThrow(
        DpopProofError,
      );
    }
  });

  it("rejects alg none and disallowed algorithms", async () => {
    const key = await makeKey("ES256");
    const claims = { htm: METHOD, htu: URL, iat: NOW_SECONDS, jti: "id" };
    const none = unsignedToken(
      { alg: "none", typ: "dpop+jwt", jwk: key.publicJwk },
      claims,
    );
    await expect(verifyDpopProof({ proof: none, method: METHOD, url: URL, now })).rejects.toThrow(
      DpopProofError,
    );

    for (const alg of ["HS256", "RS384", "ES512", "PS256"]) {
      const token = unsignedToken({ alg, typ: "dpop+jwt", jwk: key.publicJwk }, claims);
      await expect(
        verifyDpopProof({ proof: token, method: METHOD, url: URL, now }),
      ).rejects.toThrow(/algorithm/i);
    }
  });

  it("rejects a private JWK in the header", async () => {
    const key = await makeKey("ES256");
    const proof = await makeProof(key, { jwk: key.privateJwk });
    await expect(verifyDpopProof({ proof, method: METHOD, url: URL, now })).rejects.toThrow(
      /private/i,
    );
  });

  it("rejects missing, symmetric, or mismatched JWKs in the header", async () => {
    const key = await makeKey("ES256");
    const claims = { htm: METHOD, htu: URL, iat: NOW_SECONDS, jti: "id" };

    const missing = await new SignJWT(claims)
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt" })
      .sign(key.privateKey);
    await expect(
      verifyDpopProof({ proof: missing, method: METHOD, url: URL, now }),
    ).rejects.toThrow(/JWK/);

    const symmetric = unsignedToken(
      { alg: "HS256", typ: "dpop+jwt", jwk: { kty: "oct", k: "c2VjcmV0" } },
      claims,
    );
    await expect(
      verifyDpopProof({ proof: symmetric, method: METHOD, url: URL, now }),
    ).rejects.toThrow(DpopProofError);

    const mismatched = await new SignJWT(claims)
      .setProtectedHeader({
        alg: "ES256",
        typ: "dpop+jwt",
        jwk: { ...key.publicJwk, alg: "RS256" },
      })
      .sign(key.privateKey);
    await expect(
      verifyDpopProof({ proof: mismatched, method: METHOD, url: URL, now }),
    ).rejects.toThrow(/algorithm/i);
  });

  it("rejects a header alg that does not match the JWK type", async () => {
    const rsa = await makeKey("RS256");
    const proof = unsignedToken(
      { alg: "ES256", typ: "dpop+jwt", jwk: rsa.publicJwk },
      { htm: METHOD, htu: URL, iat: NOW_SECONDS, jti: "id" },
    );
    await expect(verifyDpopProof({ proof, method: METHOD, url: URL, now })).rejects.toThrow(
      /declared algorithm/i,
    );
  });

  it("rejects invalid signatures and malformed tokens", async () => {
    const key = await makeKey("ES256");
    const other = await makeKey("ES256");
    const wrongKey = await new SignJWT({ htm: METHOD, htu: URL, iat: NOW_SECONDS, jti: "id" })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: key.publicJwk })
      .sign(other.privateKey);
    await expect(
      verifyDpopProof({ proof: wrongKey, method: METHOD, url: URL, now }),
    ).rejects.toThrow(DpopProofError);
    await expect(
      verifyDpopProof({ proof: "not-a-jwt", method: METHOD, url: URL, now }),
    ).rejects.toBeInstanceOf(DpopProofError);
  });

  it("rejects htm and htu mismatches", async () => {
    const key = await makeKey("ES256");
    const proof = await makeProof(key);
    await expect(verifyDpopProof({ proof, method: "GET", url: URL, now })).rejects.toThrow(
      /htm/,
    );

    for (const url of [
      "https://auth.example.test/other",
      "https://auth.example.test/token/",
      "https://other.example.test/token",
      "http://auth.example.test/token",
      "https://auth.example.test:8443/token",
      "not-a-url",
    ]) {
      await expect(verifyDpopProof({ proof, method: METHOD, url, now })).rejects.toThrow(/htu/);
    }
  });

  it("enforces the 120 second iat window and integer timestamps", async () => {
    const key = await makeKey("ES256");
    for (const offset of [0, 120, -120]) {
      const proof = await makeProof(key, { iat: NOW_SECONDS + offset });
      await expect(verifyDpopProof({ proof, method: METHOD, url: URL, now })).resolves.toHaveProperty(
        "jti",
      );
    }
    for (const offset of [121, -121]) {
      const proof = await makeProof(key, { iat: NOW_SECONDS + offset });
      await expect(verifyDpopProof({ proof, method: METHOD, url: URL, now })).rejects.toThrow(
        /iat/,
      );
    }
    const fractional = await makeProof(key, { iat: NOW_SECONDS + 0.5 });
    await expect(
      verifyDpopProof({ proof: fractional, method: METHOD, url: URL, now }),
    ).rejects.toThrow(/iat/);
    const missing = await makeProof(key, { claims: { iat: undefined } });
    await expect(verifyDpopProof({ proof: missing, method: METHOD, url: URL, now })).rejects.toThrow(
      /iat/,
    );
  });

  it("validates jti as a non-empty string of at most 256 characters", async () => {
    const key = await makeKey("ES256");
    const valid = await makeProof(key, { jti: "j".repeat(256) });
    await expect(verifyDpopProof({ proof: valid, method: METHOD, url: URL, now })).resolves.toMatchObject({
      jti: "j".repeat(256),
    });

    const empty = await makeProof(key, { jti: "" });
    await expect(verifyDpopProof({ proof: empty, method: METHOD, url: URL, now })).rejects.toThrow(
      /jti/,
    );
    const tooLong = await makeProof(key, { jti: "j".repeat(257) });
    await expect(
      verifyDpopProof({ proof: tooLong, method: METHOD, url: URL, now }),
    ).rejects.toThrow(/jti/);
    const missing = await makeProof(key, { claims: { jti: undefined } });
    await expect(verifyDpopProof({ proof: missing, method: METHOD, url: URL, now })).rejects.toThrow(
      /jti/,
    );
    const numeric = await makeProof(key, { jti: 42 as never });
    await expect(verifyDpopProof({ proof: numeric, method: METHOD, url: URL, now })).rejects.toThrow(
      /jti/,
    );
  });

  it("requires a matching ath when an access token is supplied", async () => {
    const key = await makeKey("ES256");
    const accessToken = "access-token-value";
    const ath = createHash("sha256").update(accessToken).digest("base64url");

    const withAth = await makeProof(key, { ath });
    await expect(
      verifyDpopProof({ proof: withAth, method: METHOD, url: URL, accessToken, now }),
    ).resolves.toMatchObject({ jti: "proof-id" });

    const withoutAth = await makeProof(key);
    await expect(
      verifyDpopProof({ proof: withoutAth, method: METHOD, url: URL, accessToken, now }),
    ).rejects.toThrow(/ath/);

    const wrongAth = await makeProof(key, { ath: "wrong" });
    await expect(
      verifyDpopProof({ proof: wrongAth, method: METHOD, url: URL, accessToken, now }),
    ).rejects.toThrow(/ath/);

    const wrongToken = await makeProof(key, { ath });
    await expect(
      verifyDpopProof({ proof: wrongToken, method: METHOD, url: URL, accessToken: "other", now }),
    ).rejects.toThrow(/ath/);
  });

  it("ignores ath when no access token is supplied", async () => {
    const key = await makeKey("ES256");
    const proof = await makeProof(key, { ath: "arbitrary" });
    await expect(verifyDpopProof({ proof, method: METHOD, url: URL, now })).resolves.toMatchObject({
      jti: "proof-id",
    });
  });
});
