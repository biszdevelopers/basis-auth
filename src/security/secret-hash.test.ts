import { afterEach, describe, expect, it } from "vitest";
import { SecretHasher, createDefaultSecretHasher, hashSecret, verifySecret } from "./secret-hash.js";

const keyA = "a".repeat(32);
const keyB = "b".repeat(32);
const fixedScryptHash = "scrypt:MDEyMzQ1Njc4OWFiY2RlZg:o8B0LCtV_3PMU3rjzMRNcqw_7c-mRVUl5KPRozO4RHoLiJZXMkS2RXxbfBfWwdHcKg0cR8OLNmHHJBIYnaBhUg";
const originalEnv = process.env.OIDC_COOKIE_KEYS;

afterEach(() => {
  if (originalEnv === undefined) delete process.env.OIDC_COOKIE_KEYS;
  else process.env.OIDC_COOKIE_KEYS = originalEnv;
});

describe("SecretHasher", () => {
  it("verifies legacy scrypt hashes and preserves the stored format", async () => {
    const hasher = new SecretHasher([]);

    await expect(hasher.verify("fixed-test-secret", fixedScryptHash)).resolves.toBe(true);
    await expect(hasher.verify("wrong-secret", fixedScryptHash)).resolves.toBe(false);

    const encoded = await hasher.hash("legacy-secret");
    expect(encoded).toMatch(/^scrypt:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+$/);
    const [, salt, digest] = encoded.split(":");
    expect(Buffer.from(salt!, "base64url")).toHaveLength(16);
    expect(Buffer.from(digest!, "base64url")).toHaveLength(64);
    await expect(hasher.verify("legacy-secret", encoded)).resolves.toBe(true);

    const keyed = new SecretHasher([keyA]);
    await expect(keyed.verify("fixed-test-secret", fixedScryptHash)).resolves.toBe(true);
    expect(await keyed.verify("legacy-secret", encoded)).toBe(true);
  });

  it("hashes with HMAC-SHA-256 using the first key and verifies against any configured key", async () => {
    const hasher = new SecretHasher([keyA, keyB]);
    const encoded = await hasher.hash("generated-secret");
    const parts = encoded.split(":");

    expect(parts).toHaveLength(3);
    expect(parts[0]).toBe("hmac-sha256");
    expect(parts[1]).toMatch(/^[0-9a-f]{12}$/);
    expect(Buffer.from(parts[2]!, "base64url")).toHaveLength(32);
    expect(encoded).toBe(await new SecretHasher([keyA]).hash("generated-secret"));

    const reversed = new SecretHasher([keyB, keyA]);
    await expect(reversed.verify("generated-secret", encoded)).resolves.toBe(true);
    await expect(hasher.verify("wrong-secret", encoded)).resolves.toBe(false);
    await expect(reversed.verify("generated-secret", await new SecretHasher([keyB]).hash("generated-secret"))).resolves.toBe(true);
  });

  it("keeps old hashes verifiable after key rotation and signs new hashes with the first key", async () => {
    const oldHasher = new SecretHasher([keyA]);
    const oldHash = await oldHasher.hash("rotating-secret");
    const oldKid = oldHash.split(":")[1];

    const rotated = new SecretHasher([keyB, keyA]);
    await expect(rotated.verify("rotating-secret", oldHash)).resolves.toBe(true);

    const newHash = await rotated.hash("rotating-secret");
    const newKid = newHash.split(":")[1];
    expect(newKid).not.toBe(oldKid);
    expect(newHash).toBe(await new SecretHasher([keyB]).hash("rotating-secret"));
    await expect(rotated.verify("rotating-secret", newHash)).resolves.toBe(true);
    await expect(oldHasher.verify("rotating-secret", newHash)).resolves.toBe(false);
    await expect(new SecretHasher([keyB]).verify("rotating-secret", oldHash)).resolves.toBe(false);
  });

  it("rejects empty secrets and malformed encodings without throwing", async () => {
    const hasher = new SecretHasher([keyA]);
    const valid = await hasher.hash("secret");
    const [algorithm, kid, digest] = valid.split(":");
    const [scryptAlgorithm, scryptSalt, scryptDigest] = fixedScryptHash.split(":");
    const tamper = (value: string) => `${value.startsWith("A") ? "B" : "A"}${value.slice(1)}`;
    const tamperedDigest = tamper(digest!);
    const tamperedScrypt = `${scryptAlgorithm}:${scryptSalt}:${tamper(scryptDigest!)}`;
    const malformed: Array<string | null> = [
      null,
      "",
      "garbage",
      "scrypt:",
      "scrypt:!:!",
      "scrypt:YWJj:",
      "scrypt:YWJj:YWJj",
      tamperedScrypt,
      `${valid}:extra`,
      `${algorithm}:${kid}:not base64!`,
      `hmac-sha256:${kid}:${Buffer.alloc(16).toString("base64url")}`,
      `hmac-sha256:000000000000:${digest}`,
      `hmac-sha256:${kid}:${tamperedDigest}`,
      `unknown:${kid}:${digest}`,
    ];

    await expect(hasher.hash("")).rejects.toThrow();
    await expect(hasher.verify("", valid)).resolves.toBe(false);
    for (const encoded of malformed) {
      await expect(hasher.verify("secret", encoded)).resolves.toBe(false);
    }
  });

  it("throws for short constructor keys and treats an explicit empty list as scrypt fallback", async () => {
    expect(() => new SecretHasher(["a".repeat(31)])).toThrow();
    expect(() => new SecretHasher([""])).toThrow();

    const hasher = new SecretHasher([]);
    const encoded = await hasher.hash("no-key-secret");
    expect(encoded.startsWith("scrypt:")).toBe(true);
    await expect(hasher.verify("no-key-secret", encoded)).resolves.toBe(true);
  });

  it("falls back to scrypt via the default hasher when OIDC_COOKIE_KEYS is absent or empty", async () => {
    delete process.env.OIDC_COOKIE_KEYS;
    const encoded = await hashSecret("default-secret");
    expect(encoded.startsWith("scrypt:")).toBe(true);
    await expect(verifySecret("default-secret", encoded)).resolves.toBe(true);

    process.env.OIDC_COOKIE_KEYS = "   ";
    const blankEnvEncoded = await hashSecret("default-secret");
    expect(blankEnvEncoded.startsWith("scrypt:")).toBe(true);

    expect(createDefaultSecretHasher()).toBeInstanceOf(SecretHasher);
  });

  it("uses trimmed OIDC_COOKIE_KEYS for HMAC hashing and refreshes when the environment changes", async () => {
    process.env.OIDC_COOKIE_KEYS = ` ${keyA} , ${keyB} `;
    const hmacEncoded = await hashSecret("env-secret");
    expect(hmacEncoded.startsWith("hmac-sha256:")).toBe(true);
    expect(hmacEncoded).toBe(await new SecretHasher([keyA]).hash("env-secret"));
    await expect(verifySecret("env-secret", hmacEncoded)).resolves.toBe(true);

    process.env.OIDC_COOKIE_KEYS = keyB;
    const rotatedEncoded = await hashSecret("env-secret");
    expect(rotatedEncoded).toBe(await new SecretHasher([keyB]).hash("env-secret"));
    expect(rotatedEncoded).not.toBe(hmacEncoded);

    process.env.OIDC_COOKIE_KEYS = "";
    expect((await hashSecret("env-secret")).startsWith("scrypt:")).toBe(true);

    process.env.OIDC_COOKIE_KEYS = "too-short";
    await expect(hashSecret("env-secret")).rejects.toThrow();
  });
});
