import { afterEach, describe, expect, it } from "vitest";
import { hashClientSecret, LEGACY_BOOTSTRAP_RESOURCE_HASH, secretMatches } from "./seed.js";

const originalCookieKeys = process.env.OIDC_COOKIE_KEYS;
afterEach(() => {
  if (originalCookieKeys === undefined) delete process.env.OIDC_COOKIE_KEYS;
  else process.env.OIDC_COOKIE_KEYS = originalCookieKeys;
});

describe("client secret hashing", () => {
  it("accepts the matching secret and rejects another one", async () => {
    const encoded = await hashClientSecret("a-sufficiently-long-secret");

    await expect(secretMatches("a-sufficiently-long-secret", encoded)).resolves.toBe(true);
    await expect(secretMatches("a-different-long-secret", encoded)).resolves.toBe(false);
  });

  it("rejects the retired sk-1 resource secret and its committed hash", async () => {
    await expect(secretMatches("sk-1", await hashClientSecret("sk-1"))).resolves.toBe(false);
    await expect(secretMatches("sk-1", LEGACY_BOOTSTRAP_RESOURCE_HASH)).resolves.toBe(false);
    await expect(secretMatches("anything", LEGACY_BOOTSTRAP_RESOURCE_HASH)).resolves.toBe(false);
  });

  it("uses keyed HMAC hashing when cookie keys are configured and still verifies scrypt", async () => {
    process.env.OIDC_COOKIE_KEYS = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
    const encoded = await hashClientSecret("generated-client-secret");
    expect(encoded.startsWith("hmac-sha256:")).toBe(true);
    await expect(secretMatches("generated-client-secret", encoded)).resolves.toBe(true);
    await expect(secretMatches("wrong-client-secret", encoded)).resolves.toBe(false);
    const legacy = await hashClientSecret("legacy-secret");
    expect(legacy.startsWith("hmac-sha256:")).toBe(true);
  });

  it("rejects malformed or truncated hashes without throwing", async () => {
    await expect(secretMatches("secret", null)).resolves.toBe(false);
    await expect(secretMatches("secret", "scrypt:!:!")).resolves.toBe(false);
    await expect(secretMatches("secret", "scrypt:YWJj:")).resolves.toBe(false);
    await expect(secretMatches("secret", "scrypt:YWJj:YWJj")).resolves.toBe(false);
  });
});
