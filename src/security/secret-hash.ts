import { createHash, createHmac, hkdfSync, randomBytes, scrypt as scryptCallback, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(scryptCallback);
const hmacLabel = "basis-auth:client-secret-hash:v1";
const hmacSalt = "basis-auth-secret-hash-v1";
const minimumKeyLength = 32;

interface DerivedKey {
  kid: string;
  key: Buffer;
}

function parseBase64Url(value: string, minBytes: number, maxBytes: number): Buffer | null {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const decoded = Buffer.from(value, "base64url");
  if (decoded.length < minBytes || decoded.length > maxBytes) return null;
  return decoded;
}

function deriveKey(cookieKey: string): DerivedKey {
  if (cookieKey.length < minimumKeyLength) {
    throw new Error("Secret hashing keys must be at least 32 characters");
  }
  const kid = createHash("sha256").update(cookieKey).digest("hex").slice(0, 12);
  const key = Buffer.from(hkdfSync(
    "sha256",
    Buffer.from(cookieKey, "utf8"),
    Buffer.from(hmacSalt, "utf8"),
    Buffer.from(hmacLabel, "utf8"),
    32,
  ));
  return { kid, key };
}

async function hashScrypt(secret: string): Promise<string> {
  const salt = randomBytes(16);
  const digest = (await scrypt(secret, salt, 64)) as Buffer;
  return `scrypt:${salt.toString("base64url")}:${digest.toString("base64url")}`;
}

async function verifyScrypt(secret: string, saltValue: string, digestValue: string): Promise<boolean> {
  const salt = parseBase64Url(saltValue, 8, 64);
  const expected = parseBase64Url(digestValue, 32, 64);
  if (!salt || !expected) return false;
  const actual = (await scrypt(secret, salt, expected.length)) as Buffer;
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

export class SecretHasher {
  private readonly keys: DerivedKey[];

  constructor(cookieKeys: readonly string[]) {
    this.keys = cookieKeys.map(deriveKey);
  }

  async hash(secret: string): Promise<string> {
    if (!secret) throw new Error("Secret must not be empty");
    const primary = this.keys[0];
    if (!primary) return hashScrypt(secret);
    const digest = createHmac("sha256", primary.key).update(secret).digest("base64url");
    return `hmac-sha256:${primary.kid}:${digest}`;
  }

  async verify(secret: string, encoded: string | null): Promise<boolean> {
    if (!secret || !encoded) return false;
    const parts = encoded.split(":");
    if (parts.length !== 3) return false;
    const [algorithm, second, third] = parts;
    if (!algorithm || !second || !third) return false;
    if (algorithm === "scrypt") return verifyScrypt(secret, second, third);
    if (algorithm !== "hmac-sha256") return false;
    if (!/^[0-9a-f]{12}$/.test(second)) return false;
    const derived = this.keys.find((entry) => entry.kid === second);
    if (!derived) return false;
    const expected = parseBase64Url(third, 32, 32);
    if (!expected) return false;
    const actual = createHmac("sha256", derived.key).update(secret).digest();
    return expected.length === actual.length && timingSafeEqual(expected, actual);
  }
}

let cachedEnv: string | undefined;
let cachedHasher: SecretHasher | undefined;

export function createDefaultSecretHasher(): SecretHasher {
  const raw = process.env.OIDC_COOKIE_KEYS ?? "";
  if (cachedHasher && cachedEnv === raw) return cachedHasher;
  const cookieKeys = raw.trim() === "" ? [] : raw.split(",").map((key) => key.trim());
  const hasher = new SecretHasher(cookieKeys);
  cachedEnv = raw;
  cachedHasher = hasher;
  return hasher;
}

export async function hashSecret(secret: string): Promise<string> {
  return createDefaultSecretHasher().hash(secret);
}

export function activeSecretKeyId(): string | undefined {
  const raw = process.env.OIDC_COOKIE_KEYS?.trim();
  if (!raw) return undefined;
  const first = raw.split(",")[0]?.trim();
  if (!first) return undefined;
  return createHash("sha256").update(first).digest("hex").slice(0, 12);
}

export async function verifySecret(secret: string, encoded: string | null): Promise<boolean> {
  return createDefaultSecretHasher().verify(secret, encoded);
}
