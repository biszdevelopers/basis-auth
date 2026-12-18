import { isIP } from "node:net";
import { getConnInfo } from "@hono/node-server/conninfo";
import type { Context, MiddlewareHandler } from "hono";
import { LRUCache } from "lru-cache";

export interface RateLimitOptions {
  windowMs?: number;
  max?: number;
  now?: () => number;
}

interface Bucket {
  count: number;
  resetAt: number;
}

export const DEFAULT_TRUSTED_PROXY_CIDRS = ["127.0.0.1/8", "::1/128"] as const;

function ipv4ToNumber(value: string): number | undefined {
  const parts = value.split(".");
  if (parts.length !== 4) return undefined;
  let result = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return undefined;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return undefined;
    result = result * 256 + octet;
  }
  return result >>> 0;
}

function ipv6ToBytes(value: string): number[] | undefined {
  let input = value.toLowerCase();
  const zoneIndex = input.indexOf("%");
  if (zoneIndex >= 0) input = input.slice(0, zoneIndex);
  if (input.includes(".")) {
    const separator = input.lastIndexOf(":");
    if (separator < 0) return undefined;
    const mapped = ipv4ToNumber(input.slice(separator + 1));
    if (mapped === undefined) return undefined;
    input = `${input.slice(0, separator)}:${(mapped >>> 16).toString(16)}:${(mapped & 0xffff).toString(16)}`;
  }
  const halves = input.split("::");
  if (halves.length > 2) return undefined;
  const parse = (part: string) => part === "" ? [] : part.split(":");
  const left = parse(halves[0] ?? "");
  const right = halves.length === 2 ? parse(halves[1] ?? "") : [];
  const missing = 8 - left.length - right.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return undefined;
  const groups = [...left, ...Array<string>(Math.max(0, missing)).fill("0"), ...right];
  if (groups.length !== 8) return undefined;
  const bytes: number[] = [];
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return undefined;
    const number = Number.parseInt(group, 16);
    bytes.push(number >> 8, number & 0xff);
  }
  return bytes;
}

function normalizeIp(value: string): { family: 4 | 6; value: string } | undefined {
  let address = value.trim().replace(/^\[|\]$/g, "");
  const zoneIndex = address.indexOf("%");
  if (zoneIndex >= 0) address = address.slice(0, zoneIndex);
  const family = isIP(address);
  if (family === 4) return { family: 4, value: address };
  if (family === 6) {
    const lower = address.toLowerCase();
    if (lower.startsWith("::ffff:")) {
      const mapped = ipv4ToNumber(lower.slice(7));
      if (mapped !== undefined) {
        const dotted = [mapped >>> 24, (mapped >>> 16) & 0xff, (mapped >>> 8) & 0xff, mapped & 0xff].join(".");
        return { family: 4, value: dotted };
      }
    }
    return { family: 6, value: lower };
  }
  return undefined;
}

function matchesCidr(address: string, cidr: string): boolean {
  const [networkRaw, prefixRaw] = cidr.trim().split("/");
  if (!networkRaw) return false;
  const addressIp = normalizeIp(address);
  const networkIp = normalizeIp(networkRaw);
  if (!addressIp || !networkIp || addressIp.family !== networkIp.family) return false;
  if (addressIp.family === 4) {
    const prefix = prefixRaw === undefined ? 32 : Number(prefixRaw);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
    const left = ipv4ToNumber(addressIp.value)!;
    const right = ipv4ToNumber(networkIp.value)!;
    if (prefix === 0) return true;
    const mask = (0xffffffff << (32 - prefix)) >>> 0;
    return (left & mask) === (right & mask);
  }
  const prefix = prefixRaw === undefined ? 128 : Number(prefixRaw);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return false;
  const left = ipv6ToBytes(addressIp.value);
  const right = ipv6ToBytes(networkIp.value);
  if (!left || !right) return false;
  const fullBytes = Math.floor(prefix / 8);
  const remainingBits = prefix % 8;
  for (let index = 0; index < fullBytes; index += 1) {
    if (left[index] !== right[index]) return false;
  }
  if (remainingBits === 0) return true;
  const mask = 0xff << (8 - remainingBits) & 0xff;
  return (left[fullBytes]! & mask) === (right[fullBytes]! & mask);
}

export function isTrustedProxy(
  address: string | undefined,
  trustedProxyCidrs: readonly string[] = DEFAULT_TRUSTED_PROXY_CIDRS,
): boolean {
  if (!address) return false;
  const normalized = normalizeIp(address);
  if (!normalized) return false;
  return trustedProxyCidrs.some((cidr) => matchesCidr(normalized.value, cidr));
}

/**
 * Fixed-window in-memory rate limiter.
 *
 * Single-instance only: state lives in the process. For horizontally scaled
 * deployments this can be replaced with a shared store.
 */
export class RateLimiter {
  private readonly buckets: LRUCache<string, Bucket>;
  private readonly windowMs: number;
  private readonly max: number;
  private readonly now: () => number;

  constructor(options: RateLimitOptions = {}) {
    this.windowMs = options.windowMs ?? 60_000;
    this.max = options.max ?? 60;
    this.now = options.now ?? Date.now;
    this.buckets = new LRUCache<string, Bucket>({ max: 10_000, ttl: this.windowMs });
  }

  /** Returns true if the request is allowed, false if the limit is exceeded. */
  allow(key: string): boolean {
    const now = this.now();
    const bucket = this.buckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      this.buckets.set(key, { count: 1, resetAt: now + this.windowMs });
      return true;
    }
    bucket.count += 1;
    return bucket.count <= this.max;
  }

  /** Seconds remaining in the current window for a key (0 when no window is active). */
  retryAfter(key: string): number {
    const bucket = this.buckets.peek(key);
    if (!bucket) return 0;
    return Math.max(0, Math.ceil((bucket.resetAt - this.now()) / 1000));
  }
}

export function rateLimit(
  limiter: RateLimiter,
  keyFor: (c: Context) => string,
): MiddlewareHandler {
  return async (c, next) => {
    const key = keyFor(c);
    if (limiter.allow(key)) {
      await next();
      return;
    }
    c.header("Retry-After", String(limiter.retryAfter(key)));
    c.status(429);
    return c.json({ error: "too_many_requests", error_description: "Too many requests" });
  };
}

export function clientIp(
  c: Context,
  remoteAddress?: string,
  trustedProxyCidrs: readonly string[] = DEFAULT_TRUSTED_PROXY_CIDRS,
): string {
  let remote = remoteAddress;
  if (remote === undefined) {
    try {
      remote = getConnInfo(c).remote.address;
    } catch {
      remote = undefined;
    }
  }
  if (!isTrustedProxy(remote, trustedProxyCidrs)) return remote || "unknown";
  const forwarded = c.req.header("x-forwarded-for");
  if (forwarded) {
    const chain = forwarded.split(",").map((part) => part.trim()).filter(Boolean);
    for (let index = chain.length - 1; index >= 0; index -= 1) {
      const candidate = chain[index]!;
      const normalized = normalizeIp(candidate);
      if (!normalized) continue;
      if (!isTrustedProxy(normalized.value, trustedProxyCidrs)) return normalized.value;
    }
    const leftmost = normalizeIp(chain[0] ?? "");
    if (leftmost) return leftmost.value;
  }
  const real = normalizeIp(c.req.header("x-real-ip") ?? "");
  if (real) return real.value;
  return remote || "unknown";
}

export const rateLimitInternals = { matchesCidr, normalizeIp };
