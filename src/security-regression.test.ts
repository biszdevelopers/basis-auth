import { describe, expect, it } from "vitest";
import { rateLimitInternals } from "./middleware/rateLimit.js";
import { backoffMs, eventKeyFor } from "./oauth/webhook-outbox.js";

describe("rate limit network matching", () => {
  it("matches IPv4 and IPv6 CIDRs, including mapped addresses", () => {
    expect(rateLimitInternals.matchesCidr("10.20.30.40", "10.0.0.0/8")).toBe(true);
    expect(rateLimitInternals.matchesCidr("11.20.30.40", "10.0.0.0/8")).toBe(false);
    expect(rateLimitInternals.matchesCidr("::ffff:10.20.30.40", "10.0.0.0/8")).toBe(true);
    expect(rateLimitInternals.matchesCidr("fd00::1", "fd00::/8")).toBe(true);
    expect(rateLimitInternals.matchesCidr("fe80::1", "fd00::/8")).toBe(false);
    expect(rateLimitInternals.matchesCidr("not-an-ip", "10.0.0.0/8")).toBe(false);
  });
});

describe("webhook outbox helpers", () => {
  it("creates stable idempotency keys per event and destination", () => {
    expect(eventKeyFor({ type: "logout", audience: "aud", userId: "user", jti: "abc" }))
      .toBe("logout:abc");
    expect(eventKeyFor({
      type: "revocation", audience: "aud", jti: "rev", validAfter: 1, expiresAt: null,
    })).toBe("revoke:rev:1");
    expect(eventKeyFor({
      type: "revocation", audience: "aud", jti: "rev", validAfter: 0, expiresAt: null,
    })).toBe("revoke:rev:0");
  });

  it("backs off exponentially with bounded jitter", () => {
    for (let attempt = 1; attempt <= 20; attempt += 1) {
      const delay = backoffMs(attempt);
      const base = Math.min(3600, 2 ** attempt) * 1000;
      expect(delay).toBeGreaterThanOrEqual(base);
      expect(delay).toBeLessThanOrEqual(Math.floor(base * 1.2) + 1);
    }
  });
});
