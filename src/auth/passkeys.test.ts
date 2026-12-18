import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { AppConfig } from "../config.js";
import {
  generateRecoveryCodes,
  hashRecoveryCode,
  isUniqueViolation,
  normalizeRecoveryCode,
  sanitizeNickname,
  ssoCookieOptions,
  webauthnCookieDeleteOptions,
  webauthnCookieOptions,
} from "./passkeys.js";

function config(environment: AppConfig["environment"]): AppConfig {
  return {
    environment,
    issuer: environment === "production" ? "https://auth.example.test" : "http://localhost:3000",
    sessionAbsoluteMaxMs: 30 * 24 * 60 * 60 * 1000,
    cookieKeys: ["a".repeat(32)],
    features: {
      passkeys: true,
      recoveryCodes: true,
      preprovisioning: false,
      accountCenter: false,
      stepUp: false,
      federation: false,
      dpop: false,
      par: false,
      jar: false,
      clientAssertions: false,
      introspection: false,
    },
  } as AppConfig;
}

describe("recovery code helpers", () => {
  it("normalizes spaces, hyphens, and case", () => {
    expect(normalizeRecoveryCode(" ab12-cd34 ef56\t7890 ")).toBe("AB12CD34EF567890");
    expect(normalizeRecoveryCode("ab12--cd34")).toBe("AB12CD34");
  });

  it("hashes the normalized code with a sha256 prefix", () => {
    const expected = `sha256:${createHash("sha256").update("AB12CD34EF567890").digest("hex")}`;
    expect(hashRecoveryCode("ab12-cd34 ef56 7890")).toBe(expected);
    expect(hashRecoveryCode("AB12CD34EF567890")).toBe(expected);
  });

  it("generates ten unique 128-bit codes grouped with hyphens", () => {
    const codes = generateRecoveryCodes(10);
    expect(codes).toHaveLength(10);
    expect(new Set(codes).size).toBe(10);
    for (const code of codes) {
      expect(code).toMatch(/^[0-9A-F]{4}(?:-[0-9A-F]{4}){7}$/);
      expect(normalizeRecoveryCode(code)).toMatch(/^[0-9A-F]{32}$/);
    }
  });
});

describe("sanitizeNickname", () => {
  it("trims, strips control characters, and caps length", () => {
    expect(sanitizeNickname("  Laptop\u0007 Key  ")).toBe("Laptop Key");
    expect(sanitizeNickname("a".repeat(120))).toBe("a".repeat(80));
    expect(sanitizeNickname("   ")).toBeNull();
    expect(sanitizeNickname(42)).toBeNull();
    expect(sanitizeNickname(undefined)).toBeNull();
  });
});

describe("cookie options", () => {
  it("sets Secure without Domain in production", () => {
    const production = config("production");
    const sso = ssoCookieOptions(production);
    expect(sso).toEqual({
      httpOnly: true,
      secure: true,
      sameSite: "Lax",
      path: "/",
      maxAge: 30 * 24 * 60 * 60,
    });
    expect(webauthnCookieOptions(production, "/oauth")).toEqual({
      httpOnly: true,
      secure: true,
      sameSite: "Lax",
      path: "/oauth",
      maxAge: 300,
    });
    expect(webauthnCookieDeleteOptions(production, "/oauth")).toEqual({ path: "/oauth" });
  });

  it("uses Domain=localhost without Secure outside production", () => {
    const development = config("development");
    expect(ssoCookieOptions(development)).toEqual({
      httpOnly: true,
      secure: false,
      sameSite: "Lax",
      path: "/",
      domain: "localhost",
      maxAge: 30 * 24 * 60 * 60,
    });
    expect(webauthnCookieOptions(development, "/account")).toEqual({
      httpOnly: true,
      secure: false,
      sameSite: "Lax",
      path: "/account",
      domain: "localhost",
      maxAge: 300,
    });
    expect(webauthnCookieDeleteOptions(development, "/account")).toEqual({
      path: "/account",
      domain: "localhost",
    });
  });
});

describe("isUniqueViolation", () => {
  it("detects postgres unique violations directly and on wrapped causes", () => {
    expect(isUniqueViolation({ code: "23505" })).toBe(true);
    expect(isUniqueViolation({ cause: { code: "23505" } })).toBe(true);
    expect(isUniqueViolation({ code: "23503" })).toBe(false);
    expect(isUniqueViolation(null)).toBe(false);
  });
});
