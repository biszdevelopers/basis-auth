import { createHash, randomBytes } from "node:crypto";
import type { AppConfig } from "../config.js";

const NICKNAME_MAX_LENGTH = 80;
const WEBAUTHN_COOKIE_MAX_AGE = 300;

export function normalizeRecoveryCode(code: string) {
  return code.replace(/[\s-]+/g, "").toUpperCase();
}

export function hashRecoveryCode(code: string) {
  const normalized = normalizeRecoveryCode(code);
  return `sha256:${createHash("sha256").update(normalized).digest("hex")}`;
}

export function generateRecoveryCodes(count = 10) {
  const codes: string[] = [];
  const seen = new Set<string>();
  while (codes.length < count) {
    const hex = randomBytes(16).toString("hex").toUpperCase();
    if (seen.has(hex)) continue;
    seen.add(hex);
    codes.push(hex.match(/.{4}/g)!.join("-"));
  }
  return codes;
}

export function sanitizeNickname(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const cleaned = value
    .replace(/[\u0000-\u001f\u007f]/g, "")
    .trim()
    .slice(0, NICKNAME_MAX_LENGTH)
    .trim();
  return cleaned.length > 0 ? cleaned : null;
}

function baseCookieOptions(config: AppConfig) {
  return {
    httpOnly: true,
    secure: config.environment === "production",
    sameSite: "Lax" as const,
    ...(config.environment !== "production" ? { domain: "localhost" } : {}),
  };
}

export function ssoCookieOptions(config: AppConfig) {
  return {
    ...baseCookieOptions(config),
    path: "/",
    maxAge: Math.floor(config.sessionAbsoluteMaxMs / 1000),
  };
}

export function webauthnCookieOptions(config: AppConfig, path: "/oauth" | "/account") {
  return {
    ...baseCookieOptions(config),
    path,
    maxAge: WEBAUTHN_COOKIE_MAX_AGE,
  };
}

export function webauthnCookieDeleteOptions(config: AppConfig, path: "/oauth" | "/account") {
  return {
    path,
    ...(config.environment !== "production" ? { domain: "localhost" } : {}),
  };
}

export function isUniqueViolation(error: unknown) {
  if (!error || typeof error !== "object") return false;
  const candidate = error as { code?: unknown; cause?: { code?: unknown } };
  return candidate.code === "23505" || candidate.cause?.code === "23505";
}
