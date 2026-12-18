import type { Context } from "hono";

export function hasSameOrigin(c: Context, expectedOrigin: string): boolean {
  const origin = c.req.header("origin");
  if (origin !== undefined) return origin === expectedOrigin;
  const site = c.req.header("sec-fetch-site");
  return site === "same-origin" || site === "none";
}

export function isCrossSiteRequest(c: Context, expectedOrigin: string): boolean {
  const site = c.req.header("sec-fetch-site");
  if (site === "cross-site") return true;
  const origin = c.req.header("origin");
  return origin !== undefined && origin !== expectedOrigin;
}
