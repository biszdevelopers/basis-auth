import { getConnInfo } from "@hono/node-server/conninfo";
import { createHmac, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { renderErrorPage } from "@basis/schema/error-page";
import { serveStatic } from "@hono/node-server/serve-static";
import { decodeJwt, decodeProtectedHeader } from "jose";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { bodyLimit } from "hono/body-limit";
import { Hono, type Context, type MiddlewareHandler } from "hono";
import { secureHeaders } from "hono/secure-headers";
import {
  DEVELOPMENT_DEMO_CALLBACK_PATH,
  DEVELOPMENT_DEMO_CLIENT_ID,
  DEVELOPMENT_DEMO_PATH,
  type AppConfig,
} from "./config.js";
import type { IdentityService } from "./identity.js";
import type { KeyService } from "./oauth/keys.js";
import { APIError, OAuthError } from "./oauth/errors.js";
import { assertClientAllowsEmail, type OAuthService } from "./oauth/service.js";
import type { SessionService } from "./oauth/sessions.js";
import {
  microsoftAuthErrorPayload,
  resolveAuthErrorCode,
  type MicrosoftService,
  userFacingMicrosoftAuthError,
} from "./microsoft.js";
import { clientIp, isTrustedProxy, rateLimit, RateLimiter } from "./middleware/rateLimit.js";
import { log } from "./log.js";
import type { Database } from "./database/client.js";
import type { AuditService } from "./audit.js";
import { createPasskeyRoutes } from "./auth/routes.js";
import { createAccountRoutes } from "./auth/account-routes.js";
import { createFederationRoutes, federationProviderAvailableForClient } from "./auth/federation.js";
import { metrics, metricsMiddleware } from "./observability.js";
import { pkceChallenge, randomToken } from "./oauth/crypto.js";
import { isRasterContentType } from "./security/images.js";
import { hasSameOrigin, isCrossSiteRequest } from "./security/origin.js";

const SSO_COOKIE = "basis_sso";
const INTERACTION_COOKIE = "basis_bridge_id";
const ERROR_COOKIE = "basis_bridge_error";
const DEVELOPMENT_DEMO_COOKIE = "basis_dev_demo";
const webDistRoot = fileURLToPath(new URL("../web/dist", import.meta.url));
let cachedIndexHtml: Promise<string> | undefined;
function loadIndexHtml() {
  cachedIndexHtml ??= readFile(join(webDistRoot, "index.html"), "utf8");
  return cachedIndexHtml;
}

function renderBrowserErrorPage(error: NonNullable<Parameters<typeof renderErrorPage>[0]>) {
  // The shared template logs the payload with an inline script; this service
  // omits that script so a strict script-src CSP can be enforced.
  return renderErrorPage(error)
    .replace(` (${error.code})</h1>`, "</h1>")
    .replace(/<script>[\s\S]*?<\/script>/g, "");
}

function escapeHtml(value: string) {
  return value.replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[character]!);
}

function renderDevelopmentDemo(title: string, body: string) {
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(title)}</title></head>
<body><main><h1>${escapeHtml(title)}</h1>${body}</main></body>
</html>`;
}

type OAuthRequestBody = Record<string, unknown>;

function formValue(body: OAuthRequestBody, key: string) {
  const value = body[key];
  return typeof value === "string" ? value : undefined;
}

async function oauthRequestBody(c: Context): Promise<OAuthRequestBody> {
  const contentType = c.req.header("content-type")?.split(";", 1)[0]?.trim().toLowerCase();
  if (contentType === "application/json") {
    let body: unknown;
    try {
      body = await c.req.json();
    } catch {
      throw new OAuthError("invalid_request", "Request body must be valid JSON");
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      throw new OAuthError("invalid_request", "Request body must be a JSON object");
    }
    return body as OAuthRequestBody;
  }
  return await c.req.parseBody();
}

function clientCredentials(c: Context, body: OAuthRequestBody, allowBodySecret = false) {
  const clientAssertion = formValue(body, "client_assertion");
  if (clientAssertion) {
    if (!formValue(body, "client_id")) {
      throw new OAuthError("invalid_client", "client_id is required with client_assertion", 401);
    }
    if (c.req.header("authorization")) {
      throw new OAuthError("invalid_client", "Use only one client authentication method", 401);
    }
    if (formValue(body, "client_assertion_type") !== "urn:ietf:params:oauth:client-assertion-type:jwt-bearer") {
      throw new OAuthError("invalid_client", "Unsupported client_assertion_type", 401);
    }
    if (formValue(body, "client_secret")) {
      throw new OAuthError("invalid_client", "Use only one client authentication method", 401);
    }
    return {
      clientId: formValue(body, "client_id") ?? "",
      clientSecret: undefined as string | undefined,
      clientAssertion,
    };
  }
  const authorization = c.req.header("authorization");
  if (authorization?.startsWith("Basic ")) {
    let decoded: string;
    try {
      decoded = Buffer.from(authorization.slice(6), "base64").toString("utf8");
    } catch {
      throw new OAuthError("invalid_client", "Malformed client authorization", 401);
    }
    const separator = decoded.indexOf(":");
    if (separator < 1) throw new OAuthError("invalid_client", "Malformed client authorization", 401);
    const decode = (value: string) => {
      try {
        return decodeURIComponent(value.replace(/\+/g, " "));
      } catch {
        throw new OAuthError("invalid_client", "Malformed client authorization", 401);
      }
    };
    return {
      clientId: decode(decoded.slice(0, separator)),
      clientSecret: decode(decoded.slice(separator + 1)),
      clientAssertion: undefined as string | undefined,
    };
  }
  const clientSecret = formValue(body, "client_secret");
  if (clientSecret && !allowBodySecret) {
    throw new OAuthError("invalid_client", "Use client_secret_basic for confidential clients", 401);
  }
  return {
    clientId: formValue(body, "client_id") ?? "",
    clientSecret: allowBodySecret ? clientSecret : undefined,
    clientAssertion: undefined as string | undefined,
  };
}

function acceptsHtml(c: Context) {
  return c.req.method === "GET" && c.req.header("accept")?.includes("text/html");
}

interface AuthorizeInput {
  clientId?: string;
  redirectUri?: string;
  responseType?: string;
  scope?: string;
  resources: string[];
  state?: string;
  nonce?: string;
  codeChallenge?: string;
  codeChallengeMethod?: string;
  prompt?: string;
  maxAge?: number;
  loginHint?: string;
}

function buildAuthorizeInput(
  values: Record<string, string | string[] | undefined>,
  forcedClientId?: string,
): AuthorizeInput {
  const single = (key: string) => {
    const value = values[key];
    return Array.isArray(value) ? value[0] : value;
  };
  const resources = values.resource === undefined
    ? []
    : Array.isArray(values.resource) ? values.resource : [values.resource];
  const maxAgeRaw = single("max_age");
  let maxAge: number | undefined;
  if (maxAgeRaw !== undefined) {
    if (!/^\d+$/.test(maxAgeRaw)) {
      throw new OAuthError("invalid_request", "max_age must be a non-negative integer");
    }
    maxAge = Number(maxAgeRaw);
  }
  const prompt = single("prompt");
  if (prompt && !/^[A-Za-z _-]{0,200}$/.test(prompt)) {
    throw new OAuthError("invalid_request", "prompt contains invalid characters");
  }
  const clientId = forcedClientId ?? single("client_id");
  const hint = single("login_hint");
  return {
    clientId,
    redirectUri: single("redirect_uri"),
    responseType: single("response_type"),
    scope: single("scope"),
    resources,
    state: single("state"),
    nonce: single("nonce"),
    codeChallenge: single("code_challenge"),
    codeChallengeMethod: single("code_challenge_method"),
    prompt: prompt?.trim() || undefined,
    maxAge,
    loginHint: hint?.trim().slice(0, 320) || undefined,
  };
}

export function createApp(
  config: AppConfig,
  oauth: OAuthService,
  keys: KeyService,
  sessions: SessionService,
  identity: IdentityService,
  microsoft: MicrosoftService,
  audit?: AuditService,
  ready?: () => Promise<boolean>,
  db?: Database,
) {
  const app = new Hono();
  const cookieOptions = {
    httpOnly: true,
    secure: config.environment === "production",
    sameSite: "Lax" as const,
    path: "/",
    ...(config.environment !== "production" ? { domain: "localhost" } : {}),
  };
  const deleteCookieOptions = {
    path: "/",
    ...(config.environment !== "production" ? { domain: "localhost" } : {}),
  };
  const csrfToken = (uid: string) =>
    createHmac("sha256", config.cookieKeys[0]!).update(`interaction:${uid}`).digest("base64url");
  const csrfValid = (uid: string, value?: string) => {
    if (!value) return false;
    const expected = Buffer.from(csrfToken(uid));
    const supplied = Buffer.from(value);
    return expected.length === supplied.length && timingSafeEqual(expected, supplied);
  };
  const signDevelopmentDemoState = (state: string, verifier: string) => {
    const payload = Buffer.from(JSON.stringify({ state, verifier })).toString("base64url");
    const signature = createHmac("sha256", config.cookieKeys[0]!).update(payload).digest("base64url");
    return `${payload}.${signature}`;
  };
  const readDevelopmentDemoState = (value?: string) => {
    if (!value) return undefined;
    const [payload, signature] = value.split(".");
    if (!payload || !signature) return undefined;
    const expected = createHmac("sha256", config.cookieKeys[0]!).update(payload).digest("base64url");
    const expectedBytes = Buffer.from(expected);
    const suppliedBytes = Buffer.from(signature);
    if (expectedBytes.length !== suppliedBytes.length || !timingSafeEqual(expectedBytes, suppliedBytes)) {
      return undefined;
    }
    try {
      const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
      return typeof parsed?.state === "string" && typeof parsed?.verifier === "string"
        ? parsed as { state: string; verifier: string }
        : undefined;
    } catch {
      return undefined;
    }
  };
  const encodeErrorPayload = (payload: unknown) =>
    Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
  const errorPayload = (error: unknown) =>
    error instanceof OAuthError
      ? error.toJSON()
      : {
          status: 500,
          error: "server_error",
          code: 50040,
          error_description: "The request could not be completed",
        };
  const originalAuthorizationUri = async (c: Context) => {
    try {
      const request = await oauth.getAuthorization(getCookie(c, INTERACTION_COOKIE)!);
      return request.initialUri.startsWith("/oauth/authorize")
        ? request.initialUri
        : "/oauth/authorize";
    } catch {
      return "/oauth/authorize";
    }
  };
  const frontendFlowError = async (c: Context, error: unknown) => {
    if (!(error instanceof OAuthError)) log.error(error, "Frontend flow error");
    const redirectTo = await originalAuthorizationUri(c);
    setCookie(c, ERROR_COOKIE, encodeErrorPayload(errorPayload(error)), {
      ...cookieOptions,
      httpOnly: false,
      path: "/oauth",
      maxAge: 10 * 60,
    });
    if (c.req.header("accept")?.includes("application/json")) {
      return c.json({ redirectTo });
    }
    return c.redirect(redirectTo, 303);
  };

  const features = config.features ?? {
    passkeys: false,
    recoveryCodes: false,
    preprovisioning: false,
    accountCenter: false,
    stepUp: false,
    federation: false,
    dpop: false,
    par: false,
    jar: false,
    clientAssertions: false,
    introspection: false,
  };
  const authMethods = [
    "client_secret_basic",
    "client_secret_post",
    "none",
    ...(features.clientAssertions ? ["private_key_jwt"] : []),
    ...(config.mtlsClientCertHeader ? ["tls_client_auth"] : []),
  ];

  const openidConfiguration = {
    issuer: config.issuer,
    authorization_endpoint: `${config.issuer}/oauth/authorize`,
    token_endpoint: `${config.issuer}/oauth/token`,
    userinfo_endpoint: `${config.issuer}/oauth/userinfo`,
    jwks_uri: `${config.issuer}/oauth/jwks`,
    revocation_endpoint: `${config.issuer}/oauth/revoke`,
    revocation_endpoint_auth_methods_supported: ["client_secret_basic", "none"],
    end_session_endpoint: `${config.issuer}/oauth/logout`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: ["RS256"],
    token_endpoint_auth_methods_supported: authMethods,
    scopes_supported: ["openid", "profile", "email", "offline_access"],
    claims_supported: ["sub", "name", "picture", "email", "auth_time", "nonce"],
    code_challenge_methods_supported: ["S256"],
    ...(features.par ? {
      pushed_authorization_request_endpoint: `${config.issuer}/oauth/par`,
      require_pushed_authorization_requests: false,
    } : {}),
    ...(features.introspection ? { introspection_endpoint: `${config.issuer}/oauth/introspect` } : {}),
    ...(features.dpop ? { dpop_signing_alg_values_supported: ["ES256", "ES384", "EdDSA", "RS256"] } : {}),
    ...(features.clientAssertions ? {
      token_endpoint_auth_signing_alg_values_supported: ["ES256", "ES384", "EdDSA", "RS256"],
    } : {}),
    ...(features.jar ? { request_parameter_supported: true } : {}),
    request_uri_parameter_supported: features.par,
  };
  const oauthAuthorizationServerConfiguration = {
    issuer: config.issuer,
    authorization_endpoint: `${config.issuer}/oauth/authorize`,
    token_endpoint: `${config.issuer}/oauth/token`,
    jwks_uri: `${config.issuer}/oauth/jwks`,
    revocation_endpoint: `${config.issuer}/oauth/revoke`,
    revocation_endpoint_auth_methods_supported: ["client_secret_basic", "none"],
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
    token_endpoint_auth_methods_supported: authMethods,
    code_challenge_methods_supported: ["S256"],
    ...(features.par ? {
      pushed_authorization_request_endpoint: `${config.issuer}/oauth/par`,
      require_pushed_authorization_requests: false,
    } : {}),
    ...(features.introspection ? { introspection_endpoint: `${config.issuer}/oauth/introspect` } : {}),
    ...(features.dpop ? { dpop_signing_alg_values_supported: ["ES256", "ES384", "EdDSA", "RS256"] } : {}),
    ...(features.clientAssertions ? {
      token_endpoint_auth_signing_alg_values_supported: ["ES256", "ES384", "EdDSA", "RS256"],
    } : {}),
    ...(features.jar ? { request_parameter_supported: true } : {}),
    request_uri_parameter_supported: features.par,
  };

  const limiter = new RateLimiter({ windowMs: 60_000, max: 120 });
  const trustedProxyCidrs = config.trustedProxyCidrs ?? ["127.0.0.1/8", "::1/128"];
  const limitKey = (label: string) => (c: Context) =>
    `${label}:${clientIp(c, undefined, trustedProxyCidrs)}`;
  const mtlsThumbprint = (c: Context) => {
    const header = config.mtlsClientCertHeader;
    if (!header) return undefined;
    try {
      const remote = getConnInfo(c).remote.address;
      if (!isTrustedProxy(remote, trustedProxyCidrs)) return undefined;
    } catch {
      return undefined;
    }
    const value = c.req.header(header)?.trim().toLowerCase();
    return value && /^[a-f0-9]{64}$/.test(value) ? value : undefined;
  };
  const bodyGuard = (maxSize: number) => bodyLimit({
    maxSize,
    onError: (c) => c.json({ error: "payload_too_large", error_description: "Request body is too large" }, 413),
  });
  const csp = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    `connect-src 'self'${config.environment === "development" ? " ws://localhost:* http://localhost:*" : ""}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");

  const allowedOrigins = (process.env.CORS_ALLOWED_ORIGINS ?? "")
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
  const corsMiddleware = (origins: string[]): MiddlewareHandler => {
    return async (c, next) => {
      const origin = c.req.header("origin");
      if (origin && origins.includes(origin)) {
        c.header("Access-Control-Allow-Origin", origin);
        c.header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        c.header("Access-Control-Allow-Headers", "Authorization, Content-Type");
      }
      if (c.req.method === "OPTIONS") return new Response(null, { status: 204, headers: c.res.headers });
      await next();
    };
  };

  app.use("/api/picture/*", async (c, next) => {
    await next();
    c.header("Cross-Origin-Resource-Policy", "same-site");
  });
  app.use("*", async (c, next) => {
    const incoming = c.req.header("x-request-id");
    const requestId = incoming && /^[A-Za-z0-9._-]{8,128}$/.test(incoming)
      ? incoming
      : crypto.randomUUID();
    c.header("X-Request-Id", requestId);
    const started = performance.now();
    await next();
    if (config.environment !== "test") {
      console.log(JSON.stringify({
        level: "info",
        requestId,
        method: c.req.method,
        path: c.req.path,
        status: c.res.status,
        durationMs: Number((performance.now() - started).toFixed(2)),
      }));
    }
  });
  app.use("*", metricsMiddleware("public"));
  app.use("*", secureHeaders());
  app.use("*", async (c, next) => {
    await next();
    if (!c.res.headers.has("content-security-policy")) {
      c.header("Content-Security-Policy", csp);
    }
    c.header("X-Frame-Options", "DENY");
    c.header("Referrer-Policy", "no-referrer");
    c.header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
  });
  const recordAudit = async (
    c: Context,
    input: {
      actorType: string;
      actorId?: string | null;
      action: string;
      targetType?: string | null;
      targetId?: string | null;
      outcome?: "success" | "failure" | "denied";
      metadata?: Record<string, unknown>;
    },
  ) => {
    if (!audit) return;
    try {
      await audit.log({
        ...input,
        requestId: c.res.headers.get("X-Request-Id"),
        ip: clientIp(c, undefined, trustedProxyCidrs),
      });
    } catch (error) {
      log.error(error, "Audit write failed");
    }
  };
  app.use("/oauth/*", async (c, next) => {
    if (!["/oauth/jwks"].includes(c.req.path)) c.header("Cache-Control", "no-store");
    await next();
  });
  app.get("/health", (c) => {
    c.header("Cache-Control", "no-store");
    return c.json({ status: "ok" });
  });
  if (ready) {
    app.get("/ready", async (c) => {
      c.header("Cache-Control", "no-store");
      try {
        return (await ready()) ? c.json({ status: "ready" }) : c.json({ status: "unavailable" }, 503);
      } catch {
        return c.json({ status: "unavailable" }, 503);
      }
    });
  }

  app.get("/", async (c) => {
    if (config.environment === "development") {
      return c.html(renderDevelopmentDemo(
        "basis-auth development",
        `<p><a href="${DEVELOPMENT_DEMO_PATH}">Run the OIDC demo flow</a></p>`,
      ));
    }
    return c.html(renderErrorPage(null));
  });

  if (config.environment === "development") {
    app.get(DEVELOPMENT_DEMO_PATH, (c) => {
      const state = randomToken();
      const nonce = randomToken();
      const verifier = randomToken(48);
      const callbackUrl = `${config.issuer}${DEVELOPMENT_DEMO_CALLBACK_PATH}`;
      const authorizationUrl = new URL("/oauth/authorize", config.issuer);
      authorizationUrl.searchParams.set("client_id", DEVELOPMENT_DEMO_CLIENT_ID);
      authorizationUrl.searchParams.set("redirect_uri", callbackUrl);
      authorizationUrl.searchParams.set("response_type", "code");
      authorizationUrl.searchParams.set("scope", "openid profile email");
      authorizationUrl.searchParams.set("resource", `${config.issuer}${DEVELOPMENT_DEMO_PATH}`);
      authorizationUrl.searchParams.set("state", state);
      authorizationUrl.searchParams.set("nonce", nonce);
      authorizationUrl.searchParams.set("code_challenge", pkceChallenge(verifier));
      authorizationUrl.searchParams.set("code_challenge_method", "S256");
      setCookie(c, DEVELOPMENT_DEMO_COOKIE, signDevelopmentDemoState(state, verifier), {
        ...cookieOptions,
        path: DEVELOPMENT_DEMO_PATH,
        maxAge: 10 * 60,
      });
      return c.redirect(authorizationUrl.toString(), 302);
    });

    app.get(DEVELOPMENT_DEMO_CALLBACK_PATH, async (c) => {
      const saved = readDevelopmentDemoState(getCookie(c, DEVELOPMENT_DEMO_COOKIE));
      deleteCookie(c, DEVELOPMENT_DEMO_COOKIE, {
        ...deleteCookieOptions,
        path: DEVELOPMENT_DEMO_PATH,
      });
      const code = c.req.query("code");
      const state = c.req.query("state");
      if (!saved || !code || state !== saved.state) {
        return c.html(renderDevelopmentDemo(
          "OIDC demo failed",
          `<p>The callback was missing a valid code or state. <a href="${DEVELOPMENT_DEMO_PATH}">Try again</a>.</p>`,
        ), 400);
      }

      const tokenSet = await oauth.exchangeAuthorizationCode({
        code,
        clientId: DEVELOPMENT_DEMO_CLIENT_ID,
        redirectUri: `${config.issuer}${DEVELOPMENT_DEMO_CALLBACK_PATH}`,
        codeVerifier: saved.verifier,
      });
      const idToken = typeof tokenSet.id_token === "string" ? tokenSet.id_token : undefined;
      if (!idToken) throw new OAuthError("server_error", "The demo flow did not return an ID token", 500);
      const accessToken = typeof tokenSet.access_token === "string" ? tokenSet.access_token : undefined;
      if (!accessToken) throw new OAuthError("server_error", "The demo flow did not return an access token", 500);
      const decodedIdToken = {
        header: decodeProtectedHeader(idToken),
        payload: decodeJwt(idToken),
      };
      const decodedAccessToken = {
        header: decodeProtectedHeader(accessToken),
        payload: decodeJwt(accessToken),
      };
      return c.html(renderDevelopmentDemo(
        "OIDC demo succeeded",
        `<p>The complete authorization-code flow succeeded.</p><h2>Decoded ID token</h2><pre>${escapeHtml(JSON.stringify(decodedIdToken, null, 2))}</pre><h2>Raw ID token</h2><pre>${escapeHtml(idToken)}</pre><h2>Decoded access token</h2><pre>${escapeHtml(JSON.stringify(decodedAccessToken, null, 2))}</pre><h2>Raw access token</h2><pre>${escapeHtml(accessToken)}</pre><p><a href="${DEVELOPMENT_DEMO_PATH}">Run it again</a></p>`,
      ));
    });
  }

  async function currentSession(c: Context) {
    const session = await sessions.find(getCookie(c, SSO_COOKIE));
    if (!session) return undefined;
    const user = await identity.findUser(session.userId);
    return user ? { session, user } : undefined;
  }

  app.get(
    "/api/me",
    rateLimit(limiter, limitKey("me")),
    async (c) => {
    const current = await currentSession(c);
    if (!current || current.user.disabled) return c.json({ error: "unauthorized" }, 401);
    const { session, user } = current;
    c.header("Cache-Control", "no-store");
    return c.json({
      id: user.id,
      provider: user.provider,
      name: user.displayName,
      email: user.email,
      loginExpiresAt: session.expiresAt.toISOString(),
      picture: user.picture && user.pictureContentType && isRasterContentType(user.pictureContentType)
        ? `/api/picture/${user.id}`
        : null,
    });
  });

  app.get(
    "/api/picture/:userId",
    rateLimit(limiter, limitKey("picture")),
    async (c) => {
    const userId = c.req.param("userId");
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(userId)) {
      return c.json({ error: "not_found" }, 404);
    }
    const user = await identity.findUser(userId);
    if (
      !user?.picture ||
      !user.pictureContentType ||
      !isRasterContentType(user.pictureContentType)
    ) {
      return c.json({ error: "not_found" }, 404);
    }
    c.header("Cache-Control", "public, max-age=300");
    c.header("Content-Type", user.pictureContentType);
    c.header("Content-Disposition", 'inline; filename="picture"');
    c.header("Content-Security-Policy", "default-src 'none'; sandbox");
    return c.body(new Uint8Array(user.picture));
  });

  app.get("/.well-known/openid-configuration", (c) => {
    c.header("Cache-Control", "public, max-age=300");
    return c.json(openidConfiguration);
  });
  app.get("/.well-known/oauth-authorization-server", (c) => {
    c.header("Cache-Control", "public, max-age=300");
    return c.json(oauthAuthorizationServerConfiguration);
  });
  app.get("/oauth/jwks", (c) => {
    c.header("Cache-Control", "public, max-age=300, stale-while-revalidate=300");
    return c.json(keys.publicJwks);
  });
  const authBodyLimit = bodyGuard(64 * 1024);
  app.use("/oauth/token", authBodyLimit, rateLimit(limiter, limitKey("token")));
  app.use("/oauth/par", authBodyLimit, rateLimit(limiter, limitKey("par")));
  app.use("/oauth/introspect", authBodyLimit, rateLimit(limiter, limitKey("introspect")));
  app.use("/oauth/revoke", authBodyLimit, rateLimit(limiter, limitKey("revoke")));
  app.use("/oauth/authorize", rateLimit(limiter, limitKey("authorize")));
  app.use("/oauth/interaction/:uid/consent", authBodyLimit, rateLimit(limiter, limitKey("consent")));
  app.use("/oauth/callback/microsoft", rateLimit(limiter, limitKey("microsoft-callback")));
  app.use("/oauth/upstream/microsoft", rateLimit(limiter, limitKey("microsoft-upstream")));
  app.use("/oauth/interaction", rateLimit(limiter, limitKey("interaction")));
  app.use("/oauth/clients/:clientId", rateLimit(limiter, limitKey("client-info")));
  app.use("/oauth/userinfo", rateLimit(limiter, limitKey("userinfo")));
  app.use("/oauth/logout", rateLimit(limiter, limitKey("logout")));
  if (allowedOrigins.length > 0) {
    app.use("/oauth/token", corsMiddleware(allowedOrigins));
    app.use("/oauth/userinfo", corsMiddleware(allowedOrigins));
  }

  app.use("/oauth/token", async (c, next) => {
    c.header("Cache-Control", "no-store");
    c.header("Pragma", "no-cache");
    await next();
  });
  app.use("/oauth/revoke", async (c, next) => {
    c.header("Cache-Control", "no-store");
    await next();
  });

  app.get("/oauth/clients/:clientId", async (c) => {
    return c.json(await oauth.getClientInformation(c.req.param("clientId")));
  });

  app.get("/oauth/authorize", async (c) => {
    const initialUrl = new URL(c.req.url);
    const initialUri = initialUrl.pathname + initialUrl.search;
    const interactionToken = getCookie(c, INTERACTION_COOKIE);
    const bridgeError = getCookie(c, ERROR_COOKIE);
    if (interactionToken) {
      try {
        const request = await oauth.getAuthorization(interactionToken);
        if (request.initialUri === initialUri) {
          return c.html(await loadIndexHtml());
        }
        deleteCookie(c, INTERACTION_COOKIE, { ...deleteCookieOptions, path: "/oauth" });
        deleteCookie(c, ERROR_COOKIE, { ...deleteCookieOptions, path: "/oauth" });
      } catch (error) {
        if (!(error instanceof OAuthError)) throw error;
        deleteCookie(c, INTERACTION_COOKIE, { ...deleteCookieOptions, path: "/oauth" });
        if (bridgeError) return c.html(await loadIndexHtml());
        deleteCookie(c, ERROR_COOKIE, { ...deleteCookieOptions, path: "/oauth" });
      }
    } else if (bridgeError) {
      return c.html(await loadIndexHtml());
    } else {
      deleteCookie(c, ERROR_COOKIE, { ...deleteCookieOptions, path: "/oauth" });
    }

    let authorizeInput: AuthorizeInput;
    try {
      const requestUri = c.req.query("request_uri");
      const requestParam = c.req.query("request");
      if (requestUri) {
        if (!features.par) throw new OAuthError("invalid_request", "Pushed authorization requests are disabled");
        const pushed = await oauth.consumePushedAuthorizationRequest(requestUri, c.req.query("client_id"));
        authorizeInput = buildAuthorizeInput(pushed.params, pushed.clientId);
      } else if (requestParam) {
        if (!features.jar) throw new OAuthError("invalid_request", "Request objects are disabled");
        const clientId = c.req.query("client_id");
        if (!clientId) throw new OAuthError("invalid_request", "client_id is required with request");
        const params = await oauth.verifyRequestObjectForClient(clientId, requestParam);
        authorizeInput = buildAuthorizeInput(params, clientId);
      } else {
        authorizeInput = buildAuthorizeInput({
          client_id: c.req.query("client_id"),
          redirect_uri: c.req.query("redirect_uri"),
          response_type: c.req.query("response_type"),
          scope: c.req.query("scope"),
          resource: c.req.queries("resource"),
          state: c.req.query("state"),
          nonce: c.req.query("nonce"),
          code_challenge: c.req.query("code_challenge"),
          code_challenge_method: c.req.query("code_challenge_method"),
          prompt: c.req.query("prompt"),
          max_age: c.req.query("max_age"),
          login_hint: c.req.query("login_hint"),
        });
      }
    } catch (error) {
      if (!(error instanceof OAuthError)) log.error(error, "Authorization parameter resolution failed");
      setCookie(c, ERROR_COOKIE, encodeErrorPayload(errorPayload(error)), {
        ...cookieOptions,
        httpOnly: false,
        path: "/oauth",
        maxAge: 10 * 60,
      });
      return c.html(await loadIndexHtml());
    }

    const sso = await sessions.find(getCookie(c, SSO_COOKIE));
    let started;
    try {
      started = await oauth.startAuthorization({
        initialUri,
        clientId: authorizeInput.clientId,
        redirectUri: authorizeInput.redirectUri,
        responseType: authorizeInput.responseType,
        scope: authorizeInput.scope,
        resources: authorizeInput.resources,
        state: authorizeInput.state,
        nonce: authorizeInput.nonce,
        codeChallenge: authorizeInput.codeChallenge,
        codeChallengeMethod: authorizeInput.codeChallengeMethod,
        prompt: authorizeInput.prompt,
        maxAge: authorizeInput.maxAge,
        loginHint: authorizeInput.loginHint,
        session: sso ? { userId: sso.userId, authenticatedAt: sso.authenticatedAt } : undefined,
      });
    } catch (error) {
      if (!(error instanceof OAuthError)) log.error(error, "Authorization request failed");
      setCookie(c, ERROR_COOKIE, encodeErrorPayload(errorPayload(error)), {
        ...cookieOptions,
        httpOnly: false,
        path: "/oauth",
        maxAge: 10 * 60,
      });
      return c.html(await loadIndexHtml());
    }

    if (started.autoRedirect) {
      return c.redirect(started.autoRedirect, 302);
    }
    setCookie(c, INTERACTION_COOKIE, started.interactionToken, {
      ...cookieOptions,
      path: "/oauth",
      maxAge: 10 * 60,
    });

    return c.html(await loadIndexHtml());
  });

  app.get("/oauth/interaction", async (c) => {
    const bridgeToken = getCookie(c, INTERACTION_COOKIE);
    if (!bridgeToken) throw new OAuthError("invalid_request", "Interaction cookie is missing");
    const request = await oauth.getAuthorization(bridgeToken);
    let federationProviders: { id: string; name: string }[] = [];
    if (features.federation && (config.federationProviders?.length ?? 0) > 0) {
      try {
        const client = await oauth.clientById(request.clientId);
        if (client) {
          federationProviders = config.federationProviders!
            .filter((provider) => federationProviderAvailableForClient(provider, client.organizations))
            .map((provider) => ({ id: provider.id, name: provider.name }));
        }
      } catch {
        federationProviders = [];
      }
    }
    return c.json({
      uid: request.id,
      prompt: request.userId ? "consent" : "login",
      clientId: request.clientId,
      scopes: request.scopes,
      resources: [request.resource],
      accountId: request.userId,
      csrfToken: csrfToken(request.id),
      microsoftConfigured: Boolean(config.microsoft),
      passkeysEnabled: features.passkeys,
      recoveryCodesEnabled: features.recoveryCodes,
      accountCenterEnabled: features.accountCenter,
      loginHint: request.loginHint,
      federationProviders,
    });
  });

  app.post("/oauth/interaction/:uid/consent", async (c) => {
    const uid = c.req.param("uid");
    if (!csrfValid(uid, c.req.header("x-csrf-token"))) {
      return c.json({ error: "invalid_csrf_token" }, 403);
    }
    const { request } = await oauth.interaction(uid, getCookie(c, INTERACTION_COOKIE));
    const body = await c.req.json<{ action?: string }>();
    if (body.action === "deny") {
      const redirectTo = await oauth.denyAuthorization(request);
      await recordAudit(c, {
        actorType: request.userId ? "user" : "anonymous",
        actorId: request.userId,
        action: "oauth.consent.denied",
        targetType: "client",
        targetId: request.clientId,
      });
      deleteCookie(c, INTERACTION_COOKIE, { ...deleteCookieOptions, path: "/oauth" });
      return c.json({ redirectTo });
    }
    if (body.action !== "allow") return c.json({ error: "invalid_action" }, 400);
    await oauth.grantConsent(request);
    const redirectTo = await oauth.completeAuthorization(request.id);
    await recordAudit(c, {
      actorType: request.userId ? "user" : "anonymous",
      actorId: request.userId,
      action: "oauth.consent.allowed",
      targetType: "client",
      targetId: request.clientId,
    });
    deleteCookie(c, INTERACTION_COOKIE, { ...deleteCookieOptions, path: "/oauth" });
    return c.json({ redirectTo });
  });

  app.get("/oauth/upstream/microsoft", async (c) => {
    try {
      const uid = c.req.query("uid");
      if (!uid) throw new OAuthError("invalid_request", "Interaction is not found or expired");
      const { request, client } = await oauth.interaction(uid, getCookie(c, INTERACTION_COOKIE));
      if (request.userId) throw new OAuthError("invalid_request", "User is already authenticated");
      const redirectTo = (
        await (request.loginHint
          ? microsoft.begin(request.id, client.organizations, request.loginHint)
          : microsoft.begin(request.id, client.organizations))
      ).href;
      if (c.req.header("accept")?.includes("application/json")) {
        return c.json({ redirectTo });
      }
      return c.redirect(redirectTo, 302);
    } catch (error) {
      if (error instanceof OAuthError) {
        return frontendFlowError(c, error);
      }
      log.error(error, "Microsoft upstream begin failed");
      return frontendFlowError(c, error);
    }
  });

  app.get("/oauth/callback/microsoft", async (c) => {
    try {
      const incoming = new URL(c.req.url);
      const callbackUrl = new URL(`${incoming.pathname}${incoming.search}`, config.issuer);
      const result = await microsoft.callback(callbackUrl);
      const { request, client } = await oauth.interaction(
        result.authorizationRequestId,
        getCookie(c, INTERACTION_COOKIE),
      );
      assertClientAllowsEmail(client, result.user.email);
      if (
        result.user.disabled ||
        !client.organizations.some((organization) => organization.id === result.organization.id)
      ) {
        throw new OAuthError("access_denied", "This account is not allowed to sign in to this application.", 403);
      }
      const sessionToken = await sessions.create(result.user.id);
      setCookie(c, SSO_COOKIE, sessionToken, { ...cookieOptions, maxAge: 30 * 24 * 60 * 60 });
      await oauth.attachUser(result.authorizationRequestId, result.user.id, new Date());
      await recordAudit(c, {
        actorType: "user",
        actorId: result.user.id,
        action: "auth.login.succeeded",
        targetType: "client",
        targetId: request.clientId,
        metadata: { method: "microsoft" },
      });
      return c.redirect(request.initialUri, 303);
    } catch (error) {
      const payload = microsoftAuthErrorPayload(error);
      const code = resolveAuthErrorCode(payload);
      const description = userFacingMicrosoftAuthError(payload)
        ?? "Upstream Error: Cannot get your authentication information from Microsoft. Try again later.";
      log.error(error, `Microsoft upstream callback failed (${code.code}: ${code.scenario})`);
      await recordAudit(c, {
        actorType: "anonymous",
        action: "auth.login.failed",
        targetType: "client",
        outcome: "failure",
        metadata: { method: "microsoft", code: code.code },
      });

      return frontendFlowError(
        c,
        error instanceof OAuthError
          ? error
          : new OAuthError("Upstream Error", description, 500, code.code),
      );
    }
  });

  app.post("/oauth/token", async (c) => {
    const body = await oauthRequestBody(c);
    const grantType = formValue(body, "grant_type");
    const credentials = {
      ...clientCredentials(c, body, grantType === "client_credentials"),
      clientCertificateThumbprint: mtlsThumbprint(c),
    };
    if (credentials.clientAssertion && !features.clientAssertions) {
      throw new OAuthError("invalid_client", "private_key_jwt client authentication is disabled", 401);
    }
    let dpopJkt: string | undefined;
    const dpopHeader = c.req.header("dpop");
    if (dpopHeader) {
      if (!features.dpop) throw new OAuthError("invalid_dpop_proof", "DPoP is disabled", 400);
      dpopJkt = await oauth.verifyDpop({
        proof: dpopHeader,
        method: "POST",
        url: `${config.issuer}/oauth/token`,
      });
    }
    let response: Record<string, unknown>;
    if (grantType === "authorization_code") {
      const code = formValue(body, "code");
      if (!code) throw new OAuthError("invalid_request", "code is required");
      response = await oauth.exchangeAuthorizationCode({
        code,
        ...credentials,
        redirectUri: formValue(body, "redirect_uri"),
        codeVerifier: formValue(body, "code_verifier"),
        dpopJkt,
      });
    } else if (grantType === "refresh_token") {
      const refreshToken = formValue(body, "refresh_token");
      if (!refreshToken) throw new OAuthError("invalid_request", "refresh_token is required");
      response = await oauth.exchangeRefreshToken({ refreshToken, ...credentials, dpopJkt });
    } else if (grantType === "client_credentials") {
      response = await oauth.exchangeClientCredentials({
        ...credentials,
        scope: formValue(body, "scope"),
        resource: formValue(body, "resource"),
        dpopJkt,
      });
    } else {
      throw new OAuthError("unsupported_grant_type", "Unsupported grant_type");
    }
    await recordAudit(c, {
      actorType: "client",
      actorId: credentials.clientId || "assertion-client",
      action: `oauth.token.${grantType}`,
      targetType: "client",
      targetId: credentials.clientId || "assertion-client",
    });
    return c.json(response);
  });

  if (features.par) {
    app.post("/oauth/par", async (c) => {
      const body = await oauthRequestBody(c);
      const credentials = {
        ...clientCredentials(c, body, true),
        clientCertificateThumbprint: mtlsThumbprint(c),
      };
      if (credentials.clientAssertion && !features.clientAssertions) {
        throw new OAuthError("invalid_client", "private_key_jwt client authentication is disabled", 401);
      }
      const client = await oauth.authenticateClientRequest({
        ...credentials,
        endpointPath: "/oauth/par",
      });
      const values: Record<string, string | string[]> = {};
      for (const key of [
        "redirect_uri", "response_type", "scope", "resource", "state", "nonce",
        "code_challenge", "code_challenge_method", "prompt", "max_age", "login_hint",
      ]) {
        const value = body[key];
        if (typeof value === "string") values[key] = value;
        else if (Array.isArray(value) && key === "resource" && value.every((entry) => typeof entry === "string")) {
          values[key] = value as string[];
        }
      }
      buildAuthorizeInput(values, client.clientId);
      const pushed = await oauth.pushAuthorizationRequest(client.clientId, {
        ...values,
        client_id: client.clientId,
      });
      return c.json({ request_uri: pushed.requestUri, expires_in: pushed.expiresIn }, 201);
    });
  }

  if (features.introspection) {
    app.post("/oauth/introspect", async (c) => {
      const body = await oauthRequestBody(c);
      const credentials = {
        ...clientCredentials(c, body, true),
        clientCertificateThumbprint: mtlsThumbprint(c),
      };
      if (credentials.clientAssertion && !features.clientAssertions) {
        throw new OAuthError("invalid_client", "private_key_jwt client authentication is disabled", 401);
      }
      const client = await oauth.authenticateClientRequest({
        ...credentials,
        endpointPath: "/oauth/introspect",
      });
      const token = formValue(body, "token");
      if (!token) throw new OAuthError("invalid_request", "token is required");
      c.header("Cache-Control", "no-store");
      return c.json(await oauth.introspectToken(token, client.clientId));
    });
  }

  const userInfo = async (c: Context) => {
    const authorization = c.req.header("authorization");
    const match = authorization?.match(/^(Bearer|DPoP) ([^\s]+)$/);
    if (!match) {
      throw new OAuthError("invalid_token", "Bearer access token is required", 401);
    }
    c.header("Cache-Control", "no-store");
    return c.json(await oauth.userInfo(match[2]!, {
      dpopProof: c.req.header("dpop"),
      method: c.req.method,
    }));
  };
  app.get("/oauth/userinfo", userInfo);
  app.post("/oauth/userinfo", userInfo);

  app.post("/oauth/revoke", async (c) => {
    const body = await oauthRequestBody(c);
    const token = formValue(body, "token");
    const credentials = {
      ...clientCredentials(c, body),
      clientCertificateThumbprint: mtlsThumbprint(c),
    };
    if (credentials.clientAssertion && !features.clientAssertions) {
      throw new OAuthError("invalid_client", "private_key_jwt client authentication is disabled", 401);
    }
    if (!token) throw new OAuthError("invalid_request", "token is required");
    await oauth.revoke(
      token,
      credentials.clientId,
      credentials.clientSecret,
      credentials.clientAssertion,
      credentials.clientCertificateThumbprint,
    );
    await recordAudit(c, {
      actorType: "client",
      actorId: credentials.clientId || "assertion-client",
      action: "oauth.token.revoked",
      targetType: "client",
      targetId: credentials.clientId || "assertion-client",
    });
    return c.body(null, 200);
  });

  const logout = async (c: Context) => {
    const issuerOrigin = new URL(config.issuer).origin;
    if (c.req.method === "POST" && !hasSameOrigin(c, issuerOrigin)) {
      return c.json({ error: "forbidden", error_description: "Cross-site logout is not allowed" }, 403);
    }
    const ssoToken = getCookie(c, SSO_COOKIE);
    const existingSession = sessions.find ? await sessions.find(ssoToken) : undefined;
    const crossSite = isCrossSiteRequest(c, issuerOrigin);
    if (crossSite) {
      const hint = c.req.query("id_token_hint");
      if (!hint) {
        return c.json({ error: "invalid_request", error_description: "Cross-site logout requires id_token_hint" }, 400);
      }
      try {
        const payload = await keys.verifyIdTokenHint(hint);
        if (existingSession && payload.sub !== existingSession.userId) {
          throw new Error("hint subject mismatch");
        }
      } catch {
        return c.json({ error: "forbidden", error_description: "Logout hint is invalid" }, 403);
      }
    }
    const postLogout = c.req.query("post_logout_redirect_uri");
    let postLogoutRedirect: string | undefined;
    if (postLogout) {
      try {
        const hint = c.req.query("id_token_hint");
        if (!hint) throw new Error("missing hint");
        const payload = await keys.verifyIdTokenHint(hint);
        if (existingSession && payload.sub !== existingSession.userId) throw new Error("hint subject mismatch");
        const audience = Array.isArray(payload.aud) ? payload.aud[0] : payload.aud;
        if (typeof audience !== "string" || !audience) throw new Error("missing audience");
        const requestedClientId = c.req.query("client_id");
        if (requestedClientId && requestedClientId !== audience) throw new Error("client mismatch");
        const client = await oauth.clientById(audience);
        if (!client) throw new Error("unknown client");
        const allowed = client.metadata.postLogoutRedirectUris ?? client.metadata.redirectUris;
        if (!allowed.includes(postLogout)) throw new Error("unregistered redirect");
        const target = new URL(postLogout);
        const state = c.req.query("state");
        if (state) target.searchParams.set("state", state);
        postLogoutRedirect = target.toString();
      } catch {
        return c.json({
          error: "invalid_request",
          error_description: "post_logout_redirect_uri or id_token_hint is invalid",
        }, 400);
      }
    }
    await sessions.destroy(ssoToken);
    deleteCookie(c, SSO_COOKIE, deleteCookieOptions);
    const interactionToken = getCookie(c, INTERACTION_COOKIE);
    let redirectTo = "/oauth/authorize";
    if (interactionToken) {
      try {
        const request = await oauth.getAuthorization(interactionToken);
        await oauth.clearInteractionUser(request.id);
        redirectTo = request.initialUri;
      } catch {
        deleteCookie(c, INTERACTION_COOKIE, { ...deleteCookieOptions, path: "/oauth" });
        deleteCookie(c, ERROR_COOKIE, { ...deleteCookieOptions, path: "/oauth" });
      }
    }
    if (postLogoutRedirect) redirectTo = postLogoutRedirect;
    await recordAudit(c, {
      actorType: existingSession ? "user" : "anonymous",
      actorId: existingSession?.userId,
      action: "auth.logout",
    });
    if (c.req.header("accept")?.includes("application/json")) return c.json({});
    return c.redirect(redirectTo, 303);
  };
  app.get("/oauth/logout", logout);
  app.post("/oauth/logout", logout);

  if ((features.passkeys || features.recoveryCodes || features.accountCenter || features.federation) && db) {
    const passkeyRoutes = createPasskeyRoutes({
      config: { ...config, features },
      db,
      oauth,
      identity,
      sessions,
    });
    const federationRoutes = createFederationRoutes({
      config: { ...config, features, federationProviders: config.federationProviders ?? [] },
      db,
      oauth,
      identity,
      sessions,
    });
    const auditFeature = (action: string): MiddlewareHandler => async (c, next) => {
      await next();
      const ok = c.res.status < 400;
      await recordAudit(c, {
        actorType: "anonymous",
        action,
        outcome: ok ? "success" : "failure",
        metadata: { status: c.res.status },
      });
    };
    app.use("/oauth/passkey/*", authBodyLimit, rateLimit(limiter, limitKey("passkey")));
    app.use("/oauth/recovery/*", authBodyLimit, rateLimit(limiter, limitKey("recovery")));
    app.use("/oauth/preprovision/*", authBodyLimit, rateLimit(limiter, limitKey("preprovision")));
    app.use("/oauth/federation/*", rateLimit(limiter, limitKey("federation")));
    app.use("/oauth/callback/federation/*", rateLimit(limiter, limitKey("federation-callback")));
    app.use("/account/*", authBodyLimit, rateLimit(limiter, limitKey("account")));
    app.use("/account/*", async (c, next) => {
      c.header("Cache-Control", "no-store");
      await next();
    });
    app.use("/oauth/passkey/*", auditFeature("auth.passkey"));
    app.use("/oauth/recovery/*", auditFeature("auth.recovery"));
    app.use("/oauth/preprovision/*", auditFeature("auth.preprovision"));
    app.use("/oauth/federation/*", auditFeature("auth.federation"));
    app.use("/oauth/callback/federation/*", auditFeature("auth.federation.callback"));
    app.use("/account/*", auditFeature("account.security"));
    if (features.stepUp) {
      app.use("/account/*", async (c, next) => {
        if (c.req.method === "GET" || c.req.method === "HEAD") {
          await next();
          return;
        }
        const session = await sessions.find(getCookie(c, SSO_COOKIE));
        if (!session) return c.json({ error: "unauthorized" }, 401);
        const age = Date.now() - session.authenticatedAt.getTime();
        if (age > (config.stepUpMaxAgeSeconds ?? 300) * 1000) {
          return c.json({ error: "step_up_required", error_description: "Sign in again to continue" }, 403);
        }
        await next();
      });
    }
    app.route("/", passkeyRoutes);
    app.route("/", federationRoutes);
    app.route("/", createAccountRoutes({ config: { ...config, features }, db, identity, sessions }));
    if (features.accountCenter || features.passkeys || features.recoveryCodes) {
      app.get("/account", async (c) => {
        c.header("Cache-Control", "no-store");
        return c.html(await loadIndexHtml());
      });
    }
  }

  if (config.environment !== "test") {
    app.use("/*", async (c, next) => {
      if (c.req.path.split("/").some((segment) => segment.startsWith(".") && segment.length > 1)) {
        return c.notFound();
      }
      await next();
    });
    app.use("/*", serveStatic({ root: webDistRoot }));
  }
  const serveIndex = async (c: Context) => c.html(await loadIndexHtml());
  app.notFound(async (c) => {
    if (acceptsHtml(c)) {
      return c.html(
        renderBrowserErrorPage({
          status: 404,
          code: 404,
          error: "not_found",
          error_description: "The requested resource does not exist",
        }),
        404,
      );
    }
    return c.json({ error: "not_found", error_description: "The requested resource does not exist" }, 404);
  });

  app.onError((error, c) => {
    if (error instanceof OAuthError) {
      if (error.error === "invalid_token") {
        return c.json(new OAuthError("invalid_token", "Invalid access token", 401).toJSON(), 401, {
          "Cache-Control": "no-store",
          "WWW-Authenticate": 'Bearer error="invalid_token"',
        });
      }
      return c.json(error.toJSON(), error.status as 400);
    }
    log.error(error, "Request failed");
    const accept = c.req.header("accept") ?? "";
    if (accept.includes("text/html")) {
      return c.html(
        renderBrowserErrorPage({
          status: 500,
          code: 500,
          error: "server_error",
          error_description: "The request could not be completed",
        }),
        500,
      );
    }
    return c.json({ error: "server_error", error_description: "The request could not be completed" }, 500);
  });
  return app;
}
