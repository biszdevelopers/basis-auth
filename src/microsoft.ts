import { and, eq, gt } from "drizzle-orm";
import { toPng } from "jdenticon";
import * as client from "openid-client";
import type { AppConfig } from "./config.js";
import type { Database } from "./database/client.js";
import { organizations, upstreamAuthRequests } from "./database/schema.js";
import type { IdentityService } from "./identity.js";
import { OAuthError } from "./oauth/errors.js";
import { normalizeRasterPicture } from "./security/images.js";
import { safeFetch } from "./security/outbound.js";
import { getOutboundPolicyFromEnv } from "./security/outbound-policy.js";

const MICROSOFT_SCOPE = "openid profile email User.Read";
const MAX_PICTURE_BYTES = 5 * 1024 * 1024;
const MAX_PICTURE_REDIRECTS = 3;
const MICROSOFT_PICTURE_HOSTS = [
  "microsoft.com",
  "microsoftonline.com",
  "microsoftonline.us",
];

export function isAllowedProfilePictureUrl(value: string | URL): boolean {
  try {
    const url = typeof value === "string" ? new URL(value) : value;
    if (url.protocol !== "https:" || url.username || url.password) return false;
    const host = url.hostname.toLowerCase();
    return MICROSOFT_PICTURE_HOSTS.some(
      (suffix) => host === suffix || host.endsWith(`.${suffix}`),
    );
  } catch {
    return false;
  }
}

function defaultProfilePicture(issuer: string, subject: string) {
  return { data: toPng(`${issuer}:${subject}`, 512), contentType: "image/png" };
}

async function fetchProfilePicture(
  url: URL,
  accessToken: string,
  redirects = 0,
): Promise<Response> {
  if (!isAllowedProfilePictureUrl(url)) throw new Error("Profile picture host is not allowed");
  const response = await safeFetch(url, {
    headers: { Authorization: `Bearer ${accessToken}` },
    redirect: "manual",
    signal: AbortSignal.timeout(5_000),
  }, { ...getOutboundPolicyFromEnv(), timeoutMs: 5_000, maxBytes: MAX_PICTURE_BYTES });
  if (response.status >= 300 && response.status < 400) {
    const location = response.headers.get("location");
    if (!location || redirects >= MAX_PICTURE_REDIRECTS) {
      throw new Error("Profile picture redirect is not allowed");
    }
    return fetchProfilePicture(new URL(location, url), accessToken, redirects + 1);
  }
  return response;
}

async function profilePicture(
  pictureUrl: unknown,
  accessToken: string,
  issuer: string,
  subject: string,
) {
  if (typeof pictureUrl !== "string") return defaultProfilePicture(issuer, subject);

  try {
    const response = await fetchProfilePicture(new URL(pictureUrl), accessToken);
    if (!response.ok) throw new Error("Profile picture unavailable");
    const contentType = response.headers.get("content-type") ?? "";
    if (!contentType.toLowerCase().startsWith("image/")) throw new Error("Profile picture unavailable");
    const bytes = Buffer.from(await response.arrayBuffer());
    const normalized = normalizeRasterPicture({ data: bytes, contentType });
    if (!normalized.ok) throw new Error("Profile picture is not a supported raster image");
    return { data: normalized.data, contentType: normalized.contentType };
  } catch {
    return defaultProfilePicture(issuer, subject);
  }
}

export function createMicrosoftService(
  appConfig: AppConfig,
  db: Database,
  identity: IdentityService,
) {
  const discovered = new Map<string, Promise<client.Configuration>>();

  function microsoftConfig(authority: string) {
    if (!appConfig.microsoft) throw new Error("Microsoft login is not configured");
    const issuer = new URL(`/${authority}`, new URL(appConfig.microsoft.issuer).origin);
    let configuration = discovered.get(authority);
    if (!configuration) {
      configuration = client.discovery(
        issuer,
        appConfig.microsoft.clientId,
        appConfig.microsoft.clientSecret,
      );
      configuration.catch(() => {
        if (discovered.get(authority) === configuration) discovered.delete(authority);
      });
      discovered.set(authority, configuration);
    }
    return configuration;
  }

  async function begin(
    authorizationRequestId: string,
    allowedOrganizations: Pick<typeof organizations.$inferSelect, "organizationId">[],
    loginHint?: string,
  ) {
    if (allowedOrganizations.length === 0) throw new OAuthError("invalid_client"
      , "No organizations are configured for this client", 400, 14005);
    const authority = allowedOrganizations.length === 1
      ? allowedOrganizations[0]!.organizationId
      : "organizations";
    const configuration = await microsoftConfig(authority);
    const state = client.randomState();
    const nonce = client.randomNonce();
    const codeVerifier = client.randomPKCECodeVerifier();
    const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
    await db.insert(upstreamAuthRequests).values({
      state,
      authorizationRequestId,
      codeVerifier,
      nonce,
      microsoftAuthority: authority,
      expiresAt: new Date(Date.now() + 10 * 60 * 1000),
    });
    return client.buildAuthorizationUrl(configuration, {
      redirect_uri: `${appConfig.issuer}/oauth/callback/microsoft`,
      scope: MICROSOFT_SCOPE,
      response_type: "code",
      state,
      nonce,
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
      ...(loginHint ? { login_hint: loginHint } : {}),
    });
  }

  async function callback(currentUrl: URL) {
    const state = currentUrl.searchParams.get("state");
    if (!state) throw new Error("Microsoft callback is missing state");
    const [request] = await db
      .delete(upstreamAuthRequests)
      .where(
        and(
          eq(upstreamAuthRequests.state, state),
          gt(upstreamAuthRequests.expiresAt, new Date()),
        ),
      )
      .returning();
    if (!request) throw new Error("Microsoft login request is invalid or expired");

    if (!request.microsoftAuthority) throw new Error("Microsoft login request has no authority");
    const configuration = await microsoftConfig(request.microsoftAuthority);
    const tokens = await client.authorizationCodeGrant(configuration, currentUrl, {
      pkceCodeVerifier: request.codeVerifier,
      expectedState: state,
      expectedNonce: request.nonce,
    });
    const claims = tokens.claims();
    if (!claims?.sub) throw new Error("Microsoft ID token is missing sub");
    if (!tokens.access_token) throw new Error("Microsoft token response is missing access token");
    const userInfo = await client.fetchUserInfo(configuration, tokens.access_token, claims.sub);

    const emailValue = userInfo.email ?? claims.email ?? claims.unique_name;
    if (typeof emailValue !== "string" || !emailValue) {
      throw new Error("Microsoft ID token is missing email or unique_name");
    }

    const user = await identity.upsertFromMicrosoft({
      provider: "basischina-microsoft",
      issuer: claims.iss,
      subject: claims.sub,
      email: emailValue,
      displayName:
        typeof userInfo.name === "string"
          ? userInfo.name
          : typeof claims.name === "string"
            ? claims.name
            : undefined,
      picture: await profilePicture(
        userInfo.picture ?? claims.picture,
        tokens.access_token,
        claims.iss,
        claims.sub,
      ),
    });
    const organization = await identity.organizationForUser(user.id);
    if (!organization) throw new Error("Microsoft user organization could not be resolved");
    return { authorizationRequestId: request.authorizationRequestId, user, organization };
  }

  return { begin, callback };
}

export type MicrosoftService = ReturnType<typeof createMicrosoftService>;


export interface MicrosoftAuthErrorPayload {
  error: string;
  error_description?: string;
  error_codes?: number[];
  timestamp?: string;
  trace_id?: string;
  correlation_id?: string;
  error_uri?: string;
}

function numericErrorCodes(value: unknown): number[] | undefined {
  const values = Array.isArray(value) ? value : typeof value === "string" ? value.split(",") : [];
  const codes = values
    .map((entry) => typeof entry === "number" ? entry : Number(entry.trim()))
    .filter((entry) => Number.isInteger(entry));
  return codes.length > 0 ? codes : undefined;
}

/** Normalizes both token endpoint errors and authorization callback errors from openid-client. */
export function microsoftAuthErrorPayload(error: unknown): MicrosoftAuthErrorPayload {
  const source = error && typeof error === "object" ? error as Record<string, unknown> : {};
  const cause = source.cause;
  const causeValues = cause instanceof URLSearchParams
    ? Object.fromEntries(cause.entries())
    : cause && typeof cause === "object"
      ? cause as Record<string, unknown>
      : {};
  const description = typeof causeValues.error_description === "string"
    ? causeValues.error_description
    : typeof source.error_description === "string"
      ? source.error_description
      : undefined;
  const descriptionCode = description?.match(/AADSTS(\d+)/i)?.[1];

  return {
    error: typeof causeValues.error === "string"
      ? causeValues.error
      : typeof source.error === "string"
        ? source.error
        : "unknown_error",
    error_description: description,
    error_codes: numericErrorCodes(causeValues.error_codes)
      ?? numericErrorCodes(source.error_codes)
      ?? numericErrorCodes(descriptionCode),
  };
}

/** Returns only curated, safe messages for errors the person signing in can act on. */
export function userFacingMicrosoftAuthError(payload: MicrosoftAuthErrorPayload): string | undefined {
  switch (payload.error_codes?.[0]) {
    case 50034:
      return "Upstream Error: Microsoft could not find your account in this tenant. Check the account you selected.";
    case 50055:
      return "Upstream Error: Your Microsoft account password has expired. Reset it and try again.";
    case 50057:
      return "Upstream Error: Your account has been disabled in your Microsoft tenant. Contact your tenant administrator.";
    case 50076:
    case 50079:
      return "Upstream Error: Microsoft requires multi-factor authentication for your account. Complete MFA and try again.";
    case 50126:
      return "Upstream Error: Microsoft could not verify your username or password. Check your credentials and try again.";
    case 53003:
      return "Upstream Error: Your sign-in was blocked by your organization's access policy. Contact your tenant administrator.";
    case 65001:
      return "Upstream Error: Your account needs permission to access this application. Ask your tenant administrator to grant consent.";
  }

  switch (payload.error.toLowerCase().trim()) {
    case "access_denied":
      return "Upstream Error: Microsoft sign-in was cancelled or denied. Try again if you want to continue.";
    case "interaction_required":
      return "Upstream Error: Your Microsoft session requires additional verification. Sign in again and follow Microsoft's prompts.";
    default:
      return undefined;
  }
}

export interface ResolvedAuthError {
  code: number;
  scenario: string;
  matchedBy: 'numeric_code' | 'protocol_error' | 'fallback';
  rawError: string;
  rawErrorCode?: number;
}

/**
 * Maps Microsoft OAuth token exchange errors to internal application error codes (500410 + N).
 * Evaluates `error_codes[0]` first, falling back to the standard `error` string.
 */
export function resolveAuthErrorCode(payload: MicrosoftAuthErrorPayload): ResolvedAuthError {
  const primaryCode = payload.error_codes?.[0];
  const protocolError = payload.error?.toLowerCase()?.trim();

  // Priority 1: Specific Microsoft AADSTS Numeric Codes (error_codes[0])
  if (primaryCode !== undefined) {
    switch (primaryCode) {
      case 7000215:
        return {
          code: 500411,
          scenario: "Invalid client secret value sent (often confused with Secret ID).",
          matchedBy: 'numeric_code',
          rawError: payload.error,
          rawErrorCode: primaryCode,
        };
      case 70002:
        return {
          code: 500412,
          scenario: "Client authentication failed or invalid client secret.",
          matchedBy: 'numeric_code',
          rawError: payload.error,
          rawErrorCode: primaryCode,
        };
      case 70000:
        return {
          code: 500413,
          scenario: "Authorization code is invalid, expired, or already redeemed.",
          matchedBy: 'numeric_code',
          rawError: payload.error,
          rawErrorCode: primaryCode,
        };
      case 50011:
        return {
          code: 500414,
          scenario: "Redirect URI mismatch between authorize call and token request.",
          matchedBy: 'numeric_code',
          rawError: payload.error,
          rawErrorCode: primaryCode,
        };
      case 50148:
        return {
          code: 500415,
          scenario: "PKCE code verifier validation failed.",
          matchedBy: 'numeric_code',
          rawError: payload.error,
          rawErrorCode: primaryCode,
        };
      case 65001:
        return {
          code: 500416,
          scenario: "User or admin consent is required for requested scopes.",
          matchedBy: 'numeric_code',
          rawError: payload.error,
          rawErrorCode: primaryCode,
        };
      case 50001:
        return {
          code: 500417,
          scenario: "Invalid or disabled resource/scope requested.",
          matchedBy: 'numeric_code',
          rawError: payload.error,
          rawErrorCode: primaryCode,
        };
      case 50076:
      case 50079:
        return {
          code: 500418,
          scenario: "Multi-Factor Authentication (MFA) challenge required.",
          matchedBy: 'numeric_code',
          rawError: payload.error,
          rawErrorCode: primaryCode,
        };
      case 53003:
        return {
          code: 500419,
          scenario: "Blocked by Azure AD Conditional Access policy.",
          matchedBy: 'numeric_code',
          rawError: payload.error,
          rawErrorCode: primaryCode,
        };
    }
  }

  // Priority 2: Standard OAuth 2.0 Protocol Errors (`error` string)
  switch (protocolError) {
    case 'invalid_request':
      return {
        code: 500420,
        scenario: "Malformed request parameters (missing mandatory parameters).",
        matchedBy: 'protocol_error',
        rawError: payload.error,
        rawErrorCode: primaryCode,
      };
    case 'invalid_grant':
      return {
        code: 500421,
        scenario: "Generic invalid grant (code/refresh token invalid or expired).",
        matchedBy: 'protocol_error',
        rawError: payload.error,
        rawErrorCode: primaryCode,
      };
    case 'invalid_client':
      return {
        code: 500422,
        scenario: "Generic client authentication failure.",
        matchedBy: 'protocol_error',
        rawError: payload.error,
        rawErrorCode: primaryCode,
      };
    case 'unauthorized_client':
      return {
        code: 500423,
        scenario: "Client is not authorized to use the authorization_code grant type.",
        matchedBy: 'protocol_error',
        rawError: payload.error,
        rawErrorCode: primaryCode,
      };
    case 'unsupported_grant_type':
      return {
        code: 500424,
        scenario: "Requested grant type is not supported by Microsoft Entra ID.",
        matchedBy: 'protocol_error',
        rawError: payload.error,
        rawErrorCode: primaryCode,
      };
    case 'invalid_scope':
      return {
        code: 500425,
        scenario: "Invalid, unknown, or malformed scopes requested.",
        matchedBy: 'protocol_error',
        rawError: payload.error,
        rawErrorCode: primaryCode,
      };
    case 'interaction_required':
      return {
        code: 500426,
        scenario: "User interaction is required before token issuance.",
        matchedBy: 'protocol_error',
        rawError: payload.error,
        rawErrorCode: primaryCode,
      };
    case 'temporarily_unavailable':
      return {
        code: 500427,
        scenario: "Microsoft Entra service is temporarily degraded or down.",
        matchedBy: 'protocol_error',
        rawError: payload.error,
        rawErrorCode: primaryCode,
      };
  }

  // Fallback: Default code for unmapped errors
  return {
    code: 500410,
    scenario: "Unclassified Microsoft authentication error.",
    matchedBy: 'fallback',
    rawError: payload.error,
    rawErrorCode: primaryCode,
  };
}
