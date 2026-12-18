# basis-auth

`basis-auth` is the authentication and identity boundary for Basis applications. It delegates human login to Microsoft Entra ID and acts as an OpenID Connect Provider for separately deployed applications and resource APIs.

It intentionally does **not** host application resources or share browser sessions with downstream applications.

The implemented surface is intentionally small and is not presented as OpenID certification. Before an internet-facing production launch, run the OpenID Foundation conformance suite and obtain a focused security review of the authorization, redirect, refresh-rotation, and key-management paths.

## SETUP_GUIDE.md Is Mandatory

[`SETUP_GUIDE.md`](./SETUP_GUIDE.md) is the downstream integration contract. **Every commit that changes logic, configuration, endpoints, token claims or lifetimes, registration rules, scopes, permissions, error codes, examples, or integration steps MUST include the matching `SETUP_GUIDE.md` update in that same commit.** Do not defer it to a follow-up. A change that alters behavior without updating the guide is incomplete and must not be merged.

## Architecture

- **Hono** serves health checks, Microsoft login/callback routes, and the React interaction UI.
- **First-party OAuth/OIDC services** implement the deliberately limited discovery, authorization, token, UserInfo, JWKS, revocation, and logout surface.
- **PostgreSQL** stores identities, permissions, clients, grants, sessions, codes, and refresh-token state.
- **React/Vite** provides the same-origin login and consent interface.

Protocol endpoints (additional endpoints are exposed only when their feature flag is enabled):

| Endpoint | Purpose |
| --- | --- |
| `/.well-known/openid-configuration` | OIDC discovery; advertises enabled extensions only |
| `/.well-known/oauth-authorization-server` | OAuth metadata |
| `/oauth/authorize` | Authorization code flow with PKCE; supports `prompt`, `max_age`, `login_hint`, PAR, and JAR |
| `/oauth/token` | Code, refresh-token, and client-credentials exchange |
| `/oauth/par` | Pushed authorization requests (`FEATURE_PAR`) |
| `/oauth/introspect` | Token introspection for the authenticated client's own tokens (`FEATURE_INTROSPECTION`) |
| `/oauth/jwks` | RS256 public signing keys |
| `/oauth/userinfo` | OIDC identity claims |
| `/oauth/revoke` | Refresh-token and access-token revocation |
| `/oauth/logout` | OIDC/session logout with optional `post_logout_redirect_uri` |
| `/oauth/passkey/options`, `/oauth/passkey/login` | Passkey (WebAuthn) sign-in (`FEATURE_PASSKEYS`) |
| `/oauth/recovery/login` | Single-use recovery-code sign-in (`FEATURE_RECOVERY_CODES`) |
| `/oauth/preprovision/options`, `/oauth/preprovision/enroll` | Enrollment-token passkey registration (`FEATURE_PREPROVISIONING` and `FEATURE_PASSKEYS`) |
| `/oauth/federation/:providerId/start`, `/oauth/callback/federation/:providerId` | Configured upstream OIDC provider login (`FEATURE_FEDERATION`); account linking uses `/account/linked-identities/*` |
| `/account/*` | Account center APIs: passkeys, recovery codes, sessions, and consents (feature-gated) |
| `GET /health` | Liveness: returns only `{"status":"ok"}` with `Cache-Control: no-store` |
| `GET /ready` | Readiness: database check, `200 {"status":"ready"}` or `503 {"status":"unavailable"}` |

Access tokens are RS256 JWTs with `typ=at+jwt`. Their default lifetime is 60 minutes (`ACCESS_TOKEN_LIFETIME_MS`); resources without a valid saved backchannel URL are capped at 10 minutes. Their `aud` identifies the resource API, while `client_id` identifies the requesting application. Resource APIs validate them locally with the published JWKS. When DPoP is enabled, DPoP-bound access tokens include `cnf.jkt` and are returned with `token_type=DPoP`.

`GET /health` deliberately exposes no build, environment, process, or database metadata. `/ready` performs a database check for load balancer probes. Startup logs include build and sanitized database identity, and `clients:doctor` checks the local database identity against each server's health and live client response. The shared error page omits its inline diagnostic script so the strict CSP (`script-src 'self'`) can be enforced. `/oauth/*` responses default to `Cache-Control: no-store` except JWKS.

## Local setup

Requirements: Node.js 24, Bun, and PostgreSQL 14 or newer. Docker is not required.

```bash
cp .env.example .env
bun install
# Point DATABASE_URL in .env at any PostgreSQL 14+ instance.
bun run keys:generate
```

Put the generated JSON into `OIDC_JWKS_JSON`, configure Microsoft Entra, then register this redirect URI in the Entra application:

```text
http://localhost:3000/oauth/callback/microsoft
```

Start the service:

```bash
bun run dev
```

Development serves the React build and OAuth endpoints from Hono at `http://localhost:3000`. `bun run dev` starts Hono plus a Vite build watcher; edits under `web/src/*` rebuild automatically, then reload the browser to see the change. Use `bun run dev:auth` when you only need the backend.

The server applies checked-in Drizzle migrations and idempotently upserts configured clients and resource servers during startup. Removed configuration entries are not automatically deleted.

Production must set `NODE_ENV=production`, an HTTPS `OIDC_ISSUER` and HTTPS `MICROSOFT_ISSUER`, persistent private JWKS, two or more unique high-diversity cookie keys (each at least 32 characters with at least 8 distinct characters), non-placeholder secrets, `BASIS_RESOURCE_ROOT_USER_ID`, Microsoft credentials, and a TLS-enabled PostgreSQL connection (`sslmode=require`, `verify-ca`, or `verify-full` for non-loopback hosts). Startup also rejects any resource still using the retired `sk-1` bootstrap secret and any placeholder/example client secret. For signing-key rotation, publish the new public key alongside the active key, deploy it everywhere, make it the first private key in the configured JWKS, and retain old public keys until all tokens they signed have expired.

## Client and resource registration

`OIDC_RESOURCES_JSON` declares API audiences, display names, and the scopes each API accepts. A client claims one or more resources, and `OIDC_CLIENTS_JSON` declares its allowed scopes per resource through `resourceScopes` (the legacy flat `scopes` list remains a fallback). The standard `openid`, `profile`, `email`, and `offline_access` scopes are public to every registered client and do not need to be listed in either configuration.

A resource can optionally set one or more `backchannelLogoutUris` in `OIDC_RESOURCES_JSON` (at most 10, HTTPS or exact hostname `localhost` HTTP, no credentials or fragments); the legacy single `backchannelLogoutUri` field is still accepted. Basis Auth verifies each new URL after the internal listener starts by posting an `action=test` challenge and requiring `202` plus an HMAC proof over the internal API. Webhook fetches are SSRF-safe: public IP addresses are allowed by default, resolved addresses are validated and pinned, redirects are not followed, and private or loopback targets such as localhost require `OUTBOUND_PRIVATE_ALLOWLIST` (for example `localhost,127.0.0.1/32,::1/128`). Set the list to `[]` to clear stored callbacks. Logout and access-token revocation deliveries are persisted in an outbox and retried with exponential backoff up to `WEBHOOK_OUTBOX_MAX_ATTEMPTS` (default 10); payload formats are unchanged and receivers must be idempotent. Access tokens default to 60 minutes, configurable with `ACCESS_TOKEN_LIFETIME_MS`. Resources without a valid saved callback support sign-in and refresh with access tokens capped at 10 minutes. The cap also applies to client-credentials tokens.

Before upgrading a database with existing resource servers, set `BASIS_RESOURCE_ROOT_USER_ID` to the UUID of the existing root user and set `MANAGEMENT_PORTAL_CLIENT_ID` to the management portal client. It remains required in production so seeded clients and resources have an explicit owner. The migrations assign existing resource servers to that user and backfill the portal's own-application and own-resource grants. Existing portal sessions pick up the new grants when their access token refreshes or the user signs in again. Existing resources that still carry the `sk-1` bootstrap secret must be rotated before startup.

Portal resource edits take effect as soon as Basis Auth saves them. Explicit `OIDC_RESOURCES_JSON` values are reapplied on startup. Omit `backchannelLogoutUri` to retain the saved URL. Configured non-empty `backchannelLogoutUris` are verified after the internal listener starts rather than trusted blindly. For portal-managed scope catalogs or resources that can be deleted in the portal, provision them in the database and remove their seed entries. Move dependent clients out of `OIDC_CLIENTS_JSON` before removing those entries, since seeded clients require their resource definitions in the startup configuration. Resources declared in `OIDC_RESOURCES_JSON` are trusted internal readers; resources created through the portal or management API are not. Use `INTERNAL_USER_READ_RESOURCES_JSON` to add trusted reader audiences and `INTERNAL_USER_WRITE_RESOURCES_JSON` for the service-only user write route.

For basishacks, register the dedicated resource audience `devconnect://nethack.bisz.dev` and the application scope `nethack.access`; the client explicitly requests it with `openid profile email offline_access`. Each client owns its permission definitions in the `permissions` object and may list explicitly defined defaults in `defaultPermissions`. User grants are scoped to the client that issued them, and a human access token contains only that application's grants. Defaults are copied to a user once, on their first successful login to that application. Additions to the default list do not change grants for users who have already logged in. The complete JSON example is in `.env.example`.

An exact grant such as `nethack.Projects.read` covers that permission. A stored
`nethack.Projects.all` clause covers every current and future permission below
that namespace. Permission definitions are also the catalog used to validate
and display grants; removing a definition does not bulk-edit users, and stale
grants are pruned when access tokens are next issued.

Confidential BFF clients use `client_secret_basic`; PostgreSQL stores a versioned HMAC-SHA-256 hash derived from `OIDC_COOKIE_KEYS` (legacy scrypt hashes remain accepted and are lazily upgraded on successful use). Rotating a secret through the portal or management API keeps the previous value accepted for a 24-hour overlap by default; the CLI rotation replaces it immediately. Startup seeding never overwrites a stored rotated secret, and changing `clientSecret` in `OIDC_CLIENTS_JSON` for an existing client does not rotate it. Public clients use `token_endpoint_auth_method=none`. Every authorization request from either client type must include a fresh RFC 7636 verifier-derived `code_challenge` and `code_challenge_method=S256`. The token request must include the matching `code_verifier`; `nonce` remains an additional OIDC replay binding and is not a substitute for PKCE.

Client records may also configure optional metadata fields: `postLogoutRedirectUris` (validated as HTTP/HTTPS URLs without credentials; logout falls back to `redirectUris` when omitted), `jwks` (up to 16 public JWKs for JAR request objects and `private_key_jwt` client assertions when those flags are enabled), and `mtlsCertificateThumbprints` (up to 10 SHA-256 hex fingerprints for `tls_client_auth` when `MTLS_CLIENT_CERT_HEADER` is configured). When `MTLS_CLIENT_CERT_HEADER` is set, the named header is honored only from a trusted proxy socket (`TRUSTED_PROXY_CIDRS`) and must carry a registered lowercase 64-character SHA-256 fingerprint; discovery then advertises `tls_client_auth`.

New redirect URI registrations through the management API/portal must use HTTPS or loopback HTTP (`localhost`, `127.0.0.1`, `::1`) and must not include a fragment; operator-configured `OIDC_CLIENTS_JSON` URIs remain grandfathered under the broader HTTP/HTTPS rule. The token endpoint's `redirect_uri` parameter remains optional; when supplied it must match the authorization request exactly.

Public clients that listen on an ephemeral local port may register a redirect such as `http://localhost:*/auth/callback`. The `*` replaces only the port: the authorization request must supply a concrete numeric port and the exact registered path, for example `http://localhost:49152/auth/callback`. This syntax is limited to public clients and `localhost`; it does not support query strings or fragments. A normal registration such as `http://localhost/` remains an exact redirect URI and does not match arbitrary ports.

Confidential applications may also use `grant_type=client_credentials` for direct, non-user access. The token request accepts either `application/x-www-form-urlencoded` or `application/json` with the standard `grant_type`, `client_id`, `client_secret`, `scope`, and RFC 8707 `resource` fields. HTTP Basic authentication remains supported and preferred for the client credentials. Application tokens contain `sub` and `client_id` set to the client ID and do not include an ID token, refresh token, user permissions, or user identity claims.

A typical authorization request is:

```text
/oauth/authorize?
  client_id=basis-portal&
  response_type=code&
  redirect_uri=https%3A%2F%2Fportal.example.org%2Foauth%2Fcallback&
  scope=openid%20profile%20email%20offline_access%20nethack.access&
  resource=urn%3Abasis%3Aapi%3Aprojects&
  state=...&nonce=...&
  code_challenge=...&code_challenge_method=S256
```

`offline_access` is required for a refresh token. Refresh tokens expire after 30 days and rotate on every use; reuse revokes the session and queues access-token revocation events. Every refresh rechecks the user's disabled state, client email filter, organization membership, and current scope policy, revoking the session on mismatch. Disabled or deleted clients and disabled users are rejected during token validation. Consent is remembered by client and expanded scope set; clients configured with `requireConsent: false` silently approve their registered grants.

Authorization requests also support `prompt=login|none` (`none` completes silently when no interaction or consent is needed and otherwise returns `login_required` or `consent_required`), `max_age`, and `login_hint` (stored, returned by `/oauth/interaction`, and forwarded to Microsoft as `login_hint`). With `FEATURE_PAR` enabled, `POST /oauth/par` accepts the authorization parameters with client authentication and returns `201 {"request_uri","expires_in":90}`; `/oauth/authorize` consumes the `request_uri` once. With `FEATURE_JAR` enabled, `/oauth/authorize` accepts a signed `request` parameter verified against the client's configured `jwks`. With `FEATURE_CLIENT_ASSERTIONS` enabled, confidential clients can authenticate with `private_key_jwt` assertions (`client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`) on the token, revocation, PAR, and introspection endpoints. With `FEATURE_DPOP` enabled, token requests accept a `DPoP` proof, bind the token to `cnf.jkt`, return `token_type=DPoP`, require matching proofs at UserInfo (with `ath`), and reject refresh downgrades or key mismatches. With `FEATURE_INTROSPECTION` enabled, `POST /oauth/introspect` returns active status and claims only for tokens owned by the authenticated client.

Each client can restrict Microsoft accounts with `filterMode` and `filterContent` in `OIDC_CLIENTS_JSON`. Set `filterMode` to `"whitelist"` to allow only the normalized Microsoft email/unique names in `filterContent`, or `"blacklist"` to reject those names. Leave the mode as `null` with an empty list to allow all accounts. Administrators can also set `users.disabled` to block an account across every client; blocked sign-ins return to the authorization page with an error.

Each client also declares a non-empty `organizationIds` array containing the Microsoft tenant IDs allowed to sign in. A single organization uses that tenant's Microsoft authority; multiple organizations use Microsoft's `/organizations` authority. After callback, the user's email domain must resolve to one of the organizations linked to the client. Omitting this field defaults to the BASIS organization.

Organizations and their accepted email-domain suffixes are stored in PostgreSQL. `basis-global.com` and `basischina.com` initially share the BASIS organization. An unmapped address cannot sign in; changing an email or signing in again refreshes the user's stored suffix reference.

Manage clients with the interactive TUI (numbered pickers, validated prompts, no flags needed):

```bash
bun run clients          # menu: list, add, remove, edit, register resource
bun run clients:add      # add-client walkthrough
bun run clients:remove   # pick a client from a numbered list
bun run clients:doctor   # compare local state with a running server
```

Adding walks through name, type (confidential/public), redirect URIs, resources, scopes, a JSON permission object mapping names to descriptions, consent, organizations, and optional account filters. For confidential clients, leave the secret blank to auto-generate a `sk-...` secret; it is printed once (PostgreSQL stores only a hash, so copy it then). Editing keeps the existing secret and owners unless you rotate or change the client type, updates the permission catalog, can disable or re-enable the client, and can set a custom client ID or regenerate one by entering `new`; a rotated secret is likewise shown once and replaces the previous value immediately. Changing the client ID moves the permission catalog, defaults, grants, organizations, consents, and outstanding authorization data to the new ID, so update downstream client configurations and remove the old ID from `OIDC_CLIENTS_JSON` or the startup seed will recreate it. Passing a JSON definition without `clientId` still works non-interactively and also auto-generates a missing secret:

```bash
bun run clients:add -- '{"name":"Example","redirectUris":["https://example.test/callback"],"public":false,"resources":["urn:basis:api:example"]}'
bun run clients:remove -- 3fa85f64-5717-4562-b3fc-2c963f66afa6
```

Removing a client cascades to its authorization data. Remove a client from `OIDC_CLIENTS_JSON` before deleting it, otherwise the startup seed will create it again.

TUI-managed clients and resources live in the database only (no `OIDC_*_JSON` edits, no restart): new resource audiences are registered on the spot, new clients authorize instantly, and edits apply within ~60s (client-cache TTL). The TUI prints the resolved database host, port, and name before writing. Listing a client shows every stored detail except the secret value: type, disabled state, redirect URIs, resources, scopes, permission definitions, consent behavior, account filters, organizations, owners, and the last update time. Disabled clients return `14002`; missing clients return `14001`. The list flags any resource a client references that has no registry row with a `WARNING` — re-save that client via Edit to register it live. Backchannel webhook URLs saved from the portal, CLI, or management API are verified before they replace the stored list; there is no save-without-verification option. Resource secrets can be rotated from the portal's Secret tab or CLI menu; the new value is printed once.

If a client exists in the database but a running server returns `14001`:

```bash
bun run clients:doctor example-web https://auth.example http://localhost:3000
```

`clients:doctor` prints the local database host, port, and name, checks each server's `/health` returns `200 {"status":"ok"}`, and checks the live `/oauth/clients/:id` response. Client metadata may take up to 60 seconds to refresh from the per-process cache. Use `/ready` on servers for a database-backed readiness probe, and inspect startup logs for build identity.

Security notes:

- Redirect URIs must use HTTP or HTTPS, cannot embed credentials, and may use the ephemeral localhost form only for public clients. New portal/management API registrations require HTTPS or loopback HTTP and reject fragments; operator-configured JSON URIs are grandfathered.
- `TRUSTED_PROXY_CIDRS` (default `127.0.0.1/8,::1/128`) controls which socket peers may supply `X-Forwarded-For` or `X-Real-IP`. `X-Forwarded-For` is parsed right-to-left and the rightmost untrusted hop is used. A public reverse proxy must overwrite those headers.
- Rate limits are process-local: 120 requests per minute per IP and fixed route label across token, PAR, introspection, revocation, authorization, consent, Microsoft redirect/callback, interaction, client info, UserInfo, logout, `/api/me`, picture, passkey, recovery, pre-provisioning, and account routes. OAuth JSON/form bodies are capped at 64 KiB; the internal listener is capped at 8 MiB. Backchannel logout URI lists are capped at 10.
- Strict security headers apply to responses: CSP with `script-src 'self'`, `object-src 'none'`, and `frame-ancestors 'none'`; `X-Frame-Options: DENY`; `Referrer-Policy: no-referrer`; `Permissions-Policy`; and `X-Request-Id`. `/oauth/*` is `no-store` except JWKS. Picture responses carry `Content-Security-Policy: default-src 'none'; sandbox`.
- Profile pictures accept only raster PNG, JPEG, GIF, and WebP by magic bytes (5 MiB, 4096 px per side, 16 MP maximum); SVG is rejected. Microsoft picture fetches are limited to HTTPS Microsoft hosts, three redirects, five seconds, and 5 MB, and fall back to a generated identicon on failure.
- Outbound webhook requests use the shared SSRF-safe fetch: public IP addresses only by default, DNS answers validated and pinned, no redirects, and time/size caps. Add private targets to `OUTBOUND_PRIVATE_ALLOWLIST` (hostnames, `*.suffix`, or CIDRs).
- `/internal/users/:userId` and `/internal/users/:userId/picture` require a resource credential for a trusted reader: resources declared in `OIDC_RESOURCES_JSON` or listed in `INTERNAL_USER_READ_RESOURCES_JSON`. Portal-created resources are untrusted until listed. `PATCH /internal/users/:userId` additionally requires membership in `INTERNAL_USER_WRITE_RESOURCES_JSON`.
- Passkeys, recovery codes, pre-provisioning, account center, step-up, federation, PAR, JAR, DPoP, client assertions, and introspection are disabled by default behind feature flags. Federated providers come from `FEDERATION_PROVIDERS_JSON`; auto-provisioning requires a provider-verified email, mapped organization, no existing email, and explicit opt-in, while linking an existing account is an authenticated account-center action.
- Audit events are stored in a tamper-evident HMAC hash chain with redacted metadata and pruned after `AUDIT_RETENTION_DAYS` (default 365). Management actors require `BiszPortal.Users.read` to view, checkpoint, verify, or inspect webhook deliveries.
- When `FEATURE_STEP_UP` is enabled, portal management non-GET requests require an actor token whose `auth_time` is within `STEP_UP_MAX_AGE_SECONDS` (default 300), and account-center mutations require a session whose `authenticatedAt` is within the same window; otherwise they return `403 step_up_required`.

## Downstream BFF integration

Each downstream application owns its browser session. It must not forward, inspect, or share the `basis-auth` cookie.

1. Discover `basis-auth` from `/.well-known/openid-configuration`.
2. Store state, nonce, and a PKCE verifier in a short-lived server-side BFF session.
3. Redirect the browser to `/oauth/authorize`, including one registered `resource` audience.
4. Exchange the callback code from the BFF using `client_secret_basic` and the verifier (or `private_key_jwt`/`tls_client_auth` when configured and enabled). OAuth 2.1 clients do not need to repeat `redirect_uri` at this step; if supplied for OAuth 2.0 compatibility, it must exactly match the authorization request.
5. Validate the ID token, then create the application's own HTTP-only session cookie.
6. Encrypt the refresh token in the BFF's server-side session store.
7. Send only the access token as `Authorization: Bearer ...` (or `Authorization: DPoP ...` with a DPoP proof for DPoP-bound tokens) to the resource API.
8. Refresh before access-token expiry; revoke the refresh token and delete the BFF session on logout. To return the browser to the app through the provider's logout endpoint, register `postLogoutRedirectUris` and use `post_logout_redirect_uri` with `id_token_hint` (and optional `state`).

ID tokens authenticate the client login. They must never be accepted by resource APIs. UserInfo may be used for intentional profile retrieval, not as per-request token validation. `prompt`, `max_age`, and `login_hint` are always supported; pushed authorization requests (PAR), request objects (JAR), DPoP, `private_key_jwt` client assertions, and introspection are available only when their feature flags are enabled.

## Resource API integration

[`examples/hono-resource-server`](./examples/hono-resource-server) contains reusable Hono middleware and a minimal API. The middleware:

- downloads and caches `/oauth/jwks`;
- allows only RS256 and `typ=at+jwt`;
- validates exact issuer, audience, and token lifetime;
- exposes `requireScopes()` and `requirePermissions()` helpers; `permissions` is always a string array in a valid access token.

Other platforms should implement the same contract with their standard OAuth resource-server library. APIs that only verify JWTs locally observe user disablement and permission changes when existing access tokens expire: up to 60 minutes with the default lifetime, or up to 10 minutes for resources without a valid backchannel URL. The example middleware accepts Bearer or DPoP schemes, validates DPoP proofs against `cnf.jkt` (including `ath`), and optionally calls `loadTokenSubject` for immediate revocation.

### Access-token rejection

Resource servers must use the same public response for revoked, expired, malformed, and otherwise invalid access tokens. Bearer APIs return HTTP `401`, `WWW-Authenticate: Bearer error="invalid_token"`, and the description `Invalid access token` in their error envelope. Cookie-based applications may use their existing session error code with the same description and HTTP status. Access checks for valid tokens still use the resource's usual permission and scope errors.

Keep any rejection details in server-side console logs. Omit tokens, credentials, and token claims from those logs.

Resource APIs that require immediate per-user revocation must also load the token subject's `disabled` and `tokens_valid_after` state after signature validation. Reject disabled subjects and tokens whose `iat` is at or before that barrier. The example middleware exposes `loadTokenSubject` for this check while keeping JWT and revocation validation local to the resource API.

`basis-api` uses the private `/internal/users/:userId` endpoints for identity state and profile pictures. Every request sends the resource audience as `X-Basis-Resource: <URL-encoded audience>` and the resource secret as `Authorization: Bearer <secret>`. Resource secrets (like client secrets) are stored as versioned HMAC-SHA-256 hashes derived from `OIDC_COOKIE_KEYS`; legacy scrypt hashes are accepted and lazily upgraded. The listener binds to `127.0.0.1:3001` by default and is configured through `INTERNAL_API_HOST` and `INTERNAL_API_PORT`. Read access requires the caller's resource audience to be trusted: resources configured in `OIDC_RESOURCES_JSON` are trusted automatically, portal-created resources are not, and `INTERNAL_USER_READ_RESOURCES_JSON` adds explicit trusted audiences. Untrusted resources receive `403 forbidden`.

Management routes for users, applications, and resources require the resource credential for `MANAGEMENT_PORTAL_AUDIENCE` and an end-user access token in `X-Basis-Actor-Token: Bearer ...`. Basis Auth checks the actor's audience, portal client ID, user grant type, scope, and live delegated permissions. For the service-only `PATCH /internal/users/:userId` route, explicitly allow trusted writer audiences in `INTERNAL_USER_WRITE_RESOURCES_JSON`.

The resource-secret migration gives existing resources the temporary secret `sk-1`. That secret is retired: startup fails if any resource still uses the legacy hash, and resource verification rejects `sk-1`. Rotate every production resource before upgrading, or recover with:

```bash
bun run resources:rotate-secret '<resource audience>'
```

The command issues and prints the new secret once and replaces the stored hash immediately; existing callers must be updated before they can authenticate again. Portal/management API rotation keeps the previous secret valid for a 24-hour overlap by default. Restarts preserve stored and rotated secrets; seed configuration never overwrites them.

`POST /internal/users/:userId/logout` takes a JSON body such as `{"audience":"urn:basis:api:projects"}`. The body audience must match the caller's authenticated resource. Basis Auth sends a form-encoded `logout_token` signed with its OIDC key and bound to the resource audience, to every configured callback. The internal API returns `204` when at least one immediate delivery succeeds, `404` for an unknown user or resource, `409` when the resource has no callback, or `502` if every immediate attempt fails while a durable outbox retry is queued. Retries use exponential backoff up to `WEBHOOK_OUTBOX_MAX_ATTEMPTS`. Management actors can inspect and retry deliveries through `GET /internal/webhooks/deliveries` and `POST /internal/webhooks/deliveries/:id/retry`.

Basis Auth verifies a new logout webhook before saving it. See the [backchannel logout receiver guide](./examples/backchannel-logout.md) for the test request, HMAC callback, and logout token contract.

Additional internal management operations include user export (`GET /internal/management/users/:userId/export`), user deletion (`DELETE /internal/management/users/:userId`), session listing/termination, audit listing/verification (`GET /internal/audit/events`, `GET /internal/audit/verify`), webhook delivery inspection/retry, resource secret rotation, and backchannel URI management. Account center users can manage passkeys, recovery codes, sessions, and consents under `/account/*` when the corresponding flags and account center are enabled. Pictures are raster-only (PNG, JPEG, GIF, WebP; SVG rejected) with size and dimension caps and a sandbox CSP.

## Development commands

```bash
bun run typecheck
bun run test
bun run build
bun run db:generate
bun run db:migrate
bun run resources:rotate-secret '<resource audience>'
```

PostgreSQL adapter integration tests are opt-in because they require a `DATABASE_URL`:

```bash
RUN_POSTGRES_TESTS=1 bun run test
```

# API Errors:

These are NOT Http response codes.

| Code | Namespace | Description |
| --- | --- | -----|
| 400 | internal_error | General error such as invalid inputs |
| 14001 | invalid_client | Client is not registered and not found |
| 14002 | invalid_client | Client is disabled |
| 14003 | invalid_client | A public client attempts to send an application secret. `PKCE` is required for this mode. |
| 14004 | invalid_client | Incorrect or unconfigured client secret, mTLS certificate, or client assertion |
| 14005 | invalid_client | Client does not have any configured organizations |
| 14100 | invalid_request | Redirect URI is missing or invalid for this client |
| 14429 | unsupported_response_type | Unsupported response type |
| 14401 | invalid_scope | Client requests one or more scopes that is not configured or permitted |
| 14407 | unknown_resource | The requested resource audience has no `resource_servers` row. The error names the audience; register it by re-saving the client via `bun run clients` or adding it to `OIDC_RESOURCES_JSON` and restarting. |
| 14501 | invalid_target | One or more resources is not registered for this application |
| 2400 | invalid_request | Frontend authentication flow cookie not found or expired |
| 50040 | server_error | Internal server error occurred during login, such as connection error with microsoft login / authentication endpoint |
| 50041 | server_error | Unexpected OAuth or upstream server failure not deliberately raised by DevConnect. Check the server logs and Microsoft response first. |

Other protocol and API errors include `403 step_up_required` (recent authentication required when `FEATURE_STEP_UP` is enabled), `login_required` / `consent_required` (with `prompt=none`), `invalid_dpop_proof`, `passkey_failed`, `recovery_failed`, and `invalid_token` on passkey pre-provisioning endpoints. They are returned as JSON with `error` and `error_description` fields as appropriate.

## Microsoft OAuth Errors

| Code | Microsoft trigger (`error_codes` / `error`) | Description |
| --- | --- | --- |
| 500410 | Default / fallback | Microsoft returned an unknown error string or unmapped numeric code. Check the complete Microsoft error response first. |
| 500411 | `7000215` | The client secret value is invalid, commonly because the Secret ID was used instead. Check the Azure-generated Secret Value first. |
| 500412 | `70002` | Client authentication failed because the secret or assertion is incorrect, expired, or malformed. Check the configured credential first. |
| 500413 | `70000` | The authorization code is invalid, expired, malformed, or already redeemed. Start a new authorization flow first. |
| 500414 | `50011` | The redirect URI does not match the authorize request or Azure registration exactly. Compare the URI character-for-character first. |
| 500415 | `50148` | PKCE verification failed because the verifier does not match the original challenge. Check verifier persistence and challenge generation first. |
| 500416 | `65001` | The requested permissions have not received required user or administrator consent. Check the Azure consent status first. |
| 500417 | `50001` | The requested resource or scope is invalid, deleted, or disabled in the tenant. Check the Azure API permission and scope first. |
| 500418 | `50076` / `50079` | Policy requires an MFA step-up before tokens can be issued. Check the user's MFA registration and policy first. |
| 500419 | `53003` | Conditional Access blocked the attempt, such as for location or device compliance. Check the Entra sign-in logs first. |
| 500420 | `invalid_request` | The protocol request is missing or contains an invalid required parameter. Check `code`, `redirect_uri`, and `client_id` first. |
| 500421 | `invalid_grant` | Microsoft returned `invalid_grant` without a recognized numeric code. Check authorization-code validity and reuse first. |
| 500422 | `invalid_client` | Microsoft rejected client authentication without a recognized numeric code. Check the client ID and credential first. |
| 500423 | `unauthorized_client` | The app registration is not authorized for the authorization-code flow. Check the registered platform and grant configuration first. |
| 500424 | `unsupported_grant_type` | The requested grant type is malformed or unsupported. Check that `grant_type=authorization_code` is sent first. |
| 500425 | `invalid_scope` | One or more requested scopes are malformed or invalid. Compare them with the Azure app registration first. |
| 500426 | `interaction_required` | Microsoft requires interactive login or policy resolution. Start an interactive authorization flow first. |
| 500427 | `temporarily_unavailable` | Microsoft Entra ID is temporarily overloaded or unavailable. Retry with backoff first. |
