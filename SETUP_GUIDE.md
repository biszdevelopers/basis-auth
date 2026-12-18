# Integrating a Project with basis-auth

This guide is for application and API teams connecting a project to a running
`basis-auth` service. It covers a first integration and keeping that integration
current when basis-auth changes.

It does **not** cover deploying or operating basis-auth itself. For that, see
`README.md` and the `docs/` submodule. This file is the downstream contract.

## 1. What you are integrating with

`basis-auth` is an OpenID Connect provider in front of Microsoft Entra ID.

- Users authenticate through Microsoft; your app never sees Microsoft tokens.
- Your application gets an ID token for login and an access token for its API.
- Each access token is bound to exactly one registered resource audience.
- Access tokens carry app-scoped `permissions` in addition to OAuth scopes.
- Your app owns its browser session. Never share or forward `basis_sso`.
- Register a backchannel endpoint to receive logout and revocation events. See section 5.

| Endpoint | Use |
| --- | --- |
| `GET /.well-known/openid-configuration` | Discovery; conditionally advertises enabled extensions |
| `GET /oauth/authorize` | Authorization code + PKCE; optional `prompt`, `max_age`, `login_hint`, PAR, and JAR |
| `POST /oauth/token` | Code, refresh, and client-credentials exchange |
| `GET /oauth/jwks` | Public RS256 keys |
| `GET/POST /oauth/userinfo` | Profile claims for a user access token (DPoP proof required for DPoP-bound tokens) |
| `POST /oauth/revoke` | Revoke a refresh token or access token |
| `GET/POST /oauth/logout` | End the shared basis-auth SSO session; supports `post_logout_redirect_uri` |
| `GET /health` | Liveness only: `{"status":"ok"}` |
| `GET /ready` | Readiness: `200` ready or `503` unavailable based on the database check |
| `POST /oauth/par` | Pushed authorization request (`FEATURE_PAR`) -> `201 {"request_uri","expires_in":90}` |
| `POST /oauth/introspect` | Same-client token introspection (`FEATURE_INTROSPECTION`) |
| `POST /oauth/passkey/options`, `/oauth/passkey/login` | Passkey sign-in (`FEATURE_PASSKEYS`) |
| `POST /oauth/recovery/login` | Recovery-code sign-in (`FEATURE_RECOVERY_CODES`) |
| `POST /oauth/preprovision/options`, `/oauth/preprovision/enroll` | Enrollment-token passkey registration (`FEATURE_PREPROVISIONING` and `FEATURE_PASSKEYS`) |
| `/account/*` | Account center APIs for passkeys, recovery codes, sessions, and consents (feature-gated) |

Token contract:

| Artifact | Behavior |
| --- | --- |
| Authorization request | Expires after 10 minutes; requires `openid`, state, nonce, and S256 PKCE. Supports optional `prompt` (`login`, `none`; `none` returns `login_required`/`consent_required`), `max_age`, and `login_hint`. |
| Authorization code | Single-use, opaque, 60-second lifetime. |
| ID token | RS256 JWT, audience is your client ID, 10-minute lifetime, includes `auth_time`, `nonce`, and `at_hash`. |
| User access token | RS256 JWT, `typ=at+jwt`, audience is one resource, default 60 minutes (`ACCESS_TOKEN_LIFETIME_MS`), capped at 10 minutes when the resource has no valid saved backchannel URL. |
| Refresh token | Opaque, rotates on every use, expires 30 days after original issue, only with `offline_access`. Each refresh rechecks current access policy. |
| Client-credentials token | Confidential clients only; `gty=client_credentials`, no user identity, permissions, ID token, or refresh token. Also subject to the 10-minute no-backchannel cap. |

A user access token contains `sub`, `client_id`, `scope`, `permissions`, `gty`,
`jti`, `iat`, `exp`, `iss`, and `aud`. `permissions` is always a string array.
It is not an OAuth scope and must not be requested as one. User access tokens
also include `auth_time` when authentication time is carried through the code
or refresh flow, and include `cnf.jkt` (with response `token_type=DPoP`) when
DPoP-bound.

When the resource has no valid saved backchannel URL, the access-token lifetime
is the lesser of `ACCESS_TOKEN_LIFETIME_MS` and 10 minutes. This applies to code
exchange, refresh, and client credentials. Use the token response's `expires_in`
(in seconds) or the JWT's `exp` to determine expiry. Adding or clearing URLs
affects newly issued tokens. Previously issued tokens keep their signed expiry.

Confidential clients authenticate at the token, PAR, introspection, and
revocation endpoints with HTTP Basic (`client_secret_basic`) by default. When
`FEATURE_CLIENT_ASSERTIONS` is enabled, `private_key_jwt` assertions
(`client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`)
are accepted using the client's registered public `jwks` metadata and cannot be
combined with HTTP Basic or a body secret. When `MTLS_CLIENT_CERT_HEADER` is
configured, confidential clients registered with `mtlsCertificateThumbprints`
can authenticate with mTLS (`tls_client_auth`): send `client_id` with no secret;
the trusted proxy header must carry the registered SHA-256 fingerprint. The
token endpoint also accepts a body `client_secret` only for `client_credentials`;
PAR and introspection accept a body secret for those endpoints. Do not send a
body secret for authorization-code, refresh-token, or revocation requests. All
OAuth JSON/form request bodies are capped at 64 KiB.

The stable user key is the basis-auth `sub`. Email is profile data and can
change; do not use it as a durable foreign key across your database. Disabled
or deleted clients and disabled users are rejected during token validation.

## 2. What to request from the basis-auth operator

Before writing code, get these values. Ask for staging and production
separately; never reuse a client across environments.

- [ ] Issuer URL, for example `https://auth.example.org`.
- [ ] Client ID and client type (confidential or public).
- [ ] Client secret for confidential clients only. It is shown once; the
      service stores a versioned HMAC-SHA-256 hash (legacy scrypt hashes are
      accepted and lazily upgraded). Prefer HTTP Basic for client auth. Ask the
      operator whether mTLS (`tls_client_auth`) or `private_key_jwt` assertion
      keys are configured instead of a shared secret.
- [ ] Registered redirect URI(s), exact scheme/host/port/path. New
      portal-registered URIs must be HTTPS or loopback HTTP and fragment-free;
      operator-configured `OIDC_CLIENTS_JSON` URIs may use HTTP or HTTPS.
- [ ] Optional post-logout redirect URI(s) in `postLogoutRedirectUris` if you
      will use `post_logout_redirect_uri` on logout. When omitted, logout
      validation falls back to `redirectUris`.
- [ ] Optional public client JWKS (`jwks`) if you will use JAR request objects
      or `private_key_jwt` client assertions.
- [ ] Resource audience for each API you will call.
- [ ] Allowed scopes per resource.
- [ ] Permission definitions and first-login defaults for your client.
- [ ] Resource secret for each resource your app owns or receives callbacks for.
      It is shown once and is required for backchannel verification and internal
      API access. Legacy `sk-1` secrets are rejected; rotate before upgrading.
- [ ] The backchannel logout URL(s) registered for each resource, if configured
      (up to 10; HTTPS or exact hostname `localhost` HTTP; no credentials or
      fragments). Private or loopback receiver hosts must be listed in the
      operator's `OUTBOUND_PRIVATE_ALLOWLIST`.
- [ ] Optional federation provider availability for your organization's users
      (see the federated sign-in section below) if you want additional sign-in
      buttons beside Microsoft.
- [ ] Internal API base URL, if your service calls the private management or
      user endpoints, and whether your resource is a trusted reader
      (`OIDC_RESOURCES_JSON` resources are trusted automatically;
      `INTERNAL_USER_READ_RESOURCES_JSON` adds others) or trusted writer
      (`INTERNAL_USER_WRITE_RESOURCES_JSON`).
- [ ] Organization/tenant and account-filter restrictions that apply to you.
- [ ] Which optional features are enabled for your issuer: PAR, JAR, DPoP,
      client assertions, introspection, passkeys, recovery codes, account
      center, pre-provisioning, and step-up.

Authorization-code sign-in works with or without a saved backchannel URL.
A resource may register multiple valid URLs for logout and access-token
revocation events.

If you operate basis-auth as well, registration is covered in section 3.
Otherwise, send the operator the values they ask for; most of section 3 is
their checklist.

## 3. Registering the client and resource

A resource declares an audience and its API scopes. A client declares redirect
URIs, resources, scopes, permission definitions, consent behavior,
organizations, and account filters. Clients may also configure optional
`postLogoutRedirectUris`, public `jwks` keys (up to 16) for JAR and
`private_key_jwt`, and up to 10 `mtlsCertificateThumbprints` (SHA-256 hex) for
`tls_client_auth` when the operator configures `MTLS_CLIENT_CERT_HEADER`.

Basis Auth stores one row per audience and scope in `resource_server_scopes`.
The `upstream_scope` column can store a Microsoft Entra scope name. A null
value means the scope has no upstream mapping. In the portal, open
**Resource Servers**, select the resource, and use the **Scopes** tab to set
an optional Entra scope when adding a local scope. Edit the row to change the
mapping, or save a blank value to clear it.

The mapping is stored as metadata. Downstream clients request the local scope
name, and Basis Auth uses it for authorization and token claims. The mapping
does not change which scopes Basis Auth requests from Microsoft Entra.
Configuration seeding preserves mappings for scopes that remain registered.
Removing a scope deletes its mapping.

On upgrade, stop instances running the old code before applying migration
`0028_resource-server-scopes`. The new server applies it at startup, or an
operator can run `bun run db:migrate` with `DATABASE_URL` set. The migration
copies existing scope names with null mappings before removing
`resource_servers.scopes`. The portal, CLI, and `OIDC_RESOURCES_JSON` still
accept local scope names.

Interactive:

```bash
bun run clients        # menu: list, add, edit, remove, register resource
bun run clients:add
bun run clients:remove
bun run clients:doctor
```

Non-interactive:

```bash
bun run clients:add -- '{"name":"Example Web","redirectUris":["https://app.example.org/oauth/callback"],"public":false,"resources":["urn:example:api"],"scopes":["projects.read"],"permissions":{"projects.member":"May use member features"},"defaultPermissions":["projects.member"]}'
```

Configuration seed:

```json
[
  {
    "audience": "urn:example:api",
    "name": "Example API",
    "scopes": ["projects.read", "projects.write"],
    "backchannelLogoutUris": [
      "https://api.example.org/auth/backchannel-logout"
    ]
  }
]
```

```json
[
  {
    "clientId": "example-web",
    "name": "Example Web",
    "clientSecret": "<at-least-16-characters>",
    "redirectUris": ["https://app.example.org/oauth/callback"],
    "public": false,
    "resources": ["urn:example:api"],
    "scopes": ["projects.read", "projects.write"],
    "resourceScopes": { "urn:example:api": ["projects.read", "projects.write"] },
    "permissions": { "projects.member": "May use member features" },
    "defaultPermissions": ["projects.member"],
    "requireConsent": true,
    "organizationIds": ["<entra-tenant-id>"],
    "filterMode": null,
    "filterContent": [],
    "postLogoutRedirectUris": ["https://app.example.org/signed-out"]
  }
]
```

Rules that break integrations most often:

- Redirect URIs match exactly. Public clients may use
  `http://localhost:*/path`; only the port varies, and only for public clients.
  Operator-configured `OIDC_CLIENTS_JSON` URIs accept HTTP or HTTPS without
  embedded credentials. Redirect URIs created or replaced through the
  management API/portal must use HTTPS or loopback HTTP (`localhost`,
  `127.0.0.1`, `::1`) and must not contain fragments. The token request's
  `redirect_uri` parameter is optional; when supplied it must match the
  authorization request exactly.
- `postLogoutRedirectUris` is optional and validated as HTTP/HTTPS URLs without
  embedded credentials. Logout validates `post_logout_redirect_uri` against
  this list, falling back to `redirectUris` when the field is absent.
- Every client must reference at least one registered resource.
- Every requested custom scope must exist on the resource and be allowed for
  the client. The built-in scopes `openid`, `profile`, `email`, and
  `offline_access` are always available.
- `defaultPermissions` must name entries in that client's `permissions` object.
- Defaults are granted once, on the user's first successful login to that
  client. Adding defaults later does not update existing users.
- Permission grants belong to one client. Another client does not inherit them.
- `backchannelLogoutUris` entries must use HTTPS or `http://localhost`, with no
  credentials or fragment, and at most 10 entries are allowed. The legacy
  single `backchannelLogoutUri` field is still accepted. An empty list clears
  the callbacks. Every URL is verified independently by posting
  `action=test`; the receiver must return `202` and send the HMAC proof to the
  internal API within 10 seconds. Configured non-empty JSON URLs are verified
  after the internal listener starts. Webhook fetches are SSRF-safe and do not
  follow redirects; private or loopback targets require the operator's
  `OUTBOUND_PRIVATE_ALLOWLIST` (for example `localhost,127.0.0.1/32,::1/128`).
- Removing seed entries does not delete database rows. Remove the client or
  resource first, then remove its seed entry.
- Client secret hashing uses versioned HMAC-SHA-256 derived from
  `OIDC_COOKIE_KEYS`; legacy scrypt hashes and hashes made with a rotated-away
  cookie key are accepted and rehashed to the active key after a successful
  authentication. Keep old cookie keys configured until stored secrets and
  retained audit events from those keys no longer need verification. Changing
  `clientSecret` in `OIDC_CLIENTS_JSON` for an existing client does not rotate
  the stored secret, and startup seeding preserves rotated secrets. Rotate
  through the management portal/API (24-hour previous-secret overlap by default)
  or the CLI rotation (immediate replacement).
- Production rejects placeholder or example client secrets and requires
  `BASIS_RESOURCE_ROOT_USER_ID` so seeded records have an explicit owner.

Resource secrets: every registered resource has one, stored as a versioned
HMAC-SHA-256 hash derived from `OIDC_COOKIE_KEYS` (legacy scrypt hashes are
accepted and lazily upgraded). The retired `sk-1` bootstrap secret is rejected
at startup and during resource verification; rotate any resource that still
uses it before upgrading. Rotate with:

```bash
bun run resources:rotate-secret '<resource audience>'
```

or through the management portal's resource Secret tab or the management API
(`POST /internal/resources/:resourceId/secret/rotate`). The new value is
printed once. Portal/API rotation keeps the previous secret accepted for a
24-hour overlap by default; the CLI command replaces the stored hash
immediately, so update every caller before old access stops. Update every
caller, including the backchannel receiver and internal API clients, before
relying on the new value.

## 4. Application (BFF) integration

Use a backend-for-frontend whenever the application has a server. The BFF owns
the client secret, PKCE verifier, tokens, and app session. The browser receives
only the short-lived authorization code.

### 4.1 Configuration

Store at least:

```text
BASIS_AUTH_ISSUER=https://auth.example.org
BASIS_AUTH_CLIENT_ID=example-web
BASIS_AUTH_CLIENT_SECRET=<secret>
BASIS_AUTH_RESOURCE=urn:example:api
BASIS_AUTH_RESOURCE_SECRET=<resource secret>
BASIS_AUTH_INTERNAL_URL=http://127.0.0.1:3001   # only if calling internal API
```

Public clients have no secret. Keep secrets server-side in every case.

### 4.2 Start login

1. Fetch discovery and JWKS from the issuer. Cache for about five minutes.
2. Generate independent random `state`, `nonce`, and a PKCE verifier. The
   verifier must be 43–128 characters from `[A-Za-z0-9._~-]`.
3. Store `state`, `nonce`, verifier, and the pending browser session server-side
   with a short expiry.
4. Redirect to `/oauth/authorize` with `code_challenge_method=S256`:

```text
client_id=example-web
response_type=code
redirect_uri=https://app.example.org/oauth/callback
scope=openid profile email offline_access projects.read
resource=urn:example:api
state=<random>
nonce=<random>
code_challenge=<base64url-sha256-of-verifier>
code_challenge_method=S256
```

Include `openid` always and exactly one resource. Omit `resource` only if the
client has exactly one registered resource. Include `offline_access` only when
you need a refresh token.

Optional parameters: `prompt=login` forces fresh authentication; `prompt=none`
returns `login_required` or `consent_required` when interaction would be needed
and otherwise completes silently with a `302` redirect carrying `code` and
`state`; `prompt=none` cannot be combined with other prompt values. `max_age`
(non-negative integer seconds) forces reauthentication if the session is older;
`login_hint` is stored, returned by `/oauth/interaction`, and forwarded to
Microsoft as `login_hint` when upstream login starts. Unknown `prompt` tokens
are ignored.

### 4.3 Handle the callback

- Compare `state` with the pending login before doing anything else.
- Handle `error=access_denied` as a cancellation; do not retry automatically.
- Exchange the code from the server within 60 seconds:

```bash
curl -u 'example-web:CLIENT_SECRET' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode 'code=AUTHORIZATION_CODE' \
  --data-urlencode 'code_verifier=ORIGINAL_VERIFIER' \
  https://auth.example.org/oauth/token
```

Use HTTP Basic for confidential clients. Public clients send `client_id` and no
secret. Do not send a body secret for authorization-code or refresh grants.
Confidential clients may instead use `private_key_jwt` (when
`FEATURE_CLIENT_ASSERTIONS` is enabled) with a signed assertion whose `iss` and
`sub` equal the client ID, audience is the token endpoint, and fresh `jti`; or
mTLS (`tls_client_auth`) when `MTLS_CLIENT_CERT_HEADER` is configured and the
client has registered certificate thumbprints. Never combine authentication
methods. Repeating `redirect_uri` is optional and, if sent, must match the
authorize request exactly. OAuth JSON/form request bodies are limited to 64 KiB,
and `/oauth/*` responses are `Cache-Control: no-store` except JWKS.

### 4.4 Validate the ID token

Use a standard OIDC/JWT library and check:

- RS256 signature against `/oauth/jwks`;
- exact issuer;
- audience equals your client ID;
- expiry;
- `nonce` equals the stored value;
- `at_hash` if your library does not check it automatically;
- `auth_time` may be present and reflects when the user authenticated.

If DPoP is enabled and your client uses it, the access token response has
`token_type=DPoP` and the access token carries `cnf.jkt`. The ID token remains a
regular RS256 JWT.

### 4.5 Create the app session

- Create your own `HttpOnly`, `Secure` in production, `SameSite=Lax` cookie.
- Store tokens server-side; encrypt refresh tokens at rest.
- Do not reuse, inspect, or forward the basis-auth `basis_sso` cookie.
- Link the local account by the stable `sub` using your account-linking policy.
- Do not silently link an existing account by email match alone.

### 4.6 Call the resource API

Send only the access token:

```http
Authorization: Bearer <access_token>
```

Never send the ID token or refresh token to an API.

Use `/oauth/userinfo` only when you intentionally need profile claims. It
accepts a user access token and returns claims allowed by its scopes.
Client-credentials tokens cannot call it, and UserInfo is not a substitute for
per-request token validation. For a DPoP-bound access token, send the token with
`Authorization: DPoP <token>` and a matching `DPoP` proof header containing
`ath` (base64url SHA-256 of the access token); a missing or mismatched proof is
rejected.

### 4.7 Refresh

- Refresh before expiry, leaving room for clock skew and retries.
- Use the same client authentication, `grant_type=refresh_token`, and the
  current refresh token.
- Each success returns a new refresh token and consumes the old one. Persist it
  before another request can use the session.
- Reuse of a consumed or expired token revokes the whole session family and
  triggers access-token revocation events. Treat `invalid_grant` as "clear
  refresh state and require a new sign-in".
- Every refresh rechecks that the user is enabled, the client is still enabled
  (and not deleted), the email filter and organization still allow access, and
  requested scopes remain permitted; mismatches revoke the session and emit
  revocation events. DPoP-bound sessions require a matching DPoP proof with the
  same key; downgrade or key mismatch is rejected.
- Refresh uses the resource's current backchannel configuration to determine
  the new access token's lifetime. Schedule the next refresh using the new
  `expires_in` value.

### 4.8 Optional protocol extensions and logout

These endpoints exist and are advertised only when their feature flag is
enabled on the issuer:

- **PAR (`FEATURE_PAR`)**: `POST /oauth/par` accepts form or JSON authorization
  parameters (including repeated/array `resource`) and client authentication
  (Basic, body secret, assertion, or mTLS), and returns
  `201 {"request_uri":"urn:ietf:params:oauth:request_uri:...","expires_in":90}`.
  Redirect the browser to `/oauth/authorize?client_id=...&request_uri=...`;
  `request_uri` is single-use and expires after 90 seconds.
- **JAR (`FEATURE_JAR`)**: `/oauth/authorize` accepts a signed `request` JWT
  verified against the client's registered public `jwks` keys. The request
  object must have `iss=client_id`, audience including the issuer, valid
  `exp`/`iat`/`nbf` within 10 minutes and 16 KiB/64 parameters, and must not
  contain `request` or `request_uri`.
- **DPoP (`FEATURE_DPOP`)**: send a `DPoP` proof header on token requests with
  `typ=dpop+jwt`, allowed alg (`ES256`, `ES384`, `EdDSA`, `RS256`), public JWK,
  matching `htm`/`htu`, fresh `iat` within 120 seconds, unique `jti`, and `ath`
  when presenting a bound access token. The service tracks replay keys in the
  database. Token responses use `token_type=DPoP`; access tokens contain
  `cnf.jkt`.
- **Client assertions (`FEATURE_CLIENT_ASSERTIONS`)**: `private_key_jwt`
  assertions are accepted at token, revocation, PAR, and introspection
  endpoints. `iss` and `sub` must equal the client ID, audience must be the
  called endpoint, `exp` and `iat` (within 5 minutes) and unique `jti` are
  required, and the key comes from the client's `jwks` metadata.
- **Introspection (`FEATURE_INTROSPECTION`)**: `POST /oauth/introspect` with
  client authentication and `token` returns `active` and token metadata for
  access or refresh tokens owned by the authenticated client only, with
  `Cache-Control: no-store`. DPoP-bound tokens report `token_type=DPoP` and
  `cnf`.

Logout: `GET /oauth/logout` works for same-site or headerless compatible
requests; `POST /oauth/logout` requires browser origin evidence (`Origin` equal
to the issuer origin, or `Sec-Fetch-Site` equal to `same-origin`/`none`).
Cross-site GET logout requires a valid `id_token_hint` whose `sub` matches the
current SSO session user, if a session exists. Standard
`post_logout_redirect_uri` requires a valid `id_token_hint`; optional `state` is
appended, and optional `client_id` must match the token audience. The requested
URI must be registered in the client's `postLogoutRedirectUris` (or
`redirectUris` when that field is absent); invalid input returns `400` without
destroying the session. Successful logout clears the `basis_sso` cookie and
interaction user and does not sign out of Microsoft.

## 5. Backchannel logout and revocation receiver

To receive callbacks, register at least one receiver URL that handles three
event types on the same endpoint:

1. `action=test` webhook verification;
2. `logout_token` user logout;
3. `action=revoke_access_token` access-token revocation.

A resource may register multiple URLs (up to 10); every configured URL receives
logout and access-token revocation events, and each URL is verified separately.
Verification and delivery fetches are SSRF-safe: public IP addresses are allowed
by default, DNS results are validated and pinned, redirects are not followed,
and private or loopback receiver hosts must be listed in the operator's
`OUTBOUND_PRIVATE_ALLOWLIST` (for example `localhost,127.0.0.1/32,::1/128` for
local development). The receiver must also be able to reach basis-auth's
internal listener for the verification proof.

Without a valid saved URL, the API receives neither event. An API that relies
on callbacks for revocation can continue accepting a signed token until it expires.
The resource registration CLI reports the 10-minute cap when registering a
resource without callbacks or clearing its callbacks. Logout and revocation
events are persisted in a durable outbox and retried with exponential backoff
(up to `WEBHOOK_OUTBOX_MAX_ATTEMPTS`, default 10), so receivers must be
idempotent. Payload formats are unchanged. Revocation events for resources with
no valid callback reach a terminal state without deliveries.

### 5.1 Verify the webhook

When each URL is saved, basis-auth posts form-encoded `action=test`, a one-time
`nonce` (43-character base64url), and a `challenge` (43-character base64url).
The exchange has a 10-second deadline. Every URL is verified before it is saved;
there is no save-without-verification option. A receiver that has an HTTP proxy
or firewall must allow basis-auth to reach it; private target addresses must be
in `OUTBOUND_PRIVATE_ALLOWLIST` and redirects are not followed.

1. Return `202 Accepted` immediately.
2. Compute `challenge_hash` = HMAC-SHA256 with the current resource secret as
   key and the challenge as message, hex-encoded (64 chars).
3. Send the proof to the internal API within 10 seconds:

```js
import { createHmac } from "node:crypto";

const challengeHash = createHmac("sha256", resourceSecret)
  .update(challenge, "utf8")
  .digest("hex");

await fetch(new URL("/internal/backchannel/validate", internalUrl), {
  method: "POST",
  headers: {
    Authorization: `Bearer ${resourceSecret}`,
    "X-Basis-Resource": encodeURIComponent(audience),
    "Content-Type": "application/json",
  },
  body: JSON.stringify({ nonce, challenge_hash: challengeHash }),
});
```

| Response | Meaning |
| --- | --- |
| `200 {"status":"successful"}` | Accepted and consumed. |
| `400 invalid_request` | Bad input, wrong audience, unknown/used nonce, bad hash. |
| `401 unauthorized` | Resource credentials missing or invalid. |
| `408 timeout` | Challenge expired; save the URL again. |

The previous URL list stays active if verification fails. Clearing the list
takes effect immediately. Each nonce and proof can be consumed once. Configured
non-empty URL lists in `OIDC_RESOURCES_JSON` are verified after the internal
listener starts; clearing the configured list clears stored callbacks.

### 5.2 Handle logout tokens

When a user logs out, every configured receiver gets form-encoded `logout_token`.

Verify it against `/oauth/jwks` and require:

- `alg=RS256`;
- `typ=logout+jwt`;
- exact issuer;
- your resource audience;
- valid expiry (tokens live two minutes);
- `sub`;
- the `http://schemas.openid.net/event/backchannel-logout` event.

End the local sessions for that `sub` and return `200` or `204`. Delivery can
retry with exponential backoff, so accept duplicate logout tokens for the same
`jti` idempotently. The internal `POST /internal/users/:userId/logout` route
returns `204` if at least one immediate delivery succeeds and `502` if every
immediate attempt fails while durable retries are queued.

### 5.3 Handle access-token revocations

When an access token is replaced by refresh or explicitly revoked, every
configured receiver gets form-encoded:

```text
action=revoke_access_token
jti=<token id>
valid_after=<unix seconds>
revocation_token=<signed JWT>
```

Verify `revocation_token` with `/oauth/jwks` and require:

- `alg=RS256`;
- `typ=at-revocation+jwt`;
- exact issuer;
- your resource audience;
- valid expiry (two minutes);
- `access_token_jti` and `valid_after` match the form fields.

Then store the JTI in a denylist and reject matching access JWTs at or after
`valid_after`. Use the signed `access_token_expires_at` claim, when present, to
expire the entry; also allow for your verifier's clock tolerance. Delivery
retries with exponential backoff (up to `WEBHOOK_OUTBOX_MAX_ATTEMPTS`, default
10), so keep the earliest valid-after time per JTI and return `200` or `204`
after persisting. Treat delivery as at-least-once: duplicate events are
expected. Retrieving or retrying undelivered events is an operator action via
`GET /internal/webhooks/deliveries` and
`POST /internal/webhooks/deliveries/:id/retry` (management actors with
`BiszPortal.Users.read` and `BiszPortal.Users.update` respectively).

`ACCESS_TOKEN_REVOCATION_GRACE_SECONDS` on the service sets how far ahead
`valid_after` may be. It defaults to `0`.

### 5.4 Reject invalid access tokens consistently

Revoked, expired, malformed, and otherwise invalid tokens must produce the same
public response:

```http
HTTP/1.1 401
WWW-Authenticate: Bearer error="invalid_token"
```

```json
{ "error": "invalid_token", "error_description": "Invalid access token" }
```

Cookie-based apps may use their existing session error code with the same
description and status. Keep rejection reasons in server-side logs; never log
tokens, codes, secrets, verifiers, or raw cookies. Missing scopes and
permissions remain `403` as usual.

## 6. Resource API integration

Reuse `examples/hono-resource-server/auth.ts`. It caches JWKS, accepts only
RS256 and `typ=at+jwt`, validates issuer, audience, lifetime, and required
claims, applies the standard rejection response, enforces DPoP binding (`cnf`
plus a matching `DPoP` proof with `ath`), and exposes `requireScopes()` and
`requirePermissions()`. The accompanying `examples/hono-resource-server/dpop.ts`
shows proof verification and replay protection for local implementations.

```ts
app.use("/api/*", basisAuth({
  issuer: process.env.BASIS_AUTH_ISSUER!,
  audience: "urn:example:api",
}));

app.get(
  "/api/projects",
  requireScopes("projects.read"),
  requirePermissions("projects.member"),
  (c) => c.json({ userId: c.get("basisToken").sub, projects: [] }),
);
```

- Never accept ID tokens at a resource API.
- Do not trust an unverified `aud`, `iss`, or `typ`.
- Local JWT validation reflects permission and disablement changes only when
  tokens expire. With the default lifetime, that is within 60 minutes; resources
  without a valid backchannel URL are capped at 10 minutes. Disabled or deleted
  clients are rejected by the issuer during validation/refresh.
- For DPoP-bound access tokens, require a matching `DPoP` proof for every API
  request and verify `htm`, `htu`, `jti` freshness/replay, and `ath`. Accept the
  `Authorization: DPoP` scheme only for bound tokens.
- For immediate revocation, implement `loadTokenSubject` against
  `/internal/users/:userId` and fail closed. The internal call requires resource
  credentials (`Authorization: Bearer <resource secret>` and
  `X-Basis-Resource: <audience>`) and a trusted reader audience (a resource
  declared in `OIDC_RESOURCES_JSON` or listed in
  `INTERNAL_USER_READ_RESOURCES_JSON`; portal-created resources are not trusted
  by default). The response includes `disabled` and `tokensValidAfter`; reject
  disabled users and tokens whose `iat` is at or before the barrier.
- For immediate access-token revocation from refresh/logout, also implement the
  denylist from section 5.3. Logout and revocation deliveries are retried from
  the durable outbox, so make your receiver idempotent.

## 7. Scopes and permissions

| Concept | Meaning | Where granted |
| --- | --- | --- |
| OAuth scope | API capability; appears in `scope` | Resource definition + client `resourceScopes` |
| Permission | App-scoped user entitlement; appears in `permissions` | Client permission catalog and user grants |
| Identity scope | `openid`, `profile`, `email`, `offline_access` | Always available |

- Request the smallest scope set the app uses.
- `projects.member` grants one client only. It is not shared across clients.
- An exact grant such as `nethack.Projects.read` covers that permission. A
  stored `nethack.Projects.all` covers every current and future permission below
  that namespace.
- Removing a definition does not bulk-edit users. Stale grants are pruned when
  access tokens are next issued.
- Access tokens are not rewritten when a grant changes. Fetch a new token, or
  wait for refresh/expiry.
- Management grant edits cannot grant permissions the acting portal user does
  not hold; stale portal permissions are revalidated from the database on each
  request. Dependency-invalidated grant saves return `409 stale_permissions`.
- `BOOTSTRAP_PERMISSION_GRANTS_JSON` is an operator-side seeding mechanism. It
  is not an app runtime API.

## 8. Internal API (only for trusted services)

If your service needs user state or management operations, call the private
listener. Every request authenticates as a registered resource, not with a
shared internal token:

```http
Authorization: Bearer <resource secret>
X-Basis-Resource: <URL-encoded resource audience>
```

The resource secret must match the stored secret hash (or the previous secret
within its 24-hour overlap). The retired `sk-1` secret is rejected.
Authenticated internal requests are audited as a resource actor. The internal listener's body
limit is 8 MiB and responses are `Cache-Control: no-store`. Errors return JSON
such as `{"error":"unauthorized"}` or `{"error":"forbidden"}`.

### User and resource routes

- `GET /internal/users/:userId` returns the user profile plus `disabled`,
  `tokensValidAfter`, and `hasPicture`. It requires a **trusted reader**
  audience: resources declared in `OIDC_RESOURCES_JSON` are trusted
  automatically, portal/management-created resources are not, and
  `INTERNAL_USER_READ_RESOURCES_JSON` adds more trusted audiences. Untrusted
  resources receive `403 forbidden`.
- `GET /internal/users/:userId/picture` requires the same trusted reader check
  and returns picture bytes (`404 picture_not_found` when absent). Only raster
  PNG/JPEG/GIF/WebP pictures are stored and served, with
  `Content-Security-Policy: default-src 'none'; sandbox`.
- `PATCH /internal/users/:userId` requires the caller's audience to be listed
  in `INTERNAL_USER_WRITE_RESOURCES_JSON`. Accepted fields are `displayName`,
  `email`, `disabled`, and `picture`. Disabling deletes SSO sessions,
  invalidates refresh families, queues access-token revocation events, and sets
  `tokensValidAfter`; re-enabling does not clear `tokensValidAfter`. `picture`
  accepts base64 raster data up to 5 MiB with magic-byte detection, dimensions
  at most 4096 px per side and 16 MP, and matching `contentType`; SVG is
  rejected.
- `POST /internal/users/:userId/logout` with `{"audience":"..."}` delivers a
  logout token for the caller's own audience. Responses: `204` when at least
  one immediate delivery succeeds; `502` if every immediate attempt fails while
  a durable outbox retry is queued; `409` when the resource has no callback;
  `404` for an unknown user or resource; `403` when the body audience differs
  from the authenticated resource; `400` for an invalid body. Retries use
  exponential backoff up to `WEBHOOK_OUTBOX_MAX_ATTEMPTS`.
- `GET /internal/metrics` returns process-local JSON counters and histograms.
  It requires a valid resource credential but is not gated by the management
  actor token or reader trust list.
- `POST /internal/backchannel/validate` is the webhook proof endpoint from
  section 5.1. It authenticates as the resource and returns
  `200 {"status":"successful"}`, `400 invalid_request`, `401 unauthorized`, or
  `408 timeout`.

### Management routes

Routes under `/internal/management`, `/internal/applications`,
`/internal/resources`, `/internal/audit`, and `/internal/webhooks` require the
resource credential for `MANAGEMENT_PORTAL_AUDIENCE` and an end-user access
token in `X-Basis-Actor-Token: Bearer ...`. The actor token must be a user
access token from `MANAGEMENT_PORTAL_CLIENT_ID` with audience
`MANAGEMENT_PORTAL_AUDIENCE` and scope `MANAGEMENT_PORTAL_SCOPE`;
client-credentials tokens are rejected. The acting user's portal permissions are
revalidated from the database on each request. When `FEATURE_STEP_UP` is
enabled, every non-GET/HEAD management request also requires the actor token's
`auth_time` to be within `STEP_UP_MAX_AGE_SECONDS` (default 300), otherwise it
returns `403 step_up_required`.

- Users: `GET/PATCH /internal/management/users/:userId` (read/update
  permissions), `GET /internal/users?page=…&pageSize=…`, `GET
  /internal/management/users/:userId/sessions`, and `DELETE
  /internal/management/users/:userId/sessions/:sessionId` (self or
  `BiszPortal.Users.read` for listing; self or `BiszPortal.Users.update` for
  ending a session). Ending a session disables refresh and queues immediate
  access-token revocation.
- User export and deletion: `GET /internal/management/users/:userId/export`
  allows the user themselves or an actor with `BiszPortal.Users.read` and
  returns user metadata, passkeys, sessions, consents, and permission grants.
  `DELETE /internal/management/users/:userId` requires
  `BiszPortal.Users.update`, refuses self-deletion, revokes active sessions and
  access tokens, and cascades user data; audit events are retained.
- Grant edits on `PATCH /internal/management/users/:userId` reject attempts to
  grant permissions the actor does not hold, reject stale `catalogVersion`
  values with `409 stale_permissions`, block self-disable after UUID
  normalization, and revoke sessions on disable. App definitions no longer in
  the client catalog are pruned when tokens are issued.
- Pre-provisioning: with `FEATURE_PREPROVISIONING` enabled,
  `POST /internal/management/users/preprovision` (requires
  `BiszPortal.Users.update`) accepts `{email, displayName?}`, requires the
  email domain to map to an organization, and creates a pre-provisioned user
  plus a single-use enrollment token valid for 24 hours. It returns
  `{user, enrollmentToken, expiresAt}` and returns `409 user_exists` when the
  email is already present. With `FEATURE_PASSKEYS` also enabled, the browser
  completes registration through `POST /oauth/preprovision/options` (body
  `{"token":"..."}`, returns WebAuthn registration options) and
  `POST /oauth/preprovision/enroll` (body `{"token","response","nickname"?}`,
  requires user verification, consumes the token once, and returns
  `{"ok":true}`). Errors include `400 invalid_token`,
  `400 registration_failed`, `400 invalid_request`, and `409
  credential_exists`.
- Federated sign-in: with `FEATURE_FEDERATION=true`, configure
  `FEDERATION_PROVIDERS_JSON` as an array of `{id, name, issuer, clientId,
  clientSecret, scopes?, organizationIds?, autoProvision?}` entries. IDs are
  unique lowercase slugs, `issuer` is an OIDC issuer URL (HTTPS required in
  production), `scopes` defaults to `openid profile email` and must include
  `openid`, and `organizationIds` restricts which organizations may use the
  provider.organizationIds restricts which organizations may use the provider
  (checked for the client when listing providers and for the resolved user
  organization during login, auto-provisioning, and account linking).
  `autoProvision` defaults to `false`. `/oauth/interaction` returns
  the providers allowed for that client; the browser starts login with
  `GET /oauth/federation/:providerId/start` (requires the interaction cookie)
  and returns to `GET /oauth/callback/federation/:providerId`, which consumes a
  single-use 10-minute state/PKCE/nonce flow. A login succeeds only for an
  identity already linked to a user, or when `autoProvision` is true, the
  provider asserts a verified email, the email domain maps to an allowed
  organization, no existing user has that email, and the client's filter/org
  rules pass. Existing emails are never linked silently; the user gets
  `account_link_required` and must link while signed in.
- Federated account linking (requires `FEATURE_FEDERATION` and
  `FEATURE_ACCOUNT_CENTER`): `GET /account/linked-identities` lists linked
  identities and allowed providers; `POST /account/linked-identities/:providerId/start`
  (same-origin, returns `{redirectTo}`) begins a link flow bound to the signed-in
  user, and its callback attaches the verified provider identity to that user
  only. `DELETE /account/linked-identities/:id` unlinks an owned identity and
  rejects removal of a user's primary `federation:<providerId>` identity with
  `409 cannot_unlink_primary`. `/account/summary` includes a `federation` object
  with `linkedIdentities` and `providers`. Duplicate provider links return
  `409 conflict`.
- Audit viewers: `GET /internal/audit/events` (query `limit` up to 200,
  `beforeId`, `action`, `actorId`), `GET /internal/audit/verify` (optional
  `checkpoint` token; verifies the entire retained chain in batches), and
  `GET /internal/audit/checkpoint` (returns `{lastId, eventHash, checkpoint}`
  signed with the audit HMAC key ring) require `BiszPortal.Users.read`.
  Verification returns `{valid, checked, brokenAtId?}`; storing checkpoints
  externally detects truncation or tail replacement between verifications.
- Webhook outbox: `GET /internal/webhooks/deliveries` (query `limit`,
  `audience`, `status`) requires `BiszPortal.Users.read`;
  `POST /internal/webhooks/deliveries/:id/retry` requires
  `BiszPortal.Users.update` and attempts delivery again.
- Applications and resources: the existing application routes also include
  resource secret rotation (`POST /internal/resources/:resourceId/secret/rotate`,
  with 24-hour previous-secret overlap), backchannel logout URI management
  (`GET`/`PUT`/`DELETE /internal/resources/:resourceId/backchannel/logout`), and
  resource deletion (`DELETE /internal/resources/:resourceId`). Portal redirect
  URI replacement requires HTTPS or loopback HTTP without fragments. Owner and
  redirect edits serialize with row locks; removing an owner transfers the
  auto-created `urn:basis:api:<clientId>` resource to a remaining owner.
  Portal/management-created resources are not trusted internal readers until
  listed in `INTERNAL_USER_READ_RESOURCES_JSON`.

### Resource scope mappings

`GET /internal/resources/:resourceId` and
`PATCH /internal/resources/:resourceId/scopes` return a `resource` with
`availableScopes` and an `upstreamScopes` object keyed by local scope name.
Each registered scope has a string or null value. URL-encode the resource
audience in the path. Reads require resource read access and edits also
require resource update access.

Example request bodies for the scopes endpoint

```json
{"action":"add","scope":"calendar.read","upstreamScope":"Calendar.read"}
```

```json
{"action":"update","scope":"calendar.read","upstreamScope":null}
```

The `add` action accepts an omitted mapping. This leaves an existing mapping
in place or creates a new unmapped scope. The `update` action requires a
string or null and returns `404 scope_not_found` for an unregistered scope.
A string must contain one OAuth scope token after trimming. The `remove`
action deletes the scope and mapping, subject to the existing checks for
attached applications.

`POST` and `PATCH /internal/applications/:clientId/resources` also accept
an optional `upstreamScopes` object alongside the existing `availableScopes`
array. Every mapping key must appear in that array or the request returns
`400 invalid_request`. A null value clears the mapping, and omitting a key
preserves any mapping for that retained scope. Application details return
the map with each visible resource definition. Client grants still use
local scope names in `PUT /internal/applications/:clientId/scopes`.

Keep the internal listener on loopback or a protected private network. Treat
resource secrets and portal actor tokens as credentials. Resources that need
trusted reads must be declared in `OIDC_RESOURCES_JSON` or listed in
`INTERNAL_USER_READ_RESOURCES_JSON`; resources created through the portal are
not trusted readers by default. Use `TRUSTED_PROXY_CIDRS` to control which
proxy peers may supply forwarded client-IP and mTLS headers.

## 9. Verification checklist

Run against the target issuer before declaring the integration done:

- [ ] Discovery and JWKS are reachable from the app and API networks.
- [ ] `GET /health` returns only `{"status":"ok"}` with `no-store`, and
      `GET /ready` returns `200 {"status":"ready"}` (or `503` when the database
      check fails).
- [ ] Login completes with `openid`, state, nonce, and PKCE.
- [ ] Callback rejects mismatched state and an invalid verifier.
- [ ] Code exchange succeeds once; a reused code fails with `invalid_grant`
      and revokes the session's access token.
- [ ] ID token validates issuer, audience, signature, expiry, nonce, `at_hash`,
      and `auth_time` when present.
- [ ] App creates its own session; no `basis_sso` sharing.
- [ ] API accepts a valid token for the exact resource audience.
- [ ] API rejects a token with the wrong audience, missing scope, or missing
      permission.
- [ ] API returns the standard `401 invalid_token` response for revoked,
      expired, and malformed tokens.
- [ ] For a resource without a backchannel URL, sign-in succeeds and each
      applicable grant returns `expires_in` equal to the JWT's `exp - iat`, at
      most 600 seconds.
- [ ] With a valid backchannel URL, access tokens use up to the configured
      lifetime (default 60 minutes), and `expires_in` matches `exp - iat`.
- [ ] `prompt=none` completes silently with a redirect when no interaction is
      needed and returns `login_required` or `consent_required` otherwise;
      `max_age` forces reauthentication when exceeded; `login_hint` is echoed
      by `/oauth/interaction` and forwarded upstream.
- [ ] Optional `post_logout_redirect_uri` requires a valid `id_token_hint` and
      a URI registered in `postLogoutRedirectUris` (or `redirectUris`);
      unregistered values return `400` without ending the session. POST logout
      rejects missing or cross-site origin evidence; cross-site GET logout
      requires an `id_token_hint` bound to the current session subject.

For resources with a backchannel receiver:

- [ ] Backchannel `action=test` verification succeeds and saves the URL.
- [ ] Logout ends the app session and terminates the matching user's API
      sessions through `logout_token`.
- [ ] A revoked access token is denied after the delivered revocation event.
- [ ] Delivery retries are idempotent and duplicate logout/revocation events
      leave the receiver in the same state.
- [ ] A private or loopback receiver is rejected unless its host or CIDR is in
      `OUTBOUND_PRIVATE_ALLOWLIST`; webhook fetches do not follow redirects.
- [ ] `POST /internal/users/:userId/logout` returns `204` when at least one
      immediate delivery succeeds and `502` when all immediate attempts fail
      while retries are queued.

For all resources:

- [ ] Refresh rotates the token and a reused token forces re-authentication and
      queues a revocation event.
- [ ] Refresh rechecks disabled user, disabled/deleted client, email filter,
      organization, and allowed scopes; mismatches return `invalid_grant` and
      revoke the session.
- [ ] Disabled users cannot sign in and existing tokens are rejected as
      configured; re-enabling does not clear `tokensValidAfter`.
- [ ] Unregistered resources, scopes, and redirect URIs fail closed with the
      documented codes.
- [ ] Sign-in failures show recovery guidance. Technical details are available
      in the browser's developer console.
- [ ] After a scope-table upgrade, existing registered scopes can still be
      requested for their original audiences.
- [ ] A resource editor can set, change, and clear an Entra scope mapping
      and read back the saved value.
- [ ] Internal user and picture reads return `403 forbidden` for an untrusted
      portal-created resource and succeed for a trusted reader audience.
- [ ] Disabling a user deletes sessions, revokes refresh families, and emits
      access-token revocation events; grant edits cannot grant permissions the
      actor lacks.
- [ ] If `FEATURE_PAR` is enabled: PAR returns `201` with a single-use
      `request_uri` valid for 90 seconds, and reuse fails.
- [ ] If `FEATURE_JAR` is enabled: a request object signed by a registered
      client key succeeds; a tampered or wrong-audience object fails.
- [ ] If `FEATURE_DPOP` is enabled: token responses use `token_type=DPoP`,
      access tokens contain `cnf.jkt`, UserInfo requires a matching proof with
      `ath`, refresh rejects key mismatch/downgrade, and replayed `jti` fails.
- [ ] If `FEATURE_CLIENT_ASSERTIONS` is enabled: a `private_key_jwt`
      assertion succeeds once; replay or wrong `iss`/`sub`/`aud` fails; mixing
      it with Basic or body secret fails.
- [ ] If `TRUSTED_PROXY_CIDRS` is used in front of the service: forwarded IPs
      and proxy mTLS thumbprints are honored only from trusted proxy peers, and
      the proxy overwrites client-supplied headers. With
      `MTLS_CLIENT_CERT_HEADER` set, a registered client authenticates with
      `tls_client_auth` and an unregistered thumbprint fails.
- [ ] If `FEATURE_INTROSPECTION` is enabled: introspection returns `active`
      only for the caller's own tokens with `Cache-Control: no-store`.
- [ ] If passkeys/recovery/account center are enabled: passkey sign-in uses
      discoverable credentials with user verification and creates a session
      with `passkeys`; recovery codes are single-use, shown once, and return
      `requiresPasskeyEnrollment: true`; account mutations are same-origin,
      require recent authentication when `FEATURE_STEP_UP` is set, and session
      revocation/consent deletion emits access-token revocations. Recovery codes
      are count-only on read and never returned again.
- [ ] If `FEATURE_PREPROVISIONING` and `FEATURE_PASSKEYS` are enabled:
      management pre-provisioning creates a user and enrollment token
      (24-hour single-use), `/oauth/preprovision/options` and `/enroll` register
      a passkey once, and replaying the token fails with `invalid_token`.
- [ ] If `FEATURE_FEDERATION` is enabled: a configured provider appears for
      allowed clients, its start route redirects to the provider, the single-use
      callback creates a session with `federation:<id>` for a linked identity or
      an allowed verified auto-provision, replayed state fails, and an existing
      email returns `account_link_required` instead of linking automatically.
      With the account center enabled, link and unlink flows update
      `/account/linked-identities` and `/account/summary.federation`.
- [ ] If `FEATURE_STEP_UP` is enabled: portal non-GET management requests and
      account mutations with stale authentication return `403 step_up_required`.
- [ ] Audit events for login, consent, logout, token issuance/revocation,
      account routes, and internal requests are visible and verify as a valid
      HMAC chain for an actor with `BiszPortal.Users.read`; sensitive metadata
      keys are absent.
- [ ] Pictures accept only raster PNG/JPEG/GIF/WebP within limits, reject SVG,
      and are served with a sandbox CSP; `/oauth/clients/:clientId` owners expose
      `id`, `name`, and `picture` but not email.
- [ ] Responses carry the strict CSP (`script-src 'self'`,
      `frame-ancestors 'none'`, `object-src 'none'`), `X-Frame-Options: DENY`,
      `Referrer-Policy: no-referrer`, `Permissions-Policy`, and `X-Request-Id`.

## 10. Updating an integration when basis-auth changes

An update is a contract review, not a dependency bump. The issuer URL may stay
the same while claims, lifetimes, revocation behavior, or registration rules
change.

### 10.1 Detect contract changes

Review the diff since the integration was last verified:

```bash
git log --oneline <last-verified-commit>..origin/main
git diff <last-verified-commit>..origin/main -- README.md examples/ src/config.ts src/oauth/ src/internal/ src/auth/ src/security/ scripts/
```

Focus on:

- endpoints, feature flags, and conditional discovery metadata;
- token claims, `typ` values, lifetimes, and JWT algorithms (`auth_time`,
  `cnf.jkt`, DPoP `token_type`);
- authorization requirements (PKCE, nonce, resource, scopes, `prompt`,
  `max_age`, `login_hint`, PAR, JAR);
- refresh rotation, policy rechecks, and revocation behavior;
- backchannel logout and revocation event formats, outbox retries, and
  `OUTBOUND_PRIVATE_ALLOWLIST` requirements;
- client/resource registration fields and defaults (`postLogoutRedirectUris`,
  `jwks`, `mtlsCertificateThumbprints`, `backchannelLogoutUris`);
- passwordless login, account center, pre-provisioning, and step-up behavior;
- error codes, rejection responses, and trusted internal reader/writer lists.

Also compare against the live issuer, because it may run ahead of the code you
have locally:

```bash
curl -s https://auth.example.org/.well-known/openid-configuration
curl -s https://auth.example.org/oauth/jwks
```

### 10.2 Contract review checklist

- [ ] Client ID, client secret, and redirect URIs still match the environment.
- [ ] Optional `postLogoutRedirectUris` match the logout redirects you send.
- [ ] Resource audience and scopes still registered and allowed.
- [ ] Permission catalog, defaults, and grants still valid.
- [ ] Access and ID token validation still checks issuer, audience, algorithm,
      `typ`, expiry, nonce, `at_hash`, and `auth_time` when present.
- [ ] Access-token lifetime assumptions (caches, refresh thresholds, clock skew)
      still hold, including the 10-minute cap for resources without a valid
      backchannel URL.
- [ ] Standard `invalid_token` response unchanged.
- [ ] DPoP-bound tokens are validated with `cnf.jkt` and `ath` where applicable.
- [ ] Backchannel receiver still verifies `logout_token` and
      `revocation_token` with the current JWKS and types.
- [ ] Access-token denylist still keyed by `jti` and honors `valid_after`.
- [ ] Every resource webhook URL still verified and reachable from basis-auth;
      private targets are listed in `OUTBOUND_PRIVATE_ALLOWLIST`.
- [ ] Internal API callers still send `X-Basis-Resource` and the current secret;
      trusted readers are declared in `OIDC_RESOURCES_JSON` or
      `INTERNAL_USER_READ_RESOURCES_JSON`, and writers in
      `INTERNAL_USER_WRITE_RESOURCES_JSON`.
- [ ] Management callers still send a valid actor token in
      `X-Basis-Actor-Token`; if step-up is enabled, actor tokens are refreshed
      within `STEP_UP_MAX_AGE_SECONDS`.
- [ ] Local account linking still uses `sub`, never email.
- [ ] If passwordless or pre-provisioning features are used, passkey/recovery
      login and enrollment tokens are tested with a disposable account.

### 10.3 Apply the update

1. Update app configuration and secrets first, then deploy code that accepts
   both old and new behavior when the contract changes.
2. If token validation changed, deploy API changes before the issuer starts
   issuing the new format.
3. If token lifetimes changed, adjust refresh thresholds and cache TTLs.
4. If revocation or logout changed, deploy the receiver before enabling the
   feature for the resource.
5. Re-run the section 9 checklist in staging, then production.
6. Keep the previous app version deployable until a full login, refresh, logout,
   and revocation cycle passes.

### 10.4 Rotate a client secret

Coordinate with the operator:

1. Operator rotates or sets the new secret through the portal/management API
   (the previous secret stays valid for a 24-hour overlap by default) or the
   CLI rotation (which replaces it immediately).
2. Deploy the new secret to the app's environment.
3. Confirm login and refresh succeed.
4. Remove the old secret from every environment and secret store.
5. Changing `clientSecret` in `OIDC_CLIENTS_JSON` for an existing client does
   not rotate it; use portal, management API, or CLI rotation. Expect a brief
   auth outage only when rotating through an immediate-replacement path without
   a coordinated overlap.

If the client ID changes, update the app, the backchannel receiver, bootstrap
grants, and any `applicationId` references. Remove the old client ID from
`OIDC_CLIENTS_JSON` if the operator uses seed configuration, or startup may
recreate it.

### 10.5 Rotate a resource secret

The same resource secret is used by:

- the backchannel receiver to sign the webhook proof;
- internal API calls for that resource;
- any other service that authenticates as the resource.

The `sk-1` bootstrap secret is retired: startup fails if any stored resource
hash is still the legacy value, and verification rejects `sk-1`. Rotate before
upgrading, or recover with `bun run resources:rotate-secret '<audience>'`.
Portal/management API rotation keeps the previous secret valid for 24 hours by
default; the CLI command replaces it immediately.

Sequence with overlap:

1. Operator rotates through the portal/API and captures the new secret once.
2. Distribute it to every caller and keep the old value available during the
   overlap window.
3. Switch callers, starting with the receiver and internal API clients.
4. Verify webhook re-verification, internal calls, refresh, and revocation.
5. Retire the old value before the overlap expires.

A missed caller shows up as `401 unauthorized` from the internal listener or a
failed webhook verification. Restarts and seed configuration preserve rotated
secrets; changing config does not overwrite them.

### 10.6 Change scopes or permissions

- Adding a scope requires the resource to register it and the client to allow
  it before any request includes it.
- Removing a scope or permission definition does not rewrite existing tokens.
  Expect a transition window until tokens expire or are refreshed. Stale
  permission grants are pruned when tokens are next issued.
- Changing first-login defaults does not retroactively grant them.
- To revoke a user's access immediately, disable the user, end the authorization
  session through the management API, or use the account center's revoke-all;
  these queue access-token revocation events and delete SSO sessions. Otherwise
  wait for token expiry (default up to 60 minutes, 10 minutes without a valid
  backchannel URL).

### 10.7 Roll back

Keep the previous app deployment and both old/new credentials available during
the change window. If validation fails:

1. Route new logins back to the previous app version.
2. Stop accepting the new token shape at the API.
3. Do not translate or re-sign tokens between versions.
4. Restore the previous client/resource configuration with the operator.
5. Re-run the checklist after the rollback.

## 11. Troubleshooting

The sign-in page shows recovery guidance. When sign-in fails, open the
browser's developer console for the diagnostic description and numeric
application code. Never paste tokens, authorization codes, secrets, or cookies
into a support request.

| Code | Meaning | Fix |
| --- | --- | --- |
| `14001` | Client not registered | Check the client ID and environment. |
| `14002` | Client disabled | Ask the operator to re-enable it. |
| `14003` | Public client sent a secret | Use PKCE and no secret. |
| `14004` | Confidential secret invalid or missing | Use HTTP Basic with the current secret, or configured mTLS/`private_key_jwt`; check the credential and overlap. |
| `14005` | Client has no organizations | Link an organization. |
| `14100` | Redirect URI missing or unregistered | Compare character-for-character. |
| `14401` | Scope not allowed | Align resource scopes, client scopes, and request. |
| `14407` | Resource not registered | Register the audience. |
| `14429` | Unsupported response type | Send `response_type=code`. |
| `14501` | Resource not registered for this client | Add the audience to the client. |
| `2400` | Interaction missing or expired | Restart authorization. |

Endpoint-specific error codes are documented in the verification checklist and
common failures above (`step_up_required`, `login_required`,
`consent_required`, `invalid_dpop_proof`, `passkey_failed`, `recovery_failed`,
`invalid_token`, `stale_permissions`).

Other common failures:

- **`invalid_grant`** on code exchange: code expired, was consumed, or the
  verifier is wrong. Restart the flow. Reusing a consumed code revokes its
  session and emits a revocation event.
- **`invalid_grant`** on refresh: the token was already rotated, the session
  was revoked, or policy changed (disabled user/client, email filter,
  organization, scopes, DPoP mismatch). Clear refresh state and require a new
  sign-in.
- **`401 invalid_token` at the API**: wrong audience, wrong issuer, expired,
  revoked, malformed, or not `typ=at+jwt`. DPoP-bound tokens also require a
  matching `DPoP` proof. Log the reason server-side only.
- **`403 insufficient_scope` / `insufficient_permissions`**: the token is valid
  but lacks the required grant. Fix registration or user grants.
- **`403 step_up_required`**: `FEATURE_STEP_UP` is enabled and the actor token
  `auth_time` or account session `authenticatedAt` is older than
  `STEP_UP_MAX_AGE_SECONDS`. Sign in again.
- **`login_required` / `consent_required`**: `prompt=none` was sent and the
  user needs interaction. Retry without `prompt=none` or after sign-in/consent.
- **`invalid_dpop_proof`**: proof `htm`/`htu` mismatch, stale `iat`, replayed
  `jti`, or missing/wrong `ath` at UserInfo. Generate a fresh proof for the
  exact method and URL, and present the same key bound in `cnf.jkt`.
- **`passkey_failed` / `recovery_failed` / `invalid_challenge`**: challenge or
  WebAuthn cookie expired (5 minutes), credential was revoked, user is disabled
  or not allowed by the client, or recovery code was already used. Restart the
  flow; recovery codes are single-use and shown once.
- **`invalid_token` / `registration_failed` on pre-provisioning**: enrollment
  token expired or was consumed, token/challenge mismatch, unverified user, or
  duplicate credential (`409 credential_exists`). Issue a new pre-provisioned
  enrollment.
- **Webhook verification fails**: challenge hash, secret, audience, nonce, or
  the 10-second window is wrong. Private/loopback destinations also require
  `OUTBOUND_PRIVATE_ALLOWLIST`; DNS must not mix public and private answers;
  redirects are not followed; the receiver must return `202`. Save the URL
  again for a fresh nonce. There is no verification bypass.
- **Logout returns `409`**: the resource has no stored callback. Register and
  verify one.
- **Logout returns `502`**: every immediate delivery attempt failed; retries
  are queued in the durable outbox up to `WEBHOOK_OUTBOX_MAX_ATTEMPTS`.
  Inspect `GET /internal/webhooks/deliveries` or retry through the management
  API.
- **Internal user read returns `403 forbidden`**: the caller's resource
  audience is not a trusted reader. Declare it in `OIDC_RESOURCES_JSON` or
  `INTERNAL_USER_READ_RESOURCES_JSON`; portal-created resources are untrusted
  by default.
- **Internal API returns `401 unauthorized`**: missing/invalid resource secret
  or missing `X-Basis-Resource`; rotate secrets with overlap and check the
  URL-encoded audience. The retired `sk-1` secret is always rejected.
- **Startup fails**: check production requirements (HTTPS issuer and Microsoft
  issuer, TLS `sslmode=require|verify-ca|verify-full` for non-loopback
  databases, persistent JWKS, two unique high-diversity cookie keys, Microsoft
  config, `BASIS_RESOURCE_ROOT_USER_ID`, non-placeholder secrets) and rotate
  any resource still using the legacy `sk-1` hash.
- **`/health` is ok but requests fail**: `/health` is liveness only. Check
  `/ready` for database connectivity (`503` when unavailable) and startup logs
  for build and database identity.
- **Grant save returns `409 stale_permissions`**: the client permission catalog
  changed since the page loaded; reload and reapply.
- **Picture returns `404`**: no picture is stored or the stored image is not a
  supported raster format. SVG and images over 5 MiB, 4096 px per side, or
  16 MP are rejected.
- **Microsoft login errors** (`5004xx`): they are upstream Entra failures
  mapped by the provider. Check the documented Microsoft error tables in
  `README.md` before changing integration code.

## 12. Keeping this guide current

This file is the downstream integration contract and part of the product. Any
change to endpoints, token claims, `typ` values, lifetimes, revocation or
backchannel behavior, scopes, permissions, client/resource registration,
internal API authentication, error codes, or the example integration must update
this guide in the same change. See `AGENTS.md` for the mandatory rule.
