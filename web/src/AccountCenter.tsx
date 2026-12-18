import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import {
  startRegistration,
  type PublicKeyCredentialCreationOptionsJSON,
} from "@simplewebauthn/browser";
import {
  AppWindow,
  ArrowRight,
  Check,
  CircleAlert,
  CircleCheck,
  Copy,
  KeyRound,
  LifeBuoy,
  Link2,
  LogOut,
  Monitor,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  TriangleAlert,
} from "lucide-react";
import { Badge } from "./components/ui/badge";
import { Button } from "./components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./components/ui/card";
import { Input } from "./components/ui/input";
import { Label } from "./components/ui/label";
import { Spinner } from "./components/ui/spinner";

interface Passkey {
  id: string;
  nickname?: string | null;
  createdAt: string;
  lastUsedAt?: string | null;
  deviceType?: string | null;
  backedUp?: boolean;
}

interface SessionEntry {
  createdAt: string;
  authenticatedAt: string;
  lastSeenAt: string;
  expiresAt: string;
  authMethods: string[];
  current?: boolean;
}

interface Consent {
  clientId: string;
  name?: string | null;
  scopes: string[];
  resources: string[];
  updatedAt: string;
}

interface LinkedIdentity {
  id: string;
  providerId: string;
  email: string;
  createdAt: string;
  lastUsedAt?: string | null;
}

interface FederationProvider {
  id: string;
  name: string;
  linked: boolean;
}

interface FederationSummary {
  linkedIdentities?: LinkedIdentity[];
  providers?: FederationProvider[];
}

interface AccountSummary {
  user: {
    id: string;
    name?: string | null;
    email: string;
    picture?: string | null;
  };
  enabled: {
    passkeys: boolean;
    recoveryCodes: boolean;
    stepUp?: boolean;
  };
  passkeys: Passkey[];
  recoveryCodesRemaining: number;
  sessions: SessionEntry[];
  consents: Consent[];
  federation?: FederationSummary;
}

class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly description?: string,
  ) {
    super(description ?? code);
    this.name = "ApiError";
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isOptionalNullableString(value: unknown) {
  return value === undefined || isNullableString(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isPasskey(value: unknown): value is Passkey {
  if (!isRecord(value)) return false;
  return (
    typeof value.id === "string" &&
    typeof value.createdAt === "string" &&
    isOptionalNullableString(value.nickname) &&
    isOptionalNullableString(value.lastUsedAt) &&
    isOptionalNullableString(value.deviceType) &&
    (value.backedUp === undefined || typeof value.backedUp === "boolean")
  );
}

function isSession(value: unknown): value is SessionEntry {
  if (!isRecord(value)) return false;
  return (
    typeof value.createdAt === "string" &&
    typeof value.authenticatedAt === "string" &&
    typeof value.lastSeenAt === "string" &&
    typeof value.expiresAt === "string" &&
    isStringArray(value.authMethods) &&
    (value.current === undefined || typeof value.current === "boolean")
  );
}

function isConsent(value: unknown): value is Consent {
  if (!isRecord(value)) return false;
  return (
    typeof value.clientId === "string" &&
    isOptionalNullableString(value.name) &&
    isStringArray(value.scopes) &&
    isStringArray(value.resources) &&
    typeof value.updatedAt === "string"
  );
}

function isLinkedIdentity(value: unknown): value is LinkedIdentity {
  if (!isRecord(value)) return false;
  return (
    typeof value.id === "string" &&
    typeof value.providerId === "string" &&
    typeof value.email === "string" &&
    typeof value.createdAt === "string" &&
    isOptionalNullableString(value.lastUsedAt)
  );
}

function isFederationProvider(value: unknown): value is FederationProvider {
  if (!isRecord(value)) return false;
  return (
    typeof value.id === "string" &&
    typeof value.name === "string" &&
    typeof value.linked === "boolean"
  );
}

function isOptionalArrayOf<T>(
  value: unknown,
  guard: (item: unknown) => item is T,
): value is T[] | undefined {
  return value === undefined || (Array.isArray(value) && value.every(guard));
}

function isFederationSummary(value: unknown): value is FederationSummary {
  if (!isRecord(value)) return false;
  return (
    isOptionalArrayOf(value.linkedIdentities, isLinkedIdentity) &&
    isOptionalArrayOf(value.providers, isFederationProvider)
  );
}

function isAccountSummary(value: unknown): value is AccountSummary {
  if (!isRecord(value) || !isRecord(value.user) || !isRecord(value.enabled)) return false;
  const { user, enabled } = value;
  return (
    typeof user.id === "string" &&
    typeof user.email === "string" &&
    isOptionalNullableString(user.name) &&
    isOptionalNullableString(user.picture) &&
    typeof enabled.passkeys === "boolean" &&
    typeof enabled.recoveryCodes === "boolean" &&
    (enabled.stepUp === undefined || typeof enabled.stepUp === "boolean") &&
    Array.isArray(value.passkeys) &&
    value.passkeys.every(isPasskey) &&
    typeof value.recoveryCodesRemaining === "number" &&
    Array.isArray(value.sessions) &&
    value.sessions.every(isSession) &&
    Array.isArray(value.consents) &&
    value.consents.every(isConsent) &&
    (value.federation === undefined || isFederationSummary(value.federation))
  );
}

async function readError(response: Response) {
  try {
    const body: unknown = await response.json();
    if (isRecord(body)) {
      return {
        code: typeof body.error === "string" ? body.error : "request_failed",
        description:
          typeof body.error_description === "string" ? body.error_description : undefined,
      };
    }
  } catch {
    // Non-JSON error responses fall back to a generic code.
  }
  return { code: "request_failed", description: undefined };
}

async function send(
  path: string,
  options: { method?: string; body?: string } = {},
): Promise<Response> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  const init: RequestInit = { credentials: "same-origin", headers };
  if (options.method) init.method = options.method;
  if (options.body !== undefined) init.body = options.body;

  let response: Response;
  try {
    response = await fetch(path, init);
  } catch {
    throw new ApiError(0, "network_error");
  }
  if (!response.ok) {
    const error = await readError(response);
    throw new ApiError(response.status, error.code, error.description);
  }
  return response;
}

async function request<T>(
  path: string,
  options: { method?: string; body?: string } = {},
): Promise<T> {
  const response = await send(path, options);
  try {
    return (await response.json()) as T;
  } catch {
    throw new ApiError(response.status, "invalid_response");
  }
}

async function mutate(path: string, options: { method?: string; body?: string } = {}) {
  await send(path, options);
}

function friendlyMessage(code: string, fallback: string): string {
  switch (code) {
    case "network_error":
      return "Couldn't reach the server. Check your connection and try again.";
    case "unauthorized":
      return "Your session has ended. Sign in again to continue.";
    case "step_up_required":
      return "For your security, sign in again to continue.";
    case "not_found":
      return "That item is no longer available. Refresh the page and try again.";
    case "forbidden":
      return "This request was blocked. Reload the page and try again.";
    case "invalid_response":
      return "The server returned an unexpected response. Refresh the page and try again.";
    case "invalid_request":
      return "The request couldn't be processed. Refresh the page and try again.";
    case "invalid_challenge":
      return "The passkey request expired. Please try again.";
    case "registration_failed":
      return "We couldn't verify that passkey. Please try again.";
    case "credential_exists":
      return "This passkey is already registered to your account.";
    case "rate_limited":
    case "too_many_requests":
      return "Too many attempts. Wait a moment and try again.";
    default:
      return fallback;
  }
}

function isSafeRedirectUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return (
      (url.protocol === "http:" || url.protocol === "https:") &&
      !url.username &&
      !url.password
    );
  } catch {
    return false;
  }
}

function federationLinkErrorMessage(code: string): string {
  switch (code) {
    case "access_denied":
      return "Sign-in provider linking was cancelled or denied.";
    case "invalid_request":
      return "The sign-in provider request was invalid or expired. Please try again.";
    case "server_error":
      return "The sign-in provider couldn't complete linking. Please try again.";
    default:
      return "Couldn't link that sign-in provider. Please try again.";
  }
}

function webAuthnErrorMessage(error: unknown): string | undefined {
  if (!(error instanceof Error)) return undefined;
  switch (error.name) {
    case "NotAllowedError":
      return "Passkey setup was cancelled or timed out. Please try again.";
    case "AbortError":
      return "Passkey setup was cancelled. Please try again.";
    case "InvalidStateError":
      return "This device already has a passkey for your account.";
    case "NotSupportedError":
      return "Passkeys aren't supported on this browser or device.";
    case "SecurityError":
      return "Passkeys can't be used in this context. Open the site directly and try again.";
    case "ConstraintError":
      return "This device can't create another passkey. Remove one and try again.";
    default:
      return undefined;
  }
}

const dateTimeFormat = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});

function formatDateTime(value?: string | null): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : dateTimeFormat.format(date);
}

function deviceTypeLabel(deviceType?: string | null): string | undefined {
  switch (deviceType) {
    case "multiDevice":
      return "Multi-device passkey";
    case "singleDevice":
      return "Single-device passkey";
    case null:
    case undefined:
    case "":
      return undefined;
    default:
      return deviceType;
  }
}

function authMethodLabel(method: string): string {
  switch (method) {
    case "microsoft":
      return "Microsoft";
    case "passkey":
      return "Passkey";
    case "recovery":
    case "recovery_code":
      return "Recovery code";
    default:
      return method;
  }
}

function CardHeading({
  id,
  icon,
  children,
}: {
  id: string;
  icon: ReactNode;
  children: ReactNode;
}) {
  return (
    <CardTitle>
      <h2 id={id} className="flex items-center gap-2 text-base font-medium">
        <span className="text-primary" aria-hidden="true">
          {icon}
        </span>
        {children}
      </h2>
    </CardTitle>
  );
}

export function AccountCenter() {
  const [summary, setSummary] = useState<AccountSummary>();
  const [loadState, setLoadState] = useState<"loading" | "ready" | "unauthorized" | "error">(
    "loading",
  );
  const [loadError, setLoadError] = useState<string>();
  const [reloadToken, setReloadToken] = useState(0);
  const [busy, setBusy] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string>();
  const [notice, setNotice] = useState<string>();
  const [stepUpRequired, setStepUpRequired] = useState(false);
  const [nickname, setNickname] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>();
  const [copied, setCopied] = useState(false);
  const [copying, setCopying] = useState(false);

  useEffect(() => {
    try {
      const params = new URLSearchParams(window.location.search);
      const errorCode = params.get("error")?.trim();
      const linkedProviderId = params.get("linked")?.trim();
      if (!errorCode && !linkedProviderId) return;
      if (errorCode) {
        setActionError(federationLinkErrorMessage(errorCode));
      } else {
        setNotice("Sign-in provider linked.");
      }
      params.delete("error");
      params.delete("linked");
      const query = params.toString();
      const nextUrl = `${window.location.pathname}${query ? `?${query}` : ""}${window.location.hash}`;
      if (typeof window.history?.replaceState === "function") {
        window.history.replaceState(window.history.state, "", nextUrl);
      }
    } catch {
      // Ignore URL parsing or history failures; the notice is optional.
    }
  }, []);

  useEffect(() => {
    let active = true;
    setLoadState("loading");
    setLoadError(undefined);

    request<unknown>("/account/summary")
      .then((value) => {
        if (!active) return;
        if (!isAccountSummary(value)) throw new ApiError(200, "invalid_response");
        setSummary(value);
        setLoadState("ready");
      })
      .catch((error: unknown) => {
        if (!active) return;
        if (error instanceof ApiError && error.status === 401) {
          setSummary(undefined);
          setRecoveryCodes(undefined);
          setLoadState("unauthorized");
          return;
        }
        setLoadError(
          error instanceof ApiError
            ? friendlyMessage(
                error.code,
                "We couldn't load your account security settings. Please try again.",
              )
            : "We couldn't load your account security settings. Please try again.",
        );
        setLoadState("error");
      });

    return () => {
      active = false;
    };
  }, [reloadToken]);

  const refreshSummary = async () => {
    const value = await request<unknown>("/account/summary");
    if (!isAccountSummary(value)) throw new ApiError(200, "invalid_response");
    setSummary(value);
  };

  const runAction = async (
    id: string,
    fallback: string,
    action: () => Promise<void>,
    options?: { webauthn?: boolean },
  ): Promise<boolean> => {
    if (busy) return false;
    setBusy(id);
    setActionError(undefined);
    setNotice(undefined);

    try {
      await action();
      return true;
    } catch (error) {
      if (error instanceof ApiError) {
        if (error.status === 401) {
          setSummary(undefined);
          setRecoveryCodes(undefined);
          setLoadState("unauthorized");
          return false;
        }
        if (error.status === 403 && error.code === "step_up_required") {
          setStepUpRequired(true);
          return false;
        }
        if (error.status === 409 && error.code === "cannot_unlink_primary") {
          setActionError(error.description?.trim() || fallback);
          return false;
        }
        setActionError(friendlyMessage(error.code, fallback));
        return false;
      }
      if (options?.webauthn) {
        const message = webAuthnErrorMessage(error);
        if (message) {
          setActionError(message);
          return false;
        }
      }
      setActionError(fallback);
      return false;
    } finally {
      setBusy(null);
    }
  };

  const addPasskey = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    void runAction(
      "passkey-add",
      "Couldn't add your passkey. Please try again.",
      async () => {
        const options = await request<PublicKeyCredentialCreationOptionsJSON>(
          "/account/passkeys/options",
          { method: "POST", body: "{}" },
        );
        const response = await startRegistration({ optionsJSON: options });
        await mutate("/account/passkeys", {
          method: "POST",
          body: JSON.stringify({ response, nickname: nickname.trim() }),
        });
        setNickname("");
        await refreshSummary();
        setNotice("Passkey added.");
      },
      { webauthn: true },
    );
  };

  const removePasskey = (id: string, label: string) => {
    void runAction(
      `passkey-remove:${id}`,
      "Couldn't remove that passkey. Please try again.",
      async () => {
        await mutate(`/account/passkeys/${encodeURIComponent(id)}`, { method: "DELETE" });
        await refreshSummary();
        setNotice(`Passkey "${label}" removed.`);
      },
    );
  };

  const generateRecoveryCodes = () => {
    void runAction(
      "recovery-generate",
      "Couldn't generate recovery codes. Please try again.",
      async () => {
        const body = await request<unknown>("/account/recovery-codes", { method: "POST" });
        const rawCodes = isRecord(body) ? body.codes : undefined;
        if (!isStringArray(rawCodes)) throw new ApiError(200, "invalid_response");
        setRecoveryCodes(rawCodes);
        setCopied(false);
        setSummary((current) =>
          current ? { ...current, recoveryCodesRemaining: rawCodes.length } : current,
        );
        setNotice("New recovery codes generated.");
      },
    );
  };

  const copyRecoveryCodes = async () => {
    if (!recoveryCodes?.length || copying) return;
    setCopying(true);
    setActionError(undefined);
    setNotice(undefined);
    try {
      if (!navigator.clipboard?.writeText) throw new Error("Clipboard unavailable");
      await navigator.clipboard.writeText(recoveryCodes.join("\n"));
      setCopied(true);
      setNotice("Recovery codes copied to clipboard.");
    } catch {
      setActionError("Couldn't copy the codes. Select them and copy manually.");
    } finally {
      setCopying(false);
    }
  };

  const revokeAllSessions = () => {
    if (window.confirm("Sign out of all sessions, including this one?") === false) return;
    void (async () => {
      const succeeded = await runAction(
        "sessions-revoke-all",
        "Couldn't sign out of all sessions. Please try again.",
        async () => {
          await mutate("/account/sessions/revoke-all", { method: "POST" });
        },
      );
      if (succeeded) window.location.assign("/");
    })();
  };

  const revokeConsent = (clientId: string, name: string) => {
    void runAction(
      `consent-revoke:${clientId}`,
      "Couldn't revoke access for that application. Please try again.",
      async () => {
        await mutate(`/account/consents/${encodeURIComponent(clientId)}`, { method: "DELETE" });
        await refreshSummary();
        setNotice(`Access revoked for ${name}.`);
      },
    );
  };

  const linkProvider = (providerId: string) => {
    void runAction(
      `federation-link:${providerId}`,
      "Couldn't start linking that sign-in provider. Please try again.",
      async () => {
        const body = await request<unknown>(
          `/account/linked-identities/${encodeURIComponent(providerId)}/start`,
          { method: "POST" },
        );
        const redirectTo = isRecord(body) ? body.redirectTo : undefined;
        if (typeof redirectTo !== "string" || !isSafeRedirectUrl(redirectTo)) {
          throw new ApiError(200, "invalid_response");
        }
        window.location.assign(redirectTo);
      },
    );
  };

  const unlinkIdentity = (identityId: string, providerName: string) => {
    void runAction(
      `federation-unlink:${identityId}`,
      "Couldn't unlink that sign-in provider. Please try again.",
      async () => {
        await mutate(`/account/linked-identities/${encodeURIComponent(identityId)}`, {
          method: "DELETE",
        });
        await refreshSummary();
        setNotice(`${providerName} unlinked.`);
      },
    );
  };

  const federationProviders = summary?.federation?.providers ?? [];
  const linkedIdentities = summary?.federation?.linkedIdentities ?? [];
  const showFederation = federationProviders.length > 0 || linkedIdentities.length > 0;
  const isBusy = busy !== null;

  return (
    <main className="mx-auto flex min-h-dvh w-full max-w-3xl flex-col gap-6 px-4 py-8 sm:px-6 sm:py-12">
      <header className="flex items-start gap-3">
        <div className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-primary/10 text-primary">
          <ShieldCheck className="size-5" aria-hidden="true" />
        </div>
        <div className="flex flex-col gap-1">
          <h1 className="text-2xl font-semibold tracking-tight">Account security</h1>
          <p className="text-sm text-muted-foreground">
            Manage passkeys, recovery codes, active sessions, and connected apps.
          </p>
        </div>
      </header>

      {loadState === "loading" && (
        <Card>
          <CardContent className="flex items-center gap-3 py-2 text-sm text-muted-foreground">
            <Spinner />
            <span>Loading your account security settings…</span>
          </CardContent>
        </Card>
      )}

      {loadState === "unauthorized" && (
        <Card aria-labelledby="signin-required-heading">
          <CardHeader>
            <CardTitle>
              <h2 id="signin-required-heading" className="text-base font-medium">
                Sign in required
              </h2>
            </CardTitle>
            <CardDescription>
              Your session has ended or you aren&apos;t signed in. Sign in again to manage your
              account security.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Button asChild>
              <a href="/">
                Sign in
                <ArrowRight aria-hidden="true" />
              </a>
            </Button>
          </CardContent>
        </Card>
      )}

      {loadState === "error" && (
        <Card role="alert" aria-labelledby="load-error-heading">
          <CardHeader>
            <CardTitle>
              <h2 id="load-error-heading" className="flex items-center gap-2 text-base font-medium">
                <CircleAlert className="size-4 text-destructive" aria-hidden="true" />
                Couldn&apos;t load account security
              </h2>
            </CardTitle>
            <CardDescription>{loadError}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-2">
            <Button
              type="button"
              size="sm"
              onClick={() => {
                setLoadState("loading");
                setReloadToken((value) => value + 1);
              }}
            >
              <RefreshCw aria-hidden="true" />
              Try again
            </Button>
            <Button asChild variant="outline" size="sm">
              <a href="/">Sign in</a>
            </Button>
          </CardContent>
        </Card>
      )}

      {loadState === "ready" && summary && (
        <div className="flex flex-col gap-6">
          {stepUpRequired && (
            <div
              role="alert"
              className="flex flex-col gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-sm sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="flex items-start gap-3">
                <TriangleAlert
                  className="mt-0.5 size-5 shrink-0 text-amber-600 dark:text-amber-400"
                  aria-hidden="true"
                />
                <div className="flex flex-col gap-1">
                  <p className="font-medium">Sign in again to continue</p>
                  <p className="text-muted-foreground">
                    For your security, this change needs a recent sign-in. Nothing was changed.
                  </p>
                </div>
              </div>
              <Button asChild size="sm" className="shrink-0 self-start sm:self-auto">
                <a href="/">Sign in again</a>
              </Button>
            </div>
          )}

          {actionError && (
            <div
              role="alert"
              className="flex items-start gap-3 rounded-xl border border-destructive/30 bg-destructive/10 p-4 text-sm text-destructive"
            >
              <CircleAlert className="mt-0.5 size-5 shrink-0" aria-hidden="true" />
              <p className="break-words">{actionError}</p>
            </div>
          )}

          {notice && (
            <div
              role="status"
              className="flex items-start gap-3 rounded-xl border border-primary/30 bg-primary/10 p-4 text-sm"
            >
              <CircleCheck className="mt-0.5 size-5 shrink-0 text-primary" aria-hidden="true" />
              <p className="break-words">{notice}</p>
            </div>
          )}

          <Card>
            <CardContent className="flex items-center gap-4">
              {summary.user.picture ? (
                <img
                  src={summary.user.picture}
                  alt=""
                  className="size-12 shrink-0 rounded-full object-cover ring-1 ring-border"
                />
              ) : (
                <div
                  aria-hidden="true"
                  className="flex size-12 shrink-0 items-center justify-center rounded-full bg-muted text-base font-semibold"
                >
                  {(summary.user.name?.trim() || summary.user.email).slice(0, 1).toUpperCase() ||
                    "?"}
                </div>
              )}
              <div className="min-w-0 flex-1">
                <p className="truncate text-base font-semibold">
                  {summary.user.name?.trim() || "Your account"}
                </p>
                <p className="truncate text-sm text-muted-foreground">{summary.user.email}</p>
              </div>
            </CardContent>
          </Card>

          {!summary.enabled.passkeys &&
          !summary.enabled.recoveryCodes &&
          summary.sessions.length === 0 &&
          summary.consents.length === 0 &&
          !showFederation ? (
            <Card>
              <CardContent className="flex items-start gap-3">
                <ShieldCheck className="mt-0.5 size-5 shrink-0 text-primary" aria-hidden="true" />
                <div className="flex flex-col gap-1">
                  <p className="font-medium">No additional security options are enabled</p>
                  <p className="text-sm text-muted-foreground">
                    Passkeys, recovery codes, active sessions, and connected applications will
                    appear here when they become available for your account.
                  </p>
                </div>
              </CardContent>
            </Card>
          ) : (
            <>
              {summary.enabled.passkeys && (
                <Card aria-labelledby="passkeys-heading">
                  <CardHeader>
                    <CardHeading id="passkeys-heading" icon={<KeyRound className="size-4" />}>
                      Passkeys
                    </CardHeading>
                    <CardDescription>
                      Sign in with your device instead of a password. Passkeys are bound to your
                      account and can&apos;t be phished.
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="flex flex-col gap-4">
                    {summary.passkeys.length > 0 ? (
                      <ul
                        aria-label="Active passkeys"
                        className="divide-y divide-border rounded-xl border border-border"
                      >
                        {summary.passkeys.map((passkey) => {
                          const label = passkey.nickname?.trim() || "Passkey";
                          const removing = busy === `passkey-remove:${passkey.id}`;
                          const deviceLabel = deviceTypeLabel(passkey.deviceType);
                          return (
                            <li
                              key={passkey.id}
                              className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between"
                            >
                              <div className="min-w-0">
                                <div className="flex flex-wrap items-center gap-2">
                                  <p className="break-words font-medium">{label}</p>
                                  {deviceLabel && (
                                    <Badge variant="outline">{deviceLabel}</Badge>
                                  )}
                                  {passkey.backedUp && (
                                    <Badge variant="secondary">Backed up</Badge>
                                  )}
                                </div>
                                <dl className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
                                  <div className="flex gap-1">
                                    <dt>Added</dt>
                                    <dd>
                                      <time dateTime={passkey.createdAt}>
                                        {formatDateTime(passkey.createdAt)}
                                      </time>
                                    </dd>
                                  </div>
                                  <div className="flex gap-1">
                                    <dt>Last used</dt>
                                    <dd>
                                      {passkey.lastUsedAt ? (
                                        <time dateTime={passkey.lastUsedAt}>
                                          {formatDateTime(passkey.lastUsedAt)}
                                        </time>
                                      ) : (
                                        "Never"
                                      )}
                                    </dd>
                                  </div>
                                </dl>
                              </div>
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                className="self-start text-destructive hover:text-destructive"
                                disabled={isBusy}
                                aria-label={`Remove passkey ${label}`}
                                onClick={() => removePasskey(passkey.id, label)}
                              >
                                {removing ? (
                                  <Spinner />
                                ) : (
                                  <Trash2 aria-hidden="true" />
                                )}
                                Remove
                              </Button>
                            </li>
                          );
                        })}
                      </ul>
                    ) : (
                      <p className="text-sm text-muted-foreground">
                        No passkeys yet. Add one to sign in without a password.
                      </p>
                    )}

                    <form
                      className="flex flex-col gap-2 sm:flex-row sm:items-end"
                      onSubmit={addPasskey}
                    >
                      <div className="flex flex-1 flex-col gap-2">
                        <Label htmlFor="passkey-nickname">Nickname (optional)</Label>
                        <Input
                          id="passkey-nickname"
                          name="nickname"
                          value={nickname}
                          onChange={(event) => setNickname(event.target.value)}
                          maxLength={80}
                          placeholder="e.g. Work laptop"
                          autoComplete="off"
                          disabled={isBusy}
                        />
                      </div>
                      <Button type="submit" disabled={isBusy} aria-label="Add passkey">
                        {busy === "passkey-add" ? (
                          <Spinner />
                        ) : (
                          <Plus aria-hidden="true" />
                        )}
                        Add passkey
                      </Button>
                    </form>
                  </CardContent>
                </Card>
              )}

              {summary.enabled.recoveryCodes && (
                <Card aria-labelledby="recovery-heading">
                  <CardHeader>
                    <CardHeading id="recovery-heading" icon={<LifeBuoy className="size-4" />}>
                      Recovery codes
                    </CardHeading>
                    <CardDescription>
                      Use a recovery code to sign in if you lose access to your usual sign-in
                      method.
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="flex flex-col gap-4">
                    <p className="text-sm">
                      <span className="font-semibold">{summary.recoveryCodesRemaining}</span>{" "}
                      {summary.recoveryCodesRemaining === 1
                        ? "unused recovery code remaining."
                        : "unused recovery codes remaining."}
                    </p>
                    <div className="flex flex-col gap-2">
                      <Button
                        type="button"
                        variant={summary.recoveryCodesRemaining > 0 ? "outline" : "default"}
                        className="self-start"
                        disabled={isBusy}
                        aria-label="Generate new recovery codes"
                        onClick={generateRecoveryCodes}
                      >
                        {busy === "recovery-generate" ? (
                          <Spinner />
                        ) : (
                          <RefreshCw aria-hidden="true" />
                        )}
                        Generate new recovery codes
                      </Button>
                      {summary.recoveryCodesRemaining > 0 && (
                        <p className="text-xs text-muted-foreground">
                          Generating new codes replaces any existing unused codes.
                        </p>
                      )}
                    </div>

                    {recoveryCodes && recoveryCodes.length > 0 && (
                      <div className="flex flex-col gap-3 rounded-xl border border-border bg-muted/40 p-4">
                        <div role="alert" className="flex items-start gap-2 text-sm">
                          <TriangleAlert
                            className="mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400"
                            aria-hidden="true"
                          />
                          <p>
                            <span className="font-medium">
                              These codes are shown only once.
                            </span>{" "}
                            Save them somewhere safe before leaving this page.
                          </p>
                        </div>
                        <ul
                          aria-label="New recovery codes"
                          className="grid grid-cols-1 gap-x-6 gap-y-1 font-mono text-sm sm:grid-cols-2"
                        >
                          {recoveryCodes.map((code, index) => (
                            <li
                              key={`${index}-${code}`}
                              className="select-all break-all rounded bg-background px-2 py-1 ring-1 ring-border"
                            >
                              {code}
                            </li>
                          ))}
                        </ul>
                        <div className="flex flex-wrap items-center gap-3">
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            disabled={copying}
                            onClick={() => void copyRecoveryCodes()}
                          >
                            {copying ? (
                              <Spinner />
                            ) : copied ? (
                              <Check aria-hidden="true" />
                            ) : (
                              <Copy aria-hidden="true" />
                            )}
                            Copy codes
                          </Button>
                          {copied && (
                            <span role="status" className="text-xs text-muted-foreground">
                              Copied to clipboard
                            </span>
                          )}
                        </div>
                      </div>
                    )}
                  </CardContent>
                </Card>
              )}

              <Card aria-labelledby="sessions-heading">
                <CardHeader>
                  <CardHeading id="sessions-heading" icon={<Monitor className="size-4" />}>
                    Sessions
                  </CardHeading>
                  <CardDescription>
                    Browsers and devices currently signed in to your account.
                  </CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-4">
                  {summary.sessions.length > 0 ? (
                    <>
                      <ul
                        aria-label="Active sessions"
                        className="divide-y divide-border rounded-xl border border-border"
                      >
                        {summary.sessions.map((session, index) => (
                          <li key={`${session.createdAt}-${index}`} className="flex flex-col gap-2 p-4">
                            <div className="flex flex-wrap items-center gap-2">
                              <p className="font-medium">
                                {session.current ? "This session" : "Session"}
                              </p>
                              {session.current && <Badge variant="secondary">Current</Badge>}
                              {session.authMethods.map((method) => (
                                <Badge key={method} variant="outline">
                                  {authMethodLabel(method)}
                                </Badge>
                              ))}
                            </div>
                            <dl className="grid grid-cols-1 gap-x-4 gap-y-1 text-xs text-muted-foreground sm:grid-cols-2">
                              <div className="flex gap-1">
                                <dt>Created</dt>
                                <dd>
                                  <time dateTime={session.createdAt}>
                                    {formatDateTime(session.createdAt)}
                                  </time>
                                </dd>
                              </div>
                              <div className="flex gap-1">
                                <dt>Authenticated</dt>
                                <dd>
                                  <time dateTime={session.authenticatedAt}>
                                    {formatDateTime(session.authenticatedAt)}
                                  </time>
                                </dd>
                              </div>
                              <div className="flex gap-1">
                                <dt>Last seen</dt>
                                <dd>
                                  <time dateTime={session.lastSeenAt}>
                                    {formatDateTime(session.lastSeenAt)}
                                  </time>
                                </dd>
                              </div>
                              <div className="flex gap-1">
                                <dt>Expires</dt>
                                <dd>
                                  <time dateTime={session.expiresAt}>
                                    {formatDateTime(session.expiresAt)}
                                  </time>
                                </dd>
                              </div>
                            </dl>
                          </li>
                        ))}
                      </ul>
                      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                        <p className="text-xs text-muted-foreground">
                          Signing out ends every session on every device, including this one.
                        </p>
                        <Button
                          type="button"
                          variant="destructive"
                          size="sm"
                          className="shrink-0 self-start sm:self-auto"
                          disabled={isBusy}
                          aria-label="Sign out of all sessions"
                          onClick={revokeAllSessions}
                        >
                          {busy === "sessions-revoke-all" ? (
                            <Spinner />
                          ) : (
                            <LogOut aria-hidden="true" />
                          )}
                          Sign out of all sessions
                        </Button>
                      </div>
                    </>
                  ) : (
                    <p className="text-sm text-muted-foreground">No active sessions.</p>
                  )}
                </CardContent>
              </Card>

              <Card aria-labelledby="consents-heading">
                <CardHeader>
                  <CardHeading id="consents-heading" icon={<AppWindow className="size-4" />}>
                    Connected applications
                  </CardHeading>
                  <CardDescription>
                    Applications you&apos;ve allowed to access parts of your account.
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  {summary.consents.length > 0 ? (
                    <ul
                      aria-label="Connected applications"
                      className="divide-y divide-border rounded-xl border border-border"
                    >
                      {summary.consents.map((consent) => {
                        const name = consent.name?.trim() || consent.clientId;
                        const revoking = busy === `consent-revoke:${consent.clientId}`;
                        return (
                          <li
                            key={consent.clientId}
                            className="flex flex-col gap-3 p-4 sm:flex-row sm:items-start sm:justify-between"
                          >
                            <div className="min-w-0 flex-1">
                              <p className="break-words font-medium">{name}</p>
                              <p className="text-xs text-muted-foreground">
                                Client ID:{" "}
                                <span className="break-all font-mono">{consent.clientId}</span>
                              </p>
                              {consent.scopes.length > 0 && (
                                <div className="mt-2 flex flex-wrap items-center gap-1.5">
                                  <span className="text-xs text-muted-foreground">Scopes:</span>
                                  {consent.scopes.map((scope) => (
                                    <Badge
                                      key={scope}
                                      variant="outline"
                                      className="font-mono font-normal"
                                    >
                                      {scope}
                                    </Badge>
                                  ))}
                                </div>
                              )}
                              {consent.resources.length > 0 && (
                                <div className="mt-2 flex flex-wrap items-center gap-1.5">
                                  <span className="text-xs text-muted-foreground">Resources:</span>
                                  {consent.resources.map((resource) => (
                                    <Badge
                                      key={resource}
                                      variant="secondary"
                                      className="whitespace-normal break-all font-mono font-normal"
                                    >
                                      {resource}
                                    </Badge>
                                  ))}
                                </div>
                              )}
                              <p className="mt-2 text-xs text-muted-foreground">
                                Updated{" "}
                                <time dateTime={consent.updatedAt}>
                                  {formatDateTime(consent.updatedAt)}
                                </time>
                              </p>
                            </div>
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              className="shrink-0 self-start text-destructive hover:text-destructive"
                              disabled={isBusy}
                              aria-label={`Revoke access for ${name}`}
                              onClick={() => revokeConsent(consent.clientId, name)}
                            >
                              {revoking ? (
                                <Spinner />
                              ) : (
                                <Trash2 aria-hidden="true" />
                              )}
                              Revoke access
                            </Button>
                          </li>
                        );
                      })}
                    </ul>
                  ) : (
                    <p className="text-sm text-muted-foreground">
                      No applications have access to your account.
                    </p>
                  )}
                </CardContent>
              </Card>

              {showFederation && (
                <Card aria-labelledby="federation-heading">
                  <CardHeader>
                    <CardHeading id="federation-heading" icon={<Link2 className="size-4" />}>
                      Linked sign-in providers
                    </CardHeading>
                    <CardDescription>
                      Link an existing sign-in provider to your account or unlink providers you no
                      longer use.
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="flex flex-col gap-4">
                    {federationProviders.length > 0 && (
                      <div className="flex flex-col gap-2">
                        <h3 className="text-sm font-medium">Available providers</h3>
                        <ul
                          aria-label="Available sign-in providers"
                          className="divide-y divide-border rounded-xl border border-border"
                        >
                          {federationProviders.map((provider) => {
                            const linking = busy === `federation-link:${provider.id}`;
                            return (
                              <li
                                key={provider.id}
                                className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between"
                              >
                                <p className="break-words font-medium">{provider.name}</p>
                                {provider.linked ? (
                                  <Badge variant="secondary" className="self-start sm:self-auto">
                                    Linked
                                  </Badge>
                                ) : (
                                  <Button
                                    type="button"
                                    variant="outline"
                                    size="sm"
                                    className="self-start sm:self-auto"
                                    disabled={isBusy}
                                    aria-label={`Link ${provider.name}`}
                                    onClick={() => linkProvider(provider.id)}
                                  >
                                    {linking ? (
                                      <Spinner />
                                    ) : (
                                      <Plus aria-hidden="true" />
                                    )}
                                    Link {provider.name}
                                  </Button>
                                )}
                              </li>
                            );
                          })}
                        </ul>
                      </div>
                    )}

                    {linkedIdentities.length > 0 ? (
                      <div className="flex flex-col gap-2">
                        <h3 className="text-sm font-medium">Linked identities</h3>
                        <ul
                          aria-label="Linked identities"
                          className="divide-y divide-border rounded-xl border border-border"
                        >
                          {linkedIdentities.map((identity) => {
                            const providerName =
                              federationProviders.find(
                                (provider) => provider.id === identity.providerId,
                              )?.name ?? identity.providerId;
                            const unlinking = busy === `federation-unlink:${identity.id}`;
                            return (
                              <li
                                key={identity.id}
                                className="flex flex-col gap-3 p-4 sm:flex-row sm:items-start sm:justify-between"
                              >
                                <div className="min-w-0 flex-1">
                                  <p className="break-words font-medium">{providerName}</p>
                                  <p className="break-all text-sm text-muted-foreground">
                                    {identity.email}
                                  </p>
                                  <p className="mt-1 text-xs text-muted-foreground">
                                    Linked{" "}
                                    <time dateTime={identity.createdAt}>
                                      {formatDateTime(identity.createdAt)}
                                    </time>
                                    {" · "}
                                    Last used{" "}
                                    {identity.lastUsedAt ? (
                                      <time dateTime={identity.lastUsedAt}>
                                        {formatDateTime(identity.lastUsedAt)}
                                      </time>
                                    ) : (
                                      "Never"
                                    )}
                                  </p>
                                </div>
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="sm"
                                  className="shrink-0 self-start text-destructive hover:text-destructive"
                                  disabled={isBusy}
                                  aria-label={`Unlink ${providerName}`}
                                  onClick={() => unlinkIdentity(identity.id, providerName)}
                                >
                                  {unlinking ? <Spinner /> : <Trash2 aria-hidden="true" />}
                                  Unlink
                                </Button>
                              </li>
                            );
                          })}
                        </ul>
                      </div>
                    ) : (
                      <p className="text-sm text-muted-foreground">No linked identities.</p>
                    )}
                  </CardContent>
                </Card>
              )}
            </>
          )}
        </div>
      )}
    </main>
  );
}

export default AccountCenter;
