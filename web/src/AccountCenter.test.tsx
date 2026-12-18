// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { startRegistration } from "@simplewebauthn/browser";
import { AccountCenter } from "./AccountCenter";

vi.mock("@simplewebauthn/browser", () => ({
  startRegistration: vi.fn(),
  startAuthentication: vi.fn(),
}));

function jsonResponse(body: unknown, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  } as Response;
}

function baseSummary() {
  return {
    user: {
      id: "user-1",
      name: "Example Person",
      email: "person@example.test",
      picture: null,
    },
    enabled: { passkeys: true, recoveryCodes: true, stepUp: true },
    passkeys: [],
    recoveryCodesRemaining: 0,
    sessions: [
      {
        createdAt: "2026-01-01T10:00:00.000Z",
        authenticatedAt: "2026-01-01T10:00:00.000Z",
        lastSeenAt: "2026-01-01T10:05:00.000Z",
        expiresAt: "2026-01-02T10:00:00.000Z",
        authMethods: ["microsoft"],
        current: true,
      },
    ],
    consents: [
      {
        clientId: "example-client",
        name: "Example App",
        scopes: ["openid", "email"],
        resources: ["https://api.example.test"],
        updatedAt: "2026-01-01T10:00:00.000Z",
      },
    ],
  };
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  window.history.replaceState(null, "", "/");
});

it("shows the sign-in required state when the summary returns 401", async () => {
  const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ error: "unauthorized" }, 401));
  vi.stubGlobal("fetch", fetchMock);

  render(<AccountCenter />);

  expect(await screen.findByText("Sign in required")).toBeInTheDocument();
  const link = screen.getByRole("link", { name: "Sign in" });
  expect(link).toHaveAttribute("href", "/");
  expect(fetchMock).toHaveBeenCalledWith("/account/summary", {
    credentials: "same-origin",
    headers: { Accept: "application/json" },
  });
});

it("adds a passkey with a nickname and refreshes the summary", async () => {
  const summary = baseSummary();
  const updated = {
    ...summary,
    passkeys: [
      {
        id: "pk-1",
        nickname: "Work laptop",
        createdAt: "2026-01-01T11:00:00.000Z",
        lastUsedAt: null,
        deviceType: "singleDevice",
        backedUp: false,
      },
    ],
  };
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(jsonResponse(summary))
    .mockResolvedValueOnce(jsonResponse({ challenge: "test-challenge" }))
    .mockResolvedValueOnce(jsonResponse({ ok: true }))
    .mockResolvedValueOnce(jsonResponse(updated));
  vi.stubGlobal("fetch", fetchMock);
  vi.mocked(startRegistration).mockResolvedValue({ id: "credential-1" } as never);

  render(<AccountCenter />);

  await screen.findByRole("heading", { name: "Passkeys" });
  fireEvent.change(screen.getByLabelText("Nickname (optional)"), {
    target: { value: " Work laptop " },
  });
  fireEvent.click(screen.getByRole("button", { name: "Add passkey" }));

  expect(await screen.findByText("Work laptop")).toBeInTheDocument();
  expect(fetchMock.mock.calls[1]).toEqual([
    "/account/passkeys/options",
    {
      method: "POST",
      credentials: "same-origin",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: "{}",
    },
  ]);
  expect(startRegistration).toHaveBeenCalledWith({
    optionsJSON: { challenge: "test-challenge" },
  });
  expect(fetchMock.mock.calls[2]).toEqual([
    "/account/passkeys",
    {
      method: "POST",
      credentials: "same-origin",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({ response: { id: "credential-1" }, nickname: "Work laptop" }),
    },
  ]);
  expect(fetchMock.mock.calls[3][0]).toBe("/account/summary");
  expect(screen.getByText("Passkey added.")).toBeInTheDocument();
  expect(screen.getByText("Never")).toBeInTheDocument();
});

it("removes a passkey and shows step-up required guidance on 403", async () => {
  const summary = {
    ...baseSummary(),
    enabled: { passkeys: true, recoveryCodes: false, stepUp: true },
    passkeys: [
      {
        id: "pk-1",
        nickname: "Laptop",
        createdAt: "2026-01-01T11:00:00.000Z",
        lastUsedAt: null,
        deviceType: "singleDevice",
        backedUp: false,
      },
    ],
  };
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(jsonResponse(summary))
    .mockResolvedValueOnce(jsonResponse({ error: "step_up_required" }, 403));
  vi.stubGlobal("fetch", fetchMock);

  render(<AccountCenter />);

  fireEvent.click(await screen.findByRole("button", { name: "Remove passkey Laptop" }));

  expect(await screen.findByText("Sign in again to continue")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Sign in again" })).toHaveAttribute("href", "/");
  expect(fetchMock.mock.calls[1]).toEqual([
    "/account/passkeys/pk-1",
    {
      method: "DELETE",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    },
  ]);
});

it("displays generated recovery codes once with a warning", async () => {
  const summary = {
    ...baseSummary(),
    enabled: { passkeys: false, recoveryCodes: true, stepUp: false },
  };
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(jsonResponse(summary))
    .mockResolvedValueOnce(jsonResponse({ codes: ["ABCD-1234", "EFGH-5678"] }));
  vi.stubGlobal("fetch", fetchMock);

  render(<AccountCenter />);

  await screen.findByRole("heading", { name: "Recovery codes" });
  fireEvent.click(screen.getByRole("button", { name: "Generate new recovery codes" }));

  expect(await screen.findByText("ABCD-1234")).toBeInTheDocument();
  expect(screen.getByText("EFGH-5678")).toBeInTheDocument();
  expect(screen.getByText(/shown only once/i)).toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "Passkeys" })).not.toBeInTheDocument();
  expect(fetchMock.mock.calls[1]).toEqual([
    "/account/recovery-codes",
    {
      method: "POST",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    },
  ]);
});

it("revokes a consent and refreshes the summary", async () => {
  const summary = baseSummary();
  const updated = { ...summary, consents: [] };
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(jsonResponse(summary))
    .mockResolvedValueOnce(jsonResponse({ ok: true }))
    .mockResolvedValueOnce(jsonResponse(updated));
  vi.stubGlobal("fetch", fetchMock);

  render(<AccountCenter />);

  fireEvent.click(await screen.findByRole("button", { name: "Revoke access for Example App" }));

  await waitFor(() =>
    expect(fetchMock.mock.calls[1]).toEqual([
      "/account/consents/example-client",
      {
        method: "DELETE",
        credentials: "same-origin",
        headers: { Accept: "application/json" },
      },
    ]),
  );
  expect(fetchMock.mock.calls[2][0]).toBe("/account/summary");
  expect(await screen.findByText("No applications have access to your account.")).toBeInTheDocument();
});

it("confirms sign out of all sessions and redirects to the sign-in page", async () => {
  const summary = baseSummary();
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(jsonResponse(summary))
    .mockResolvedValueOnce(jsonResponse({ ok: true }));
  vi.stubGlobal("fetch", fetchMock);
  const confirmMock = vi.spyOn(window, "confirm").mockReturnValue(true);
  const originalLocation = window.location;
  const assignMock = vi.fn();
  Object.defineProperty(window, "location", {
    configurable: true,
    value: { assign: assignMock },
  });

  try {
    render(<AccountCenter />);

    fireEvent.click(await screen.findByRole("button", { name: "Sign out of all sessions" }));

    await waitFor(() =>
      expect(fetchMock.mock.calls[1]).toEqual([
        "/account/sessions/revoke-all",
        {
          method: "POST",
          credentials: "same-origin",
          headers: { Accept: "application/json" },
        },
      ]),
    );
    expect(confirmMock).toHaveBeenCalledWith("Sign out of all sessions, including this one?");
    await waitFor(() => expect(assignMock).toHaveBeenCalledWith("/"));
  } finally {
    Object.defineProperty(window, "location", { configurable: true, value: originalLocation });
  }
});

it("shows the profile and a helpful message when no security features are enabled", async () => {
  const summary = {
    ...baseSummary(),
    enabled: { passkeys: false, recoveryCodes: false, stepUp: false },
    sessions: [],
    consents: [],
  };
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(summary)));

  render(<AccountCenter />);

  expect(await screen.findByText("Example Person")).toBeInTheDocument();
  expect(screen.getByText("person@example.test")).toBeInTheDocument();
  expect(screen.getByText("No additional security options are enabled")).toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "Sessions" })).not.toBeInTheDocument();
});

it("starts linking a provider and redirects to the returned authorization URL", async () => {
  const summary = {
    ...baseSummary(),
    federation: {
      linkedIdentities: [],
      providers: [{ id: "okta", name: "Okta", linked: false }],
    },
  };
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(jsonResponse(summary))
    .mockResolvedValueOnce(
      jsonResponse({ redirectTo: "https://idp.example.test/authorize?state=abc" }),
    );
  vi.stubGlobal("fetch", fetchMock);
  const originalLocation = window.location;
  const assignMock = vi.fn();
  Object.defineProperty(window, "location", {
    configurable: true,
    value: { assign: assignMock, search: "", pathname: "/", hash: "" },
  });

  try {
    render(<AccountCenter />);

    fireEvent.click(await screen.findByRole("button", { name: "Link Okta" }));

    await waitFor(() =>
      expect(fetchMock.mock.calls[1]).toEqual([
        "/account/linked-identities/okta/start",
        {
          method: "POST",
          credentials: "same-origin",
          headers: { Accept: "application/json" },
        },
      ]),
    );
    await waitFor(() =>
      expect(assignMock).toHaveBeenCalledWith("https://idp.example.test/authorize?state=abc"),
    );
  } finally {
    Object.defineProperty(window, "location", { configurable: true, value: originalLocation });
  }
});

it("unlinks a linked identity and refreshes the summary", async () => {
  const summary = {
    ...baseSummary(),
    federation: {
      providers: [{ id: "okta", name: "Okta", linked: true }],
      linkedIdentities: [
        {
          id: "identity-1",
          providerId: "okta",
          email: "alice@example.test",
          createdAt: "2026-01-01T10:00:00.000Z",
          lastUsedAt: null,
        },
      ],
    },
  };
  const updated = {
    ...summary,
    federation: {
      providers: [{ id: "okta", name: "Okta", linked: false }],
      linkedIdentities: [],
    },
  };
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(jsonResponse(summary))
    .mockResolvedValueOnce(jsonResponse({ ok: true }))
    .mockResolvedValueOnce(jsonResponse(updated));
  vi.stubGlobal("fetch", fetchMock);

  render(<AccountCenter />);

  expect(await screen.findByText("alice@example.test")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Unlink Okta" }));

  await waitFor(() =>
    expect(fetchMock.mock.calls[1]).toEqual([
      "/account/linked-identities/identity-1",
      {
        method: "DELETE",
        credentials: "same-origin",
        headers: { Accept: "application/json" },
      },
    ]),
  );
  expect(fetchMock.mock.calls[2][0]).toBe("/account/summary");
  expect(await screen.findByText("No linked identities.")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Link Okta" })).toBeInTheDocument();
  expect(screen.getByText("Okta unlinked.")).toBeInTheDocument();
});

it("shows a one-time linked notice and preserves the primary-unlink error description", async () => {
  window.history.replaceState(null, "", "/account?linked=okta&tab=security");
  const summary = {
    ...baseSummary(),
    federation: {
      providers: [{ id: "okta", name: "Okta", linked: true }],
      linkedIdentities: [
        {
          id: "identity-primary",
          providerId: "okta",
          email: "primary@example.test",
          createdAt: "2026-01-01T10:00:00.000Z",
          lastUsedAt: null,
        },
      ],
    },
  };
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(jsonResponse(summary))
    .mockResolvedValueOnce(
      jsonResponse(
        {
          error: "cannot_unlink_primary",
          error_description: "This federated provider is your primary sign-in method",
        },
        409,
      ),
    );
  vi.stubGlobal("fetch", fetchMock);

  render(<AccountCenter />);

  expect(await screen.findByText("Sign-in provider linked.")).toBeInTheDocument();
  await waitFor(() => expect(window.location.search).toBe("?tab=security"));
  expect(window.location.pathname).toBe("/account");

  fireEvent.click(screen.getByRole("button", { name: "Unlink Okta" }));

  await waitFor(() =>
    expect(fetchMock.mock.calls[1]).toEqual([
      "/account/linked-identities/identity-primary",
      {
        method: "DELETE",
        credentials: "same-origin",
        headers: { Accept: "application/json" },
      },
    ]),
  );
  expect(
    await screen.findByText("This federated provider is your primary sign-in method"),
  ).toBeInTheDocument();
  expect(screen.queryByText("Sign-in provider linked.")).not.toBeInTheDocument();
});
