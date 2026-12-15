import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AuthProvider, useAuth } from "./auth";
import type { AuthStatus } from "@/lib/api";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function Probe() {
  const { phase, username, error, login, setup, logout } = useAuth();
  return (
    <div>
      <span data-testid="phase">{phase}</span>
      <span data-testid="user">{username ?? "-"}</span>
      <span data-testid="error">{error ?? "-"}</span>
      <button onClick={() => void login("pw")}>login</button>
      <button onClick={() => void setup("pw")}>setup</button>
      <button onClick={() => void logout()}>logout</button>
    </div>
  );
}

function status(overrides: Partial<AuthStatus> = {}): AuthStatus {
  return {
    initialized: true,
    locked: false,
    authenticated: false,
    csrf_token: null,
    username: null,
    key_version: 1,
    format_version: 1,
    ...overrides,
  };
}

describe("AuthProvider", () => {
  it("maps an uninitialized server to the setup phase", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse(status({ initialized: false }))),
    );
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    );
    await waitFor(() => expect(screen.getByTestId("phase")).toHaveTextContent("setup"));
    vi.unstubAllGlobals();
  });

  it("maps a locked server to the locked phase", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse(status({ locked: true }))),
    );
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    );
    await waitFor(() => expect(screen.getByTestId("phase")).toHaveTextContent("locked"));
    vi.unstubAllGlobals();
  });

  it("maps a signed-out server to unauthenticated", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse(status())),
    );
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    );
    await waitFor(() =>
      expect(screen.getByTestId("phase")).toHaveTextContent("unauthenticated"),
    );
    vi.unstubAllGlobals();
  });

  it("maps an authenticated server to ready and exposes the username", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse(
          status({ authenticated: true, username: "admin", csrf_token: "tok" }),
        ),
      ),
    );
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    );
    await waitFor(() => expect(screen.getByTestId("phase")).toHaveTextContent("ready"));
    expect(screen.getByTestId("user")).toHaveTextContent("admin");
    vi.unstubAllGlobals();
  });

  it("surfaces an unreachable server as an error phase", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("network down");
      }),
    );
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    );
    await waitFor(() => expect(screen.getByTestId("phase")).toHaveTextContent("error"));
    expect(screen.getByTestId("error")).toHaveTextContent("Cannot reach the amo-vault server.");
    vi.unstubAllGlobals();
  });

  it("moves to ready after a successful login", async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url === "/api/auth/status") return jsonResponse(status());
      if (url === "/api/auth/login") {
        return jsonResponse({
          initialized: true,
          authenticated: true,
          username: "admin",
          csrf_token: "fresh-token",
          key_version: 1,
        });
      }
      return jsonResponse({});
    });
    vi.stubGlobal("fetch", fetchMock);
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    );
    await waitFor(() =>
      expect(screen.getByTestId("phase")).toHaveTextContent("unauthenticated"),
    );
    await userEvent.click(screen.getByRole("button", { name: "login" }));
    await waitFor(() => expect(screen.getByTestId("phase")).toHaveTextContent("ready"));
    expect(screen.getByTestId("user")).toHaveTextContent("admin");
    vi.unstubAllGlobals();
  });

  it("returns the recovery key from setup exactly once", async () => {
    let resolvePhase: (value: string) => void = () => {};
    const recoveryPromise = new Promise<string>((resolve) => {
      resolvePhase = resolve;
    });

    function SetupProbe() {
      const { setup } = useAuth();
      return (
        <button
          onClick={async () => {
            const key = await setup("pw");
            resolvePhase(key);
          }}
        >
          do-setup
        </button>
      );
    }

    const fetchMock = vi.fn(async (url: string) => {
      if (url === "/api/auth/status") return jsonResponse(status({ initialized: false }));
      if (url === "/api/auth/setup") {
        return jsonResponse({
          initialized: true,
          authenticated: true,
          username: "admin",
          csrf_token: "tok",
          key_version: 1,
          recovery_key: "AMOV1-TEST-KEY",
        });
      }
      return jsonResponse({});
    });
    vi.stubGlobal("fetch", fetchMock);
    render(
      <AuthProvider>
        <SetupProbe />
      </AuthProvider>,
    );
    await userEvent.click(screen.getByRole("button", { name: "do-setup" }));
    await expect(recoveryPromise).resolves.toBe("AMOV1-TEST-KEY");
    vi.unstubAllGlobals();
  });

  it("re-reads status after logout and clears the session", async () => {
    let authed = true;
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/api/auth/status") {
        return jsonResponse(
          authed
            ? status({ authenticated: true, username: "admin", csrf_token: "tok" })
            : status(),
        );
      }
      if (url === "/api/auth/logout") {
        authed = false;
        expect((init?.headers as Record<string, string>)["x-csrf-token"]).toBe("tok");
        return jsonResponse({ message: "Signed out." });
      }
      return jsonResponse({});
    });
    vi.stubGlobal("fetch", fetchMock);
    render(
      <AuthProvider>
        <Probe />
      </AuthProvider>,
    );
    await waitFor(() => expect(screen.getByTestId("phase")).toHaveTextContent("ready"));
    await userEvent.click(screen.getByRole("button", { name: "logout" }));
    await waitFor(() =>
      expect(screen.getByTestId("phase")).toHaveTextContent("unauthenticated"),
    );
    vi.unstubAllGlobals();
  });
});
