/**
 * Session/auth state for the whole SPA.
 *
 * The server is the source of truth: `refresh()` re-reads `/api/auth/status`
 * on mount, on `amo:unauthorized`, and after every auth action. The CSRF token
 * returned here is attached to every unsafe request by the API client.
 */
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { ApiError, auth, setCsrfToken, type AuthStatus } from "@/lib/api";

export type AuthPhase =
  | "loading"
  | "setup"
  | "locked"
  | "unauthenticated"
  | "ready"
  | "error";

interface AuthContextValue {
  phase: AuthPhase;
  status: AuthStatus | null;
  username: string | null;
  error: string | null;
  login: (password: string) => Promise<void>;
  setup: (password: string) => Promise<string>;
  logout: () => Promise<void>;
  lock: () => Promise<void>;
  refresh: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function phaseFor(status: AuthStatus): AuthPhase {
  if (!status.initialized) return "setup";
  if (status.locked) return "locked";
  if (!status.authenticated) return "unauthenticated";
  return "ready";
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus | null>(null);
  const [phase, setPhase] = useState<AuthPhase>("loading");
  const [error, setError] = useState<string | null>(null);
  const mounted = useRef(true);

  const apply = useCallback((next: AuthStatus) => {
    setStatus(next);
    setCsrfToken(next.csrf_token);
    setPhase(phaseFor(next));
  }, []);

  const refresh = useCallback(async () => {
    try {
      const next = await auth.status();
      if (!mounted.current) return;
      setError(null);
      apply(next);
    } catch (e) {
      if (!mounted.current) return;
      const message =
        e instanceof ApiError ? e.message : "Cannot reach the amo-vault server.";
      setError(message);
      setPhase("error");
    }
  }, [apply]);

  useEffect(() => {
    mounted.current = true;
    void refresh();
    return () => {
      mounted.current = false;
    };
  }, [refresh]);

  useEffect(() => {
    const onUnauthorized = () => {
      setCsrfToken(null);
      void refresh();
    };
    window.addEventListener("amo:unauthorized", onUnauthorized);
    return () => window.removeEventListener("amo:unauthorized", onUnauthorized);
  }, [refresh]);

  const login = useCallback(
    async (password: string) => {
      const session = await auth.login(password);
      setError(null);
      apply({
        initialized: true,
        locked: false,
        authenticated: true,
        csrf_token: session.csrf_token,
        username: session.username,
        key_version: session.key_version,
        format_version: status?.format_version ?? 1,
      });
    },
    [apply, status?.format_version],
  );

  const setup = useCallback(
    async (password: string) => {
      const created = await auth.setup(password);
      setError(null);
      apply({
        initialized: true,
        locked: false,
        authenticated: true,
        csrf_token: created.csrf_token,
        username: created.username,
        key_version: created.key_version,
        format_version: status?.format_version ?? 1,
      });
      return created.recovery_key;
    },
    [apply, status?.format_version],
  );

  const logout = useCallback(async () => {
    try {
      await auth.logout();
    } finally {
      setCsrfToken(null);
      await refresh();
    }
  }, [refresh]);

  const lock = useCallback(async () => {
    try {
      await auth.lock();
    } finally {
      setCsrfToken(null);
      await refresh();
    }
  }, [refresh]);

  const value = useMemo<AuthContextValue>(
    () => ({
      phase,
      status,
      username: status?.username ?? null,
      error,
      login,
      setup,
      logout,
      lock,
      refresh,
    }),
    [phase, status, error, login, setup, logout, lock, refresh],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
