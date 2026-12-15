import { useState } from "react";
import { KeyRound, Loader2, ShieldCheck, Sparkles } from "lucide-react";
import { Button, Card, CopyButton, Field, Input } from "@/components/ui";
import { InfoBanner } from "@/components/layout";
import { useAuth } from "@/lib/auth";
import { ApiError } from "@/lib/api";

const MIN_PASSWORD = 12;

export function AuthScreen({ mode }: { mode: "setup" | "locked" | "unauthenticated" }) {
  const { login, setup, error: connectionError } = useAuth();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [recoveryKey, setRecoveryKey] = useState<string | null>(null);
  const [acknowledged, setAcknowledged] = useState(false);

  const isSetup = mode === "setup";
  const locked = mode === "locked";

  async function onSubmit(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    if (password.length < MIN_PASSWORD) {
      setError(`Use at least ${MIN_PASSWORD} characters.`);
      return;
    }
    if (isSetup && password !== confirm) {
      setError("The two passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      if (isSetup) {
        const key = await setup(password);
        setRecoveryKey(key);
      } else {
        await login(password);
      }
      setPassword("");
      setConfirm("");
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Sign in failed.");
    } finally {
      setBusy(false);
    }
  }

  if (recoveryKey) {
    return (
      <div className="grid min-h-screen place-items-center p-5">
        <Card className="w-full max-w-lg">
          <div className="mb-4 flex items-center gap-3">
            <div className="grid h-10 w-10 place-items-center rounded-xl bg-amber-400/15 text-amber-300">
              <KeyRound className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-base font-semibold text-white">Save your recovery key</h1>
              <p className="text-xs text-zinc-500">
                This is the only way back in if you forget your password.
              </p>
            </div>
          </div>
          <InfoBanner tone="warn">
            The recovery key is shown once and never again. Store it offline, away from this
            server. Anyone with it can reset the vault password.
          </InfoBanner>
          <div className="mt-4 rounded-xl border border-white/10 bg-ink-950 p-3">
            <code className="block select-all break-all font-mono text-sm leading-relaxed text-amber-200">
              {recoveryKey}
            </code>
          </div>
          <div className="mt-3 flex items-center gap-2">
            <CopyButton value={recoveryKey} label="Copy recovery key" />
          </div>
          <label className="mt-5 flex items-start gap-2.5 text-xs text-zinc-400">
            <input
              type="checkbox"
              checked={acknowledged}
              onChange={(e) => setAcknowledged(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-white/30 bg-ink-900 accent-amber-400"
            />
            I have stored the recovery key somewhere safe and understand it cannot be shown
            again.
          </label>
          <Button
            variant="primary"
            className="mt-4 w-full"
            disabled={!acknowledged}
            onClick={() => setRecoveryKey(null)}
          >
            I saved it — open my vault
          </Button>
        </Card>
      </div>
    );
  }

  return (
    <div className="grid min-h-screen place-items-center p-5">
      <div className="w-full max-w-md">
        <div className="mb-6 flex flex-col items-center text-center">
          <div className="mb-3 grid h-12 w-12 place-items-center rounded-2xl bg-amber-400 text-ink-950">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <h1 className="text-xl font-semibold tracking-tight text-white">
            {isSetup ? "Create your vault" : locked ? "Vault locked" : "Sign in"}
          </h1>
          <p className="mt-1.5 max-w-sm text-xs leading-relaxed text-zinc-500">
            {isSetup
              ? "Choose a strong passphrase. It derives the key that unwraps your master key; it is never stored anywhere."
              : "Your master key is held only in memory and is wiped when the vault locks."}
          </p>
        </div>

        <Card>
          <form onSubmit={onSubmit} className="space-y-4">
            <Field
              label={isSetup ? "New passphrase" : "Passphrase"}
              hint={
                isSetup
                  ? `At least ${MIN_PASSWORD} characters. A long sentence works well.`
                  : undefined
              }
            >
              <Input
                type="password"
                autoComplete={isSetup ? "new-password" : "current-password"}
                autoFocus
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                required
              />
            </Field>

            {isSetup && (
              <Field label="Confirm passphrase">
                <Input
                  type="password"
                  autoComplete="new-password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  placeholder="••••••••••••"
                  required
                />
              </Field>
            )}

            {(error ?? connectionError) && (
              <p className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
                {error ?? connectionError}
              </p>
            )}

            <Button type="submit" variant="primary" className="w-full" disabled={busy}>
              {busy && <Loader2 className="h-4 w-4 animate-spin" />}
              {isSetup ? (
                <>
                  <Sparkles className="h-4 w-4" /> Create vault
                </>
              ) : (
                "Unlock"
              )}
            </Button>
          </form>

          {isSetup && (
            <p className="mt-4 text-[11px] leading-relaxed text-zinc-600">
              amo-vault never sends your password anywhere. The Argon2id-derived key stays in
              this server process and is zeroed on lock.
            </p>
          )}
        </Card>
      </div>
    </div>
  );
}
