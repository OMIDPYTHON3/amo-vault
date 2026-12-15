import { AlertTriangle, Lock, ShieldCheck } from "lucide-react";
import { Card, Spinner } from "@/components/ui";
import { useAuth } from "@/lib/auth";
import { AuthScreen } from "@/pages/AuthScreen";
import { AppRoutes } from "@/routes";

function Splash() {
  return (
    <div className="grid min-h-screen place-items-center">
      <div className="flex flex-col items-center gap-4 text-center">
        <div className="grid h-12 w-12 place-items-center rounded-2xl bg-amber-400 text-ink-950">
          <ShieldCheck className="h-6 w-6" />
        </div>
        <Spinner />
        <p className="text-xs text-zinc-500">Opening your vault…</p>
      </div>
    </div>
  );
}

export function App() {
  const { phase, error, refresh } = useAuth();

  if (phase === "loading") return <Splash />;

  if (phase === "error") {
    return (
      <div className="grid min-h-screen place-items-center p-6">
        <Card className="max-w-md text-center">
          <div className="mx-auto mb-3 grid h-11 w-11 place-items-center rounded-xl bg-red-500/15 text-red-300">
            <AlertTriangle className="h-5 w-5" />
          </div>
          <h1 className="text-base font-semibold text-white">Cannot reach the server</h1>
          <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
            {error ?? "The amo-vault backend did not respond."}
          </p>
          <button
            type="button"
            onClick={() => void refresh()}
            className="mt-4 rounded-xl bg-amber-400 px-3.5 py-2 text-sm font-medium text-ink-950 hover:bg-amber-300"
          >
            Retry
          </button>
        </Card>
      </div>
    );
  }

  if (phase === "setup" || phase === "locked" || phase === "unauthenticated") {
    return <AuthScreen mode={phase} />;
  }

  return <AppRoutes />;
}

export function LockedNotice() {
  return (
    <div className="grid min-h-screen place-items-center p-6">
      <Card className="max-w-md text-center">
        <div className="mx-auto mb-3 grid h-11 w-11 place-items-center rounded-xl bg-white/5 text-zinc-300">
          <Lock className="h-5 w-5" />
        </div>
        <h1 className="text-base font-semibold text-white">Vault locked</h1>
        <p className="mt-1.5 text-xs text-zinc-400">
          Unlock the vault to read metadata and stream media.
        </p>
      </Card>
    </div>
  );
}
