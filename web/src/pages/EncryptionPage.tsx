/**
 * In-place encryption control room.
 *
 * Every operation here rewrites a file at its original path with a crash-safe
 * journal: a durable scratch copy of the current chunk group is fsynced before
 * any byte is overwritten, and a completed conversion can always be resumed.
 * Cancellation is only possible while an operation has not yet modified data.
 */
import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  HardDrive,
  Lock,
  RefreshCw,
  ShieldCheck,
  Unlock,
  XCircle,
} from "lucide-react";
import { ApiError, encryption, type EncryptionOperation } from "@/lib/api";
import { formatBytes, formatDate, formatPercent, formatRelative } from "@/lib/utils";
import { PageHeader, InfoBanner } from "@/components/layout";
import { Badge, Button, Card, EmptyState, ProgressBar, Spinner } from "@/components/ui";

const stateTone: Record<
  EncryptionOperation["state"],
  "neutral" | "amber" | "green" | "red" | "blue"
> = {
  preparing: "blue",
  copying: "blue",
  prepared: "blue",
  done: "green",
  failed: "red",
  cancelled: "neutral",
};

const stateLabel: Record<EncryptionOperation["state"], string> = {
  preparing: "Preparing",
  copying: "Rewriting",
  prepared: "Finalizing",
  done: "Done",
  failed: "Failed",
  cancelled: "Cancelled",
};

const ACTIVE_STATES = new Set(["preparing", "copying", "prepared"]);

export function EncryptionPage() {
  const queryClient = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [recovering, setRecovering] = useState(false);
  const [cancelling, setCancelling] = useState<string | null>(null);

  const operations = useQuery({
    queryKey: ["encryption", "operations"],
    queryFn: () => encryption.operations(false, 100),
    refetchInterval: (query) => {
      const items = query.state.data?.items ?? [];
      return items.some((op) => ACTIVE_STATES.has(op.state)) ? 1200 : 6000;
    },
  });

  const items = useMemo(() => operations.data?.items ?? [], [operations.data]);
  const active = items.filter((op) => ACTIVE_STATES.has(op.state));
  const finished = items.filter((op) => !ACTIVE_STATES.has(op.state));

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 6000);
    return () => window.clearTimeout(timer);
  }, [notice]);

  async function recover() {
    setRecovering(true);
    setError(null);
    try {
      const summary = await encryption.recover();
      setNotice(
        `Recovery finished: ${summary.recovered} resumed, ${summary.failed} failed, ${summary.skipped} skipped.`,
      );
      await queryClient.invalidateQueries({ queryKey: ["encryption"] });
      await queryClient.invalidateQueries({ queryKey: ["files"] });
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Recovery could not run.");
    } finally {
      setRecovering(false);
    }
  }

  async function cancel(op: EncryptionOperation) {
    setCancelling(op.id);
    setError(null);
    try {
      await encryption.cancel(op.id);
      setNotice("Cancellation requested. It takes effect only before data is rewritten.");
      await queryClient.invalidateQueries({ queryKey: ["encryption"] });
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "The operation could not be cancelled.");
    } finally {
      setCancelling(null);
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="Encryption"
        subtitle="Files are encrypted in place, at their original path, chunk by chunk with a crash-safe journal."
        icon={<ShieldCheck className="h-5 w-5" />}
        actions={
          <>
            <Button
              variant="outline"
              size="sm"
              loading={operations.isFetching}
              onClick={() => void operations.refetch()}
            >
              <RefreshCw className="h-4 w-4" /> Refresh
            </Button>
            <Button variant="primary" size="sm" loading={recovering} onClick={() => void recover()}>
              <ShieldCheck className="h-4 w-4" /> Run recovery
            </Button>
          </>
        }
      />

      {error && (
        <p className="rounded-xl border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
          {error}
        </p>
      )}
      {notice && (
        <p className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
          {notice}
        </p>
      )}

      <div className="grid gap-4 sm:grid-cols-3">
        <Card className="space-y-1">
          <p className="flex items-center gap-2 text-xs text-zinc-500">
            <Clock className="h-3.5 w-3.5" /> Active conversions
          </p>
          <p className="text-xl font-semibold text-white">{active.length}</p>
        </Card>
        <Card className="space-y-1">
          <p className="flex items-center gap-2 text-xs text-zinc-500">
            <CheckCircle2 className="h-3.5 w-3.5" /> Completed
          </p>
          <p className="text-xl font-semibold text-emerald-300">
            {finished.filter((op) => op.state === "done").length}
          </p>
        </Card>
        <Card className="space-y-1">
          <p className="flex items-center gap-2 text-xs text-zinc-500">
            <XCircle className="h-3.5 w-3.5" /> Failed or cancelled
          </p>
          <p className="text-xl font-semibold text-red-300">
            {finished.filter((op) => op.state === "failed" || op.state === "cancelled").length}
          </p>
        </Card>
      </div>

      <InfoBanner tone="warn" icon={<AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />}>
        In-place encryption needs free space roughly equal to one chunk group (up to a few MiB) and
        a filesystem that supports atomic rename. Unsupported filesystems are refused instead of
        risking your data.
      </InfoBanner>

      {active.length > 0 && (
        <section className="space-y-2">
          <h2 className="text-sm font-semibold text-zinc-200">In progress</h2>
          {active.map((op) => (
            <Card key={op.id} className="space-y-2.5">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    {op.kind === "encrypt" ? (
                      <Lock className="h-4 w-4 text-emerald-400" />
                    ) : (
                      <Unlock className="h-4 w-4 text-amber-300" />
                    )}
                    <p className="truncate text-sm text-zinc-100">
                      {op.kind === "encrypt" ? "Encrypting" : "Decrypting"} file{" "}
                      <span className="font-mono text-[11px] text-zinc-500">
                        {op.file_id.slice(0, 12)}
                      </span>
                    </p>
                    <Badge tone={stateTone[op.state]}>{stateLabel[op.state]}</Badge>
                  </div>
                  <p className="mt-1 text-[11px] text-zinc-500">
                    {formatBytes(op.processed_bytes)} / {formatBytes(op.total_bytes)} ·{" "}
                    {formatPercent(op.progress_percent)}
                  </p>
                </div>
                <Button
                  size="sm"
                  variant="ghost"
                  loading={cancelling === op.id}
                  onClick={() => void cancel(op)}
                >
                  Cancel
                </Button>
              </div>
              <ProgressBar value={op.progress_percent} />
              {op.error && <p className="text-[11px] text-red-300">{op.error}</p>}
            </Card>
          ))}
        </section>
      )}

      <section className="space-y-2">
        <h2 className="text-sm font-semibold text-zinc-200">History</h2>
        {operations.isLoading ? (
          <div className="grid place-items-center py-12">
            <Spinner />
          </div>
        ) : finished.length === 0 ? (
          <EmptyState
            icon={<HardDrive className="h-8 w-8" />}
            title="No conversions yet"
            description="Select files in the Files page and choose “Encrypt in place” to start. Nothing is encrypted without your explicit action."
          />
        ) : (
          <div className="surface divide-y divide-white/5">
            {finished.map((op) => (
              <div key={op.id} className="flex flex-wrap items-center gap-3 px-3 py-2.5">
                {op.state === "done" ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                ) : op.state === "failed" ? (
                  <XCircle className="h-4 w-4 shrink-0 text-red-400" />
                ) : (
                  <XCircle className="h-4 w-4 shrink-0 text-zinc-500" />
                )}
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm text-zinc-200">
                    {op.kind === "encrypt" ? "Encrypt" : "Decrypt"} ·{" "}
                    <span className="font-mono text-[11px] text-zinc-500">{op.file_id}</span>
                  </p>
                  <p className="text-[11px] text-zinc-500">
                    {formatBytes(op.total_bytes)} · {formatRelative(op.completed_at ?? op.updated_at)}
                    {op.error ? ` · ${op.error}` : ""}
                  </p>
                </div>
                <Badge tone={stateTone[op.state]}>{stateLabel[op.state]}</Badge>
                <span className="text-[11px] text-zinc-600">{formatDate(op.created_at)}</span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
