/**
 * Upload manager.
 *
 * Files are uploaded in resumable chunks: each file gets an upload session,
 * chunks are sent sequentially with bounded concurrency across files, and the
 * session is finalized server-side with an atomic rename inside the target
 * library. Progress is tracked per file and survives a reload because the
 * server exposes the received byte count.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2,
  CloudUpload,
  FolderOpen,
  Pause,
  Play,
  RefreshCw,
  Upload,
  X,
  XCircle,
} from "lucide-react";
import {
  ApiError,
  files,
  libraries,
  uploads,
  type FileItem,
  type Library,
} from "@/lib/api";
import { cn, formatBytes, formatPercent, formatRelative } from "@/lib/utils";
import { PageHeader, InfoBanner } from "@/components/layout";
import { Badge, Button, EmptyState, Field, ProgressBar, Select, Spinner } from "@/components/ui";

type ItemStatus =
  | "queued"
  | "uploading"
  | "paused"
  | "finalizing"
  | "done"
  | "error"
  | "cancelled";

interface UploadItem {
  key: string;
  file: File;
  status: ItemStatus;
  uploadedBytes: number;
  totalBytes: number;
  uploadId: string | null;
  chunkSize: number;
  nextChunkIndex: number;
  error: string | null;
  result: FileItem | null;
  startedAt: number | null;
  finishedAt: number | null;
}

interface Target {
  kind: "folder" | "library";
  id: string;
  label: string;
}

const MAX_PARALLEL_FILES = 2;

export function UploadsPage() {
  const queryClient = useQueryClient();
  const [items, setItems] = useState<UploadItem[]>([]);
  const [target, setTarget] = useState<Target | null>(null);
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const activeRef = useRef(0);
  const itemsRef = useRef<UploadItem[]>([]);
  itemsRef.current = items;

  const libraryList = useQuery({
    queryKey: ["libraries"],
    queryFn: () => libraries.list(),
  });
  const rootFolder = useQuery({
    queryKey: ["folder", null],
    queryFn: () => files.folder(null),
  });
  const sessions = useQuery({
    queryKey: ["uploads"],
    queryFn: () => uploads.list(),
  });
  const targets = useMemo<Target[]>(() => {
    const list: Target[] = [];
    for (const folder of rootFolder.data?.folders ?? []) {
      if (folder.library_id) {
        list.push({
          kind: "folder",
          id: folder.id,
          label: `Folder · ${folder.name}`,
        });
      }
    }
    for (const library of (libraryList.data?.items ?? []) as Library[]) {
      if (library.enabled) {
        list.push({
          kind: "library",
          id: library.id,
          label: `Library root · ${library.name}`,
        });
      }
    }
    return list;
  }, [rootFolder.data, libraryList.data]);

  useEffect(() => {
    if (!target && targets.length > 0) setTarget(targets[0] ?? null);
  }, [target, targets]);

  const update = useCallback((key: string, patch: Partial<UploadItem>) => {
    setItems((prev) => prev.map((item) => (item.key === key ? { ...item, ...patch } : item)));
  }, []);

  const refreshLists = useCallback(async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["folder"] }),
      queryClient.invalidateQueries({ queryKey: ["files"] }),
      queryClient.invalidateQueries({ queryKey: ["uploads"] }),
      queryClient.invalidateQueries({ queryKey: ["storage"] }),
      queryClient.invalidateQueries({ queryKey: ["libraries"] }),
    ]);
  }, [queryClient]);

  const runUpload = useCallback(
    async (key: string) => {
      const item = itemsRef.current.find((i) => i.key === key);
      if (!item || !target) return;
      if (item.status === "uploading" || item.status === "done" || item.status === "finalizing") return;

      activeRef.current += 1;
      update(key, { status: "uploading", error: null, startedAt: item.startedAt ?? Date.now() });
      try {
        let uploadId = item.uploadId;
        let chunkSize = item.chunkSize;
        let nextIndex = item.nextChunkIndex;
        let uploaded = item.uploadedBytes;

        if (!uploadId) {
          const init = await uploads.init({
            name: item.file.name,
            size_bytes: item.file.size,
            folder_id: target.kind === "folder" ? target.id : null,
            library_id: target.kind === "library" ? target.id : null,
          });
          uploadId = init.upload_id;
          chunkSize = init.chunk_size;
          nextIndex = 0;
          uploaded = 0;
          update(key, { uploadId, chunkSize, nextChunkIndex: 0, uploadedBytes: 0 });
        }

        const total = item.file.size;
        while (nextIndex * chunkSize < total || (total === 0 && nextIndex === 0)) {
          const current = itemsRef.current.find((i) => i.key === key);
          if (!current || current.status === "paused" || current.status === "cancelled") {
            return;
          }
          const start = nextIndex * chunkSize;
          const end = Math.min(total, start + chunkSize);
          const blob = item.file.slice(start, end);
          const response = await uploads.putChunk(uploadId, nextIndex, blob);
          nextIndex = response.next_chunk_index;
          uploaded = response.received_bytes;
          update(key, { nextChunkIndex: nextIndex, uploadedBytes: uploaded });
          if (total === 0) break;
        }

        update(key, { status: "finalizing" });
        const created = await uploads.complete(uploadId);
        update(key, {
          status: "done",
          result: created,
          uploadedBytes: total,
          finishedAt: Date.now(),
        });
        await refreshLists();
      } catch (e) {
        const message =
          e instanceof ApiError ? e.message : "The upload failed. You can retry it.";
        update(key, { status: "error", error: message });
      } finally {
        activeRef.current = Math.max(0, activeRef.current - 1);
      }
    },
    [refreshLists, target, update],
  );

  const pump = useCallback(() => {
    const pending = itemsRef.current.filter((item) => item.status === "queued");
    for (const item of pending) {
      if (activeRef.current >= MAX_PARALLEL_FILES) break;
      void runUpload(item.key);
    }
  }, [runUpload]);

  useEffect(() => {
    pump();
  }, [items, pump]);

  const addFiles = useCallback(
    (fileList: FileList | File[]) => {
      setError(null);
      if (!target) {
        setError("Choose a destination folder or library first.");
        return;
      }
      const incoming = Array.from(fileList);
      if (incoming.length === 0) return;
      const next: UploadItem[] = incoming.map((file) => ({
        key: `${file.name}:${file.size}:${file.lastModified}:${Math.random().toString(36).slice(2)}`,
        file,
        status: "queued",
        uploadedBytes: 0,
        totalBytes: file.size,
        uploadId: null,
        chunkSize: 0,
        nextChunkIndex: 0,
        error: null,
        result: null,
        startedAt: null,
        finishedAt: null,
      }));
      setItems((prev) => [...next, ...prev]);
    },
    [target],
  );

  async function pause(key: string) {
    update(key, { status: "paused" });
  }

  async function resume(key: string) {
    const item = itemsRef.current.find((i) => i.key === key);
    if (!item) return;
    update(key, { status: "queued", error: null });
    void runUpload(key);
  }

  async function cancel(key: string) {
    const item = itemsRef.current.find((i) => i.key === key);
    update(key, { status: "cancelled" });
    if (item?.uploadId) {
      try {
        await uploads.cancel(item.uploadId);
      } catch {
        /* already gone */
      }
    }
    await refreshLists();
  }

  function clearFinished() {
    setItems((prev) =>
      prev.filter(
        (item) => item.status !== "done" && item.status !== "cancelled" && item.status !== "error",
      ),
    );
  }

  const activeCount = items.filter(
    (i) => i.status === "uploading" || i.status === "queued" || i.status === "finalizing",
  ).length;
  const doneCount = items.filter((i) => i.status === "done").length;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Upload Manager"
        subtitle="Uploads are chunked and resumable. Files land directly inside the chosen library and are encrypted as they are written."
        icon={<Upload className="h-5 w-5" />}
        actions={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={() => void sessions.refetch()}
              loading={sessions.isFetching}
            >
              <RefreshCw className="h-4 w-4" /> Refresh
            </Button>
            <Button variant="ghost" size="sm" onClick={clearFinished}>
              <X className="h-4 w-4" /> Clear finished
            </Button>
          </>
        }
      />

      {error && (
        <p className="rounded-xl border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
          {error}
        </p>
      )}

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="lg:col-span-2 space-y-3">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragging(false);
              addFiles(e.dataTransfer.files);
            }}
            className={cn(
              "rounded-2xl border-2 border-dashed p-8 text-center transition",
              dragging
                ? "border-amber-400/70 bg-amber-400/10"
                : "border-white/10 bg-ink-900/40 hover:border-white/20",
            )}
          >
            <CloudUpload className="mx-auto h-9 w-9 text-zinc-500" />
            <p className="mt-3 text-sm font-medium text-zinc-200">
              Drop files here, or choose them from this device
            </p>
            <p className="mx-auto mt-1 max-w-md text-[11px] leading-relaxed text-zinc-500">
              Uploads are encrypted before they are committed to disk. Nothing is written outside
              the selected library.
            </p>
            <input
              ref={inputRef}
              type="file"
              multiple
              className="sr-only"
              onChange={(e) => {
                if (e.target.files) addFiles(e.target.files);
                e.target.value = "";
              }}
            />
            <Button
              variant="primary"
              className="mt-4"
              onClick={() => inputRef.current?.click()}
              disabled={!target}
            >
              <FolderOpen className="h-4 w-4" /> Choose files
            </Button>
          </div>

          <div className="surface p-4">
            <Field
              label="Destination"
              hint="A folder inside a library writes there; a library root writes to the top level."
            >
              <Select
                value={target ? `${target.kind}:${target.id}` : ""}
                onChange={(e) => {
                  const [kind, id] = e.target.value.split(":");
                  if (kind === "folder" || kind === "library") {
                    const found = targets.find((t) => t.kind === kind && t.id === id);
                    if (found) setTarget(found);
                  }
                }}
              >
                {targets.length === 0 && <option value="">No library available — add one first</option>}
                {targets.map((option) => (
                  <option key={`${option.kind}:${option.id}`} value={`${option.kind}:${option.id}`}>
                    {option.label}
                  </option>
                ))}
              </Select>
            </Field>
            {targets.length === 0 && (
              <p className="mt-2 text-[11px] text-amber-300/90">
                Add a library in Libraries before uploading. Uploads always land inside a library
                you own.
              </p>
            )}
          </div>

          <div className="space-y-2">
            {items.length === 0 ? (
              <EmptyState
                icon={<Upload className="h-8 w-8" />}
                title="No uploads in this session"
                description="Queued files appear here with live progress and can be paused or cancelled."
              />
            ) : (
              items.map((item) => (
                <UploadRow
                  key={item.key}
                  item={item}
                  onPause={() => void pause(item.key)}
                  onResume={() => void resume(item.key)}
                  onCancel={() => void cancel(item.key)}
                  onRemove={() =>
                    setItems((prev) => prev.filter((entry) => entry.key !== item.key))
                  }
                />
              ))
            )}
          </div>
        </div>

        <div className="space-y-3">
          <div className="surface p-4">
            <h2 className="text-sm font-semibold text-zinc-200">This session</h2>
            <dl className="mt-3 space-y-2 text-xs">
              <div className="flex justify-between">
                <dt className="text-zinc-500">Active</dt>
                <dd className="text-zinc-200">{activeCount}</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-zinc-500">Completed</dt>
                <dd className="text-emerald-300">{doneCount}</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-zinc-500">Queued size</dt>
                <dd className="text-zinc-200">
                  {formatBytes(items.reduce((sum, item) => sum + item.totalBytes, 0))}
                </dd>
              </div>
            </dl>
          </div>

          <div className="surface p-4">
            <h2 className="text-sm font-semibold text-zinc-200">Resumable sessions</h2>
            {sessions.isLoading ? (
              <div className="grid place-items-center py-6">
                <Spinner />
              </div>
            ) : (sessions.data?.items.length ?? 0) === 0 ? (
              <p className="mt-2 text-[11px] text-zinc-500">
                No incomplete uploads on the server.
              </p>
            ) : (
              <ul className="mt-2 space-y-2">
                {sessions.data?.items.slice(0, 8).map((session) => (
                  <li key={session.id} className="rounded-lg border border-white/5 p-2 text-[11px]">
                    <p className="truncate text-zinc-200">{session.name}</p>
                    <p className="mt-0.5 text-zinc-500">
                      {formatBytes(session.received_bytes)} / {formatBytes(session.size_bytes)} ·{" "}
                      {formatRelative(session.updated_at)}
                    </p>
                    <ProgressBar
                      className="mt-1.5"
                      value={
                        session.size_bytes > 0
                          ? (session.received_bytes / session.size_bytes) * 100
                          : 0
                      }
                    />
                  </li>
                ))}
              </ul>
            )}
          </div>

          <InfoBanner tone="info">
            A paused upload keeps its partial ciphertext on the server for a limited time. Expired
            sessions are pruned automatically and never expose plaintext.
          </InfoBanner>
        </div>
      </div>
    </div>
  );
}

function UploadRow({
  item,
  onPause,
  onResume,
  onCancel,
  onRemove,
}: {
  item: UploadItem;
  onPause: () => void;
  onResume: () => void;
  onCancel: () => void;
  onRemove: () => void;
}) {
  const pct = item.totalBytes > 0 ? (item.uploadedBytes / item.totalBytes) * 100 : 0;
  const statusTone: Record<ItemStatus, "neutral" | "amber" | "green" | "red" | "blue"> = {
    queued: "neutral",
    uploading: "blue",
    paused: "amber",
    finalizing: "blue",
    done: "green",
    error: "red",
    cancelled: "neutral",
  };
  const statusText: Record<ItemStatus, string> = {
    queued: "Queued",
    uploading: "Uploading",
    paused: "Paused",
    finalizing: "Finalizing",
    done: "Done",
    error: "Failed",
    cancelled: "Cancelled",
  };

  return (
    <div className="surface p-3">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            {item.status === "done" ? (
              <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
            ) : item.status === "error" ? (
              <XCircle className="h-4 w-4 shrink-0 text-red-400" />
            ) : (
              <Upload className="h-4 w-4 shrink-0 text-zinc-500" />
            )}
            <p className="truncate text-sm text-zinc-100">{item.file.name}</p>
            <Badge tone={statusTone[item.status]}>{statusText[item.status]}</Badge>
          </div>
          <p className="mt-1 text-[11px] text-zinc-500">
            {formatBytes(item.uploadedBytes)} / {formatBytes(item.totalBytes)}
            {item.status === "uploading" && ` · ${formatPercent(pct)}`}
            {item.result && ` · saved as ${item.result.name}`}
          </p>
          <ProgressBar
            value={pct}
            className="mt-2"
            indeterminate={item.status === "finalizing"}
          />
          {item.error && <p className="mt-1.5 text-[11px] text-red-300">{item.error}</p>}
        </div>
        <div className="flex shrink-0 items-center gap-1">
          {item.status === "uploading" && (
            <Button variant="ghost" size="sm" onClick={onPause} aria-label="Pause upload">
              <Pause className="h-3.5 w-3.5" />
            </Button>
          )}
          {(item.status === "paused" || item.status === "error") && (
            <Button variant="ghost" size="sm" onClick={onResume} aria-label="Resume upload">
              <Play className="h-3.5 w-3.5" />
            </Button>
          )}
          {(item.status === "uploading" || item.status === "queued" || item.status === "paused") && (
            <Button variant="ghost" size="sm" onClick={onCancel} aria-label="Cancel upload">
              <X className="h-3.5 w-3.5" />
            </Button>
          )}
          {(item.status === "done" || item.status === "cancelled" || item.status === "error") && (
            <Button variant="ghost" size="sm" onClick={onRemove} aria-label="Remove from list">
              <X className="h-3.5 w-3.5" />
            </Button>
          )}
        </div>
      </div>
    </div>
  );
}
