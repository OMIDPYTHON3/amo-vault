/**
 * External library management.
 *
 * Adding a library only records a root path; scanning is read-only and never
 * modifies, renames, or deletes files. Encryption is a separate, explicit
 * action on individual files.
 */
import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  ChevronUp,
  FolderSearch,
  HardDrive,
  Lock,
  Plus,
  RefreshCw,
  ScanLine,
  Server,
  Trash2,
} from "lucide-react";
import { ApiError, libraries, type Library } from "@/lib/api";
import { formatBytes, formatRelative } from "@/lib/utils";
import { PageHeader, InfoBanner } from "@/components/layout";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  Field,
  Input,
  Modal,
  ProgressBar,
  Spinner,
  Switch,
} from "@/components/ui";

export function LibrariesPage() {
  const queryClient = useQueryClient();
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<Library | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const list = useQuery({
    queryKey: ["libraries", "list"],
    queryFn: () => libraries.list(),
    refetchInterval: (query) => {
      const data = query.state.data;
      return data?.items.some((lib) => lib.scan_status === "scanning") ? 2000 : false;
    },
  });

  const invalidate = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["libraries"] }),
      queryClient.invalidateQueries({ queryKey: ["files"] }),
      queryClient.invalidateQueries({ queryKey: ["folder"] }),
      queryClient.invalidateQueries({ queryKey: ["storage"] }),
    ]);
  };

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 6000);
    return () => window.clearTimeout(timer);
  }, [notice]);

  async function scan(library: Library) {
    setBusyId(library.id);
    setError(null);
    try {
      const result = await libraries.scan(library.id);
      setNotice(result.message);
      await invalidate();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "The scan could not be started.");
    } finally {
      setBusyId(null);
    }
  }

  async function toggle(library: Library, enabled: boolean) {
    setError(null);
    try {
      await libraries.update(library.id, { enabled });
      await invalidate();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not update the library.");
    }
  }

  const items = list.data?.items ?? [];

  return (
    <div className="space-y-5">
      <PageHeader
        title="Libraries"
        subtitle="Point amo-vault at folders that already exist on this server. Indexing is read-only; nothing is moved or renamed."
        icon={<Server className="h-5 w-5" />}
        actions={
          <Button variant="primary" size="sm" onClick={() => setAdding(true)}>
            <Plus className="h-4 w-4" /> Add library
          </Button>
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

      <InfoBanner tone="warn" icon={<AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />}>
        A library folder is never modified by scanning. In-place encryption rewrites individual
        files only when you explicitly ask for it, and only on filesystems that support safe
        transactional replacement.
      </InfoBanner>

      {list.isLoading ? (
        <div className="grid place-items-center py-16">
          <Spinner />
        </div>
      ) : items.length === 0 ? (
        <EmptyState
          icon={<FolderSearch className="h-8 w-8" />}
          title="No libraries yet"
          description="Add a folder such as /mnt/media/movies. amo-vault indexes what is there and leaves the files untouched."
          action={
            <Button variant="primary" onClick={() => setAdding(true)}>
              <Plus className="h-4 w-4" /> Add your first library
            </Button>
          }
        />
      ) : (
        <div className="grid gap-3 lg:grid-cols-2">
          {items.map((library) => (
            <Card key={library.id} className="space-y-3">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <HardDrive className="h-4 w-4 shrink-0 text-amber-300" />
                    <h2 className="truncate text-sm font-semibold text-white">{library.name}</h2>
                    {!library.available && <Badge tone="red">Unavailable</Badge>}
                    {!library.enabled && <Badge tone="neutral">Disabled</Badge>}
                    {library.encrypt_names && (
                      <Badge tone="green">
                        <Lock className="h-3 w-3" /> Names encrypted
                      </Badge>
                    )}
                  </div>
                  <p className="mt-1 break-all font-mono text-[11px] text-zinc-500">
                    {library.root_path}
                  </p>
                </div>
                <Switch
                  checked={library.enabled}
                  onChange={(next) => void toggle(library, next)}
                  label={`Enable ${library.name}`}
                />
              </div>

              <dl className="grid grid-cols-3 gap-2 text-[11px]">
                <div>
                  <dt className="text-zinc-500">Files</dt>
                  <dd className="text-zinc-200">{library.file_count}</dd>
                </div>
                <div>
                  <dt className="text-zinc-500">Folders</dt>
                  <dd className="text-zinc-200">{library.folder_count}</dd>
                </div>
                <div>
                  <dt className="text-zinc-500">Size</dt>
                  <dd className="text-zinc-200">{formatBytes(library.total_bytes)}</dd>
                </div>
              </dl>

              {library.scan_status === "scanning" && (
                <div>
                  <div className="mb-1 flex justify-between text-[11px] text-zinc-500">
                    <span>Scanning…</span>
                    <span>
                      {library.scan_processed} / {library.scan_total || "?"}
                    </span>
                  </div>
                  <ProgressBar
                    value={
                      library.scan_total > 0
                        ? (library.scan_processed / library.scan_total) * 100
                        : 0
                    }
                    indeterminate={library.scan_total === 0}
                  />
                </div>
              )}
              {library.scan_status === "error" && library.scan_error && (
                <p className="rounded-lg border border-red-500/30 bg-red-500/10 px-2.5 py-1.5 text-[11px] text-red-200">
                  {library.scan_error}
                </p>
              )}

              <div className="flex flex-wrap items-center gap-2 border-t border-white/5 pt-3">
                <span className="text-[11px] text-zinc-500">
                  Last scan: {formatRelative(library.last_scan_at)}
                </span>
                <div className="ml-auto flex gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    loading={busyId === library.id || library.scan_status === "scanning"}
                    disabled={!library.available}
                    onClick={() => void scan(library)}
                  >
                    <ScanLine className="h-3.5 w-3.5" /> Scan
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => setRemoving(library)}
                    aria-label={`Remove ${library.name}`}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}

      <AddLibraryDialog
        open={adding}
        onClose={() => setAdding(false)}
        onAdded={async (name) => {
          setAdding(false);
          setNotice(`Library “${name}” added. Run a scan to index it.`);
          await invalidate();
        }}
      />

      <Modal
        open={removing !== null}
        onClose={() => setRemoving(null)}
        title="Remove this library?"
        description="The folder and its files are left untouched on disk. Only amo-vault's index of them is removed."
        footer={
          <>
            <Button variant="ghost" onClick={() => setRemoving(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              onClick={async () => {
                if (!removing) return;
                setError(null);
                try {
                  await libraries.remove(removing.id);
                  setNotice("Library removed. Files were not modified.");
                  await invalidate();
                } catch (e) {
                  setError(
                    e instanceof ApiError
                      ? e.message
                      : "The library could not be removed.",
                  );
                } finally {
                  setRemoving(null);
                }
              }}
            >
              <Trash2 className="h-4 w-4" /> Remove library
            </Button>
          </>
        }
      >
        <p className="text-sm text-zinc-300">
          {removing?.name} — {removing ? removing.file_count : 0} indexed file(s).
        </p>
        <p className="mt-2 text-[11px] leading-relaxed text-zinc-500">
          Removal is refused while any file in this library is encrypted in place, because the
          wrapped keys live only in this database. Decrypt those files first, or keep the
          library.
        </p>
      </Modal>
    </div>
  );
}

function AddLibraryDialog({
  open,
  onClose,
  onAdded,
}: {
  open: boolean;
  onClose: () => void;
  onAdded: (name: string) => Promise<void>;
}) {
  const [name, setName] = useState("");
  const [path, setPath] = useState("");
  const [encryptNames, setEncryptNames] = useState(false);
  const [browsePath, setBrowsePath] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const browse = useQuery({
    queryKey: ["libraries", "browse", browsePath],
    queryFn: () => libraries.browse(browsePath ?? "/"),
    enabled: open && browsePath !== null,
  });

  useEffect(() => {
    if (!open) {
      setName("");
      setPath("");
      setEncryptNames(false);
      setBrowsePath(null);
      setError(null);
    }
  }, [open]);

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      await libraries.add(name.trim(), path.trim(), encryptNames);
      await onAdded(name.trim());
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "The library could not be added.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Add a library"
      description="Choose a folder on this server. It must not overlap another library or the app's own data directory."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={busy}
            disabled={!name.trim() || !path.trim()}
            onClick={() => void submit()}
          >
            Add library
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        {error && (
          <p className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
            {error}
          </p>
        )}
        <Field label="Display name">
          <Input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Movies"
            autoFocus
          />
        </Field>
        <Field label="Folder path" hint="An absolute path such as /mnt/media/movies.">
          <div className="flex gap-2">
            <Input
              value={path}
              onChange={(e) => setPath(e.target.value)}
              placeholder="/mnt/media/movies"
              className="font-mono text-xs"
            />
            <Button
              variant="outline"
              onClick={() => setBrowsePath(path.trim() || "/")}
              aria-label="Browse folders"
            >
              <FolderSearch className="h-4 w-4" />
            </Button>
          </div>
        </Field>

        {browsePath !== null && (
          <div className="rounded-xl border border-white/10 bg-ink-950/60 p-3">
            <div className="mb-2 flex items-center gap-2">
              {browse.data?.parent && (
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => setBrowsePath(browse.data?.parent ?? "/")}
                >
                  <ChevronUp className="h-3.5 w-3.5" /> Up
                </Button>
              )}
              <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-zinc-400">
                {browse.data?.path ?? browsePath}
              </span>
              <Button size="sm" variant="ghost" onClick={() => setBrowsePath(null)}>
                Close
              </Button>
            </div>
            {browse.isLoading ? (
              <div className="grid place-items-center py-4">
                <Spinner />
              </div>
            ) : (browse.data?.entries.length ?? 0) === 0 ? (
              <p className="text-[11px] text-zinc-500">No subfolders here.</p>
            ) : (
              <ul className="max-h-48 space-y-0.5 overflow-y-auto">
                {browse.data?.entries.map((entry) => (
                  <li key={entry.path}>
                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        onClick={() => setBrowsePath(entry.path)}
                        className="flex min-w-0 flex-1 items-center gap-2 rounded px-2 py-1 text-left text-xs text-zinc-300 hover:bg-white/5"
                      >
                        <HardDrive className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
                        <span className="truncate">{entry.name}</span>
                      </button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => {
                          setPath(entry.path);
                          if (!name.trim()) setName(entry.name);
                          setBrowsePath(null);
                        }}
                      >
                        Use
                      </Button>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}

        <div className="flex items-start justify-between gap-3 rounded-xl border border-white/10 p-3">
          <div className="min-w-0">
            <p className="text-xs font-medium text-zinc-200">Encrypt new file names</p>
            <p className="mt-0.5 text-[11px] leading-relaxed text-zinc-500">
              New uploads get opaque on-disk names. Existing files are not renamed by this option;
              enable it only for folders you control.
            </p>
          </div>
          <Switch
            checked={encryptNames}
            onChange={setEncryptNames}
            label="Encrypt new file names"
          />
        </div>

        <div className="flex items-start gap-2 rounded-xl border border-amber-400/30 bg-amber-400/10 p-3 text-[11px] leading-relaxed text-amber-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>
            Scanning only reads. Adding a library never encrypts, renames, or deletes anything
            automatically.
          </span>
        </div>
        <p className="text-[11px] text-zinc-500">
          <RefreshCw className="mr-1 inline h-3 w-3" />
          You can rescan at any time; the scan is idempotent and skips unchanged files.
        </p>
      </div>
    </Modal>
  );
}
