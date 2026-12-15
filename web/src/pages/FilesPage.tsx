/**
 * File manager: browse the real folder hierarchy, switch grid/list layout,
 * multi-select, rename/move/delete, and drive in-place encryption.
 *
 * Folder listings come from `/api/folders`, which resolves encrypted names and
 * physical paths server-side. Every mutation maps to a real filesystem action
 * inside the owning library.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowUpDown,
  ChevronRight,
  Download,
  FileText,
  FolderPlus,
  Folder as FolderIcon,
  Grid2x2,
  Home,
  List,
  Lock,
  MoreVertical,
  Pencil,
  Play,
  Search,
  Trash2,
  Unlock,
  X,
} from "lucide-react";
import {
  ApiError,
  encryption,
  files,
  type EncryptionState,
  type FileItem,
  type FolderItem,
} from "@/lib/api";
import { cn, formatBytes, formatDuration, isImageName } from "@/lib/utils";
import { PageHeader } from "@/components/layout";
import { MediaThumbnail } from "@/components/media";
import {
  Badge,
  Button,
  EmptyState,
  Field,
  Input,
  Modal,
  Select,
  Spinner,
} from "@/components/ui";

type Layout = "grid" | "list";

const encryptionLabel: Record<EncryptionState, { text: string; tone: "green" | "amber" | "neutral" | "blue" }> = {
  encrypted: { text: "Encrypted", tone: "green" },
  plaintext: { text: "Plaintext", tone: "amber" },
  encrypting: { text: "Encrypting", tone: "blue" },
  decrypting: { text: "Decrypting", tone: "blue" },
};

export function FilesPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const [folderId, setFolderId] = useState<string | null>(null);
  const [layout, setLayout] = useState<Layout>("grid");
  const [search, setSearch] = useState("");
  const [sort, setSort] = useState("name_asc");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [menuFor, setMenuFor] = useState<string | null>(null);
  const [renaming, setRenaming] = useState<{ kind: "file" | "folder"; id: string; name: string } | null>(null);
  const [creatingFolder, setCreatingFolder] = useState(false);
  const [moving, setMoving] = useState<{ kind: "file" | "folder"; id: string; name: string } | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<
    { kind: "file" | "folder"; id: string; name: string } | { kind: "bulk"; ids: string[] } | null
  >(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const previewId = searchParams.get("preview");

  const listing = useQuery({
    queryKey: ["folder", folderId],
    queryFn: () => files.folder(folderId),
  });

  const invalidate = useCallback(async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["folder"] }),
      queryClient.invalidateQueries({ queryKey: ["files"] }),
      queryClient.invalidateQueries({ queryKey: ["storage"] }),
    ]);
  }, [queryClient]);

  const run = useCallback(
    async (fn: () => Promise<unknown>, success?: string) => {
      setBusy(true);
      setError(null);
      try {
        await fn();
        if (success) setNotice(success);
        await invalidate();
      } catch (e) {
        setError(e instanceof ApiError ? e.message : "The operation failed.");
      } finally {
        setBusy(false);
      }
    },
    [invalidate],
  );

  const encryptMutation = useMutation({
    mutationFn: ({ ids, kind }: { ids: string[]; kind: "encrypt" | "decrypt" }) =>
      encryption.batch(ids, kind),
    onSuccess: async (result, variables) => {
      const verb = variables.kind === "encrypt" ? "Encryption" : "Decryption";
      if (result.rejected.length > 0) {
        setNotice(
          `${verb} queued for ${result.queued.length} file(s). ${result.rejected.length} skipped: ${result.rejected[0]?.reason ?? ""}`,
        );
      } else {
        setNotice(`${verb} queued for ${result.queued.length} file(s). Track progress in Encryption.`);
      }
      setSelected(new Set());
      await invalidate();
    },
    onError: (e) => {
      setError(e instanceof ApiError ? e.message : "Could not start the conversion.");
    },
  });

  useEffect(() => {
    setSelected(new Set());
    setMenuFor(null);
  }, [folderId]);

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 6000);
    return () => window.clearTimeout(timer);
  }, [notice]);

  const folders = useMemo(() => listing.data?.folders ?? [], [listing.data]);
  const rawFiles = useMemo(() => listing.data?.files ?? [], [listing.data]);

  const visibleFiles = useMemo(() => {
    let items = [...rawFiles];
    const needle = search.trim().toLowerCase();
    if (needle) items = items.filter((f) => f.name.toLowerCase().includes(needle));
    switch (sort) {
      case "name_desc":
        items.sort((a, b) => b.name.toLowerCase().localeCompare(a.name.toLowerCase()));
        break;
      case "size_desc":
        items.sort((a, b) => b.size_bytes - a.size_bytes);
        break;
      case "size_asc":
        items.sort((a, b) => a.size_bytes - b.size_bytes);
        break;
      case "created_desc":
        items.sort((a, b) => b.created_at - a.created_at);
        break;
      default:
        items.sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
    }
    return items;
  }, [rawFiles, search, sort]);

  const visibleFolders = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const items = needle
      ? folders.filter((f) => f.name.toLowerCase().includes(needle))
      : [...folders];
    return items.sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
  }, [folders, search]);

  const toggleSelect = (id: string, checked: boolean) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  };

  const openFile = (file: FileItem) => {
    if (file.media_kind === "video" || file.media_kind === "audio") {
      navigate(`/watch/${file.id}`);
    } else {
      setSearchParams({ preview: file.id });
    }
  };

  const selectedFiles = rawFiles.filter((f) => selected.has(f.id));
  const canEncrypt = selectedFiles.some((f) => f.encryption_state === "plaintext" && f.library_id);
  const canDecrypt = selectedFiles.some((f) => f.encryption_state === "encrypted" && f.library_id);

  const previewFile = rawFiles.find((f) => f.id === previewId) ?? null;

  return (
    <div className="space-y-4">
      <PageHeader
        title="Files"
        subtitle="The real folder tree inside your libraries. Renames and moves change the files on disk."
        icon={<FolderIcon className="h-5 w-5" />}
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => setCreatingFolder(true)}>
              <FolderPlus className="h-4 w-4" /> New folder
            </Button>
            <div className="flex overflow-hidden rounded-xl border border-white/10">
              <button
                type="button"
                onClick={() => setLayout("grid")}
                aria-pressed={layout === "grid"}
                className={cn("p-2", layout === "grid" ? "bg-white/10 text-white" : "text-zinc-500")}
                aria-label="Grid view"
              >
                <Grid2x2 className="h-4 w-4" />
              </button>
              <button
                type="button"
                onClick={() => setLayout("list")}
                aria-pressed={layout === "list"}
                className={cn("p-2", layout === "list" ? "bg-white/10 text-white" : "text-zinc-500")}
                aria-label="List view"
              >
                <List className="h-4 w-4" />
              </button>
            </div>
          </>
        }
      />

      {/* Breadcrumbs */}
      <nav aria-label="Breadcrumb" className="flex flex-wrap items-center gap-1 text-xs text-zinc-500">
        <button
          type="button"
          onClick={() => setFolderId(null)}
          className="inline-flex items-center gap-1 rounded px-1.5 py-1 hover:bg-white/5 hover:text-zinc-200"
        >
          <Home className="h-3.5 w-3.5" /> Root
        </button>
        {(listing.data?.breadcrumbs ?? []).map((crumb) => (
          <span key={crumb.id} className="inline-flex items-center gap-1">
            <ChevronRight className="h-3.5 w-3.5 text-zinc-700" />
            <button
              type="button"
              onClick={() => setFolderId(crumb.id)}
              className="rounded px-1.5 py-1 hover:bg-white/5 hover:text-zinc-200"
            >
              {crumb.name}
            </button>
          </span>
        ))}
      </nav>

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-0 flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter this folder…"
            className="pl-9"
            aria-label="Filter files"
          />
        </div>
        <Select value={sort} onChange={(e) => setSort(e.target.value)} aria-label="Sort" className="w-40">
          <option value="name_asc">Name A–Z</option>
          <option value="name_desc">Name Z–A</option>
          <option value="size_desc">Largest</option>
          <option value="size_asc">Smallest</option>
          <option value="created_desc">Newest</option>
        </Select>
      </div>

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

      {/* Bulk bar */}
      {selected.size > 0 && (
        <div className="sticky top-14 z-20 flex flex-wrap items-center gap-2 rounded-xl border border-amber-400/30 bg-ink-900/95 p-2.5 backdrop-blur">
          <span className="text-xs text-amber-200">{selected.size} selected</span>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            {canEncrypt && (
              <Button
                size="sm"
                variant="primary"
                loading={encryptMutation.isPending}
                onClick={() =>
                  void encryptMutation.mutate({ ids: [...selected], kind: "encrypt" })
                }
              >
                <Lock className="h-3.5 w-3.5" /> Encrypt in place
              </Button>
            )}
            {canDecrypt && (
              <Button
                size="sm"
                variant="outline"
                loading={encryptMutation.isPending}
                onClick={() =>
                  void encryptMutation.mutate({ ids: [...selected], kind: "decrypt" })
                }
              >
                <Unlock className="h-3.5 w-3.5" /> Decrypt in place
              </Button>
            )}
            <Button
              size="sm"
              variant="outline"
              onClick={() => setMoving({ kind: "file", id: "", name: `${selected.size} files` })}
            >
              Move
            </Button>
            <Button
              size="sm"
              variant="danger"
              onClick={() => setConfirmDelete({ kind: "bulk", ids: [...selected] })}
            >
              <Trash2 className="h-3.5 w-3.5" /> Delete
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
              <X className="h-3.5 w-3.5" /> Clear
            </Button>
          </div>
        </div>
      )}

      {listing.isLoading ? (
        <div className="grid place-items-center py-16">
          <Spinner />
        </div>
      ) : visibleFolders.length === 0 && visibleFiles.length === 0 ? (
        <EmptyState
          icon={<FolderIcon className="h-8 w-8" />}
          title={search ? "Nothing matches this filter" : "This folder is empty"}
          description={
            search
              ? "Clear the filter to see everything here."
              : "Add a library to index files that already exist on the server, or upload new ones."
          }
        />
      ) : layout === "grid" ? (
        <div className="space-y-5">
          {visibleFolders.length > 0 && (
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-6">
              {visibleFolders.map((folder) => (
                <FolderCard
                  key={folder.id}
                  folder={folder}
                  onOpen={() => setFolderId(folder.id)}
                  onMenu={() => setMenuFor(`folder:${folder.id}`)}
                />
              ))}
            </div>
          )}
          {visibleFiles.length > 0 && (
            <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-5">
              {visibleFiles.map((file) => (
                <FileGridCard
                  key={file.id}
                  file={file}
                  selected={selected.has(file.id)}
                  onSelect={toggleSelect}
                  onOpen={() => openFile(file)}
                  onMenu={() => setMenuFor(`file:${file.id}`)}
                />
              ))}
            </div>
          )}
        </div>
      ) : (
        <div className="surface overflow-hidden">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-white/5 text-[11px] uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="w-8 px-3 py-2.5">
                  <input
                    type="checkbox"
                    aria-label="Select all files"
                    checked={visibleFiles.length > 0 && selected.size === visibleFiles.length}
                    onChange={(e) =>
                      setSelected(
                        e.target.checked ? new Set(visibleFiles.map((f) => f.id)) : new Set(),
                      )
                    }
                    className="h-3.5 w-3.5 rounded border-white/30 bg-ink-900 accent-amber-400"
                  />
                </th>
                <th className="px-3 py-2.5">Name</th>
                <th className="hidden px-3 py-2.5 sm:table-cell">Type</th>
                <th className="hidden px-3 py-2.5 md:table-cell">Size</th>
                <th className="hidden px-3 py-2.5 lg:table-cell">Encryption</th>
                <th className="w-10 px-3 py-2.5" />
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {visibleFolders.map((folder) => (
                <tr key={folder.id} className="hover:bg-white/5">
                  <td className="px-3 py-2" />
                  <td className="px-3 py-2">
                    <button
                      type="button"
                      onClick={() => setFolderId(folder.id)}
                      className="inline-flex items-center gap-2 text-zinc-200 hover:text-white"
                    >
                      <FolderIcon className="h-4 w-4 text-amber-300" />
                      {folder.name}
                      {folder.missing && <Badge tone="red">Missing</Badge>}
                    </button>
                  </td>
                  <td className="hidden px-3 py-2 text-zinc-500 sm:table-cell">Folder</td>
                  <td className="hidden px-3 py-2 text-zinc-500 md:table-cell">—</td>
                  <td className="hidden px-3 py-2 lg:table-cell">—</td>
                  <td className="px-3 py-2">
                    <RowMenu
                      open={menuFor === `folder:${folder.id}`}
                      onOpenChange={(open) => setMenuFor(open ? `folder:${folder.id}` : null)}
                      items={[
                        {
                          label: "Rename",
                          icon: Pencil,
                          onSelect: () =>
                            setRenaming({ kind: "folder", id: folder.id, name: folder.name }),
                        },
                        {
                          label: "Move",
                          icon: ArrowUpDown,
                          onSelect: () =>
                            setMoving({ kind: "folder", id: folder.id, name: folder.name }),
                        },
                        {
                          label: "Delete",
                          icon: Trash2,
                          danger: true,
                          onSelect: () =>
                            setConfirmDelete({ kind: "folder", id: folder.id, name: folder.name }),
                        },
                      ]}
                    />
                  </td>
                </tr>
              ))}
              {visibleFiles.map((file) => (
                <tr key={file.id} className="hover:bg-white/5">
                  <td className="px-3 py-2">
                    <input
                      type="checkbox"
                      checked={selected.has(file.id)}
                      onChange={(e) => toggleSelect(file.id, e.target.checked)}
                      aria-label={`Select ${file.name}`}
                      className="h-3.5 w-3.5 rounded border-white/30 bg-ink-900 accent-amber-400"
                    />
                  </td>
                  <td className="px-3 py-2">
                    <button
                      type="button"
                      onClick={() => openFile(file)}
                      className="inline-flex max-w-[45vw] items-center gap-2 truncate text-zinc-200 hover:text-white"
                    >
                      <FileKindIcon file={file} />
                      <span className="truncate">{file.name}</span>
                      {file.missing && <Badge tone="red">Missing</Badge>}
                    </button>
                  </td>
                  <td className="hidden px-3 py-2 text-zinc-500 sm:table-cell">
                    {file.media_kind}
                  </td>
                  <td className="hidden px-3 py-2 text-zinc-500 md:table-cell">
                    {formatBytes(file.size_bytes)}
                  </td>
                  <td className="hidden px-3 py-2 lg:table-cell">
                    <Badge tone={encryptionLabel[file.encryption_state].tone}>
                      {encryptionLabel[file.encryption_state].text}
                    </Badge>
                  </td>
                  <td className="px-3 py-2">
                    <FileMenu
                      file={file}
                      open={menuFor === `file:${file.id}`}
                      onOpenChange={(open) => setMenuFor(open ? `file:${file.id}` : null)}
                      onRename={() =>
                        setRenaming({ kind: "file", id: file.id, name: file.name })
                      }
                      onMove={() => setMoving({ kind: "file", id: file.id, name: file.name })}
                      onDelete={() =>
                        setConfirmDelete({ kind: "file", id: file.id, name: file.name })
                      }
                      onEncrypt={() =>
                        void encryptMutation.mutate({ ids: [file.id], kind: "encrypt" })
                      }
                      onDecrypt={() =>
                        void encryptMutation.mutate({ ids: [file.id], kind: "decrypt" })
                      }
                      onDownload={() => {
                        window.location.href = file.download_url;
                      }}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Rename */}
      <RenameDialog
        target={renaming}
        onClose={() => setRenaming(null)}
        onSubmit={async (name) => {
          if (!renaming) return;
          await run(async () => {
            if (renaming.kind === "file") await files.rename(renaming.id, name);
            else await files.renameFolder(renaming.id, name);
          }, "Renamed.");
          setRenaming(null);
        }}
      />

      {/* New folder */}
      <NewFolderDialog
        open={creatingFolder}
        onClose={() => setCreatingFolder(false)}
        onSubmit={async (name) => {
          await run(() => files.createFolder(name, folderId), "Folder created.");
          setCreatingFolder(false);
        }}
      />

      {/* Move */}
      <MoveDialog
        target={moving}
        currentFolderId={folderId}
        onClose={() => setMoving(null)}
        onSubmit={async (targetFolderId) => {
          if (!moving) return;
          await run(async () => {
            if (moving.kind === "folder") {
              await files.moveFolder(moving.id, targetFolderId);
            } else if (moving.id === "") {
              await files.bulk("move", [...selected], targetFolderId);
              setSelected(new Set());
            } else {
              await files.move(moving.id, targetFolderId);
            }
          }, "Moved.");
          setMoving(null);
        }}
      />

      {/* Delete confirmation */}
      <Modal
        open={confirmDelete !== null}
        onClose={() => setConfirmDelete(null)}
        title="Delete permanently?"
        description="This removes the rows and the underlying files. Encrypted files are deleted as ciphertext; nothing is decrypted."
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirmDelete(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              loading={busy}
              onClick={async () => {
                if (!confirmDelete) return;
                await run(async () => {
                  if (confirmDelete.kind === "bulk") {
                    await files.bulk("delete", confirmDelete.ids);
                    setSelected(new Set());
                  } else if (confirmDelete.kind === "file") {
                    await files.remove(confirmDelete.id);
                  } else {
                    await files.deleteFolder(confirmDelete.id, true);
                  }
                }, "Deleted.");
                setConfirmDelete(null);
              }}
            >
              <Trash2 className="h-4 w-4" /> Delete
            </Button>
          </>
        }
      >
        <p className="text-sm text-zinc-300">
          {confirmDelete?.kind === "bulk"
            ? `${confirmDelete.ids.length} selected file(s) will be deleted.`
            : confirmDelete
              ? `“${confirmDelete.name}” will be deleted.`
              : ""}
        </p>
      </Modal>

      {/* Preview */}
      <Modal
        open={previewFile !== null}
        onClose={() => setSearchParams({})}
        title={previewFile?.name ?? "Preview"}
        wide
      >
        {previewFile && <PreviewBody file={previewFile} />}
      </Modal>
    </div>
  );
}

function FileKindIcon({ file }: { file: FileItem }) {
  if (file.media_kind === "video") return <Play className="h-4 w-4 text-amber-300" />;
  if (file.media_kind === "audio") return <FileText className="h-4 w-4 text-sky-300" />;
  if (file.media_kind === "image") return <FileText className="h-4 w-4 text-emerald-300" />;
  return <FileText className="h-4 w-4 text-zinc-500" />;
}

function FolderCard({
  folder,
  onOpen,
  onMenu,
}: {
  folder: FolderItem;
  onOpen: () => void;
  onMenu: () => void;
}) {
  return (
    <div className="group relative">
      <button
        type="button"
        onClick={onOpen}
        className="surface flex w-full items-center gap-2.5 p-3 text-left transition hover:bg-white/5"
      >
        <FolderIcon className="h-5 w-5 shrink-0 text-amber-300" />
        <span className="min-w-0 truncate text-sm text-zinc-200">{folder.name}</span>
        {folder.missing && <Badge tone="red">Missing</Badge>}
      </button>
      <button
        type="button"
        onClick={(e) => {
          e.stopPropagation();
          onMenu();
        }}
        aria-label={`Actions for ${folder.name}`}
        className="absolute right-1.5 top-1/2 -translate-y-1/2 rounded p-1.5 text-zinc-500 opacity-0 hover:bg-white/10 hover:text-white group-hover:opacity-100 focus:opacity-100"
      >
        <MoreVertical className="h-4 w-4" />
      </button>
    </div>
  );
}

function FileGridCard({
  file,
  selected,
  onSelect,
  onOpen,
  onMenu,
}: {
  file: FileItem;
  selected: boolean;
  onSelect: (id: string, checked: boolean) => void;
  onOpen: () => void;
  onMenu: () => void;
}) {
  return (
    <div className="group relative">
      <input
        type="checkbox"
        checked={selected}
        onChange={(e) => onSelect(file.id, e.target.checked)}
        aria-label={`Select ${file.name}`}
        className={cn(
          "absolute left-2 top-2 z-10 h-4 w-4 rounded border-white/30 bg-ink-900 accent-amber-400 transition",
          selected ? "opacity-100" : "opacity-0 group-hover:opacity-100 focus:opacity-100",
        )}
      />
      <button
        type="button"
        onClick={onOpen}
        className={cn("block w-full text-left", selected && "rounded-2xl ring-2 ring-amber-400 ring-offset-2 ring-offset-ink-950")}
      >
        <MediaThumbnail file={file} className="aspect-video w-full card-hover" />
        <p className="mt-2 truncate text-sm font-medium text-zinc-100">{file.name}</p>
        <p className="mt-0.5 flex items-center gap-1.5 text-[11px] text-zinc-500">
          <span>{formatBytes(file.size_bytes)}</span>
          {file.duration_ms ? <span>· {formatDuration(file.duration_ms)}</span> : null}
          {file.encryption_state === "encrypted" && (
            <span className="text-emerald-400/80">· Encrypted</span>
          )}
        </p>
      </button>
      <button
        type="button"
        onClick={onMenu}
        aria-label={`Actions for ${file.name}`}
        className="absolute right-1.5 top-1.5 rounded bg-black/50 p-1.5 text-zinc-300 opacity-0 backdrop-blur hover:text-white group-hover:opacity-100 focus:opacity-100"
      >
        <MoreVertical className="h-4 w-4" />
      </button>
    </div>
  );
}

interface MenuItem {
  label: string;
  icon: typeof Pencil;
  onSelect: () => void;
  danger?: boolean;
  disabled?: boolean;
}

function RowMenu({
  open,
  onOpenChange,
  items,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  items: MenuItem[];
}) {
  return (
    <div className="relative">
      <button
        type="button"
        onClick={() => onOpenChange(!open)}
        aria-label="Actions"
        aria-haspopup="menu"
        aria-expanded={open}
        className="rounded p-1.5 text-zinc-500 hover:bg-white/10 hover:text-white"
      >
        <MoreVertical className="h-4 w-4" />
      </button>
      {open && (
        <MenuList items={items} onClose={() => onOpenChange(false)} />
      )}
    </div>
  );
}

function MenuList({ items, onClose }: { items: MenuItem[]; onClose: () => void }) {
  const ref = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    const onDown = (event: MouseEvent) => {
      if (ref.current && !ref.current.contains(event.target as Node)) onClose();
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [onClose]);
  return (
    <div
      ref={ref}
      role="menu"
      className="absolute right-0 z-40 mt-1 w-48 overflow-hidden rounded-xl border border-white/10 bg-ink-850 py-1 shadow-cinematic"
    >
      {items.map((item) => {
        const Icon = item.icon;
        return (
          <button
            key={item.label}
            type="button"
            role="menuitem"
            disabled={item.disabled}
            onClick={() => {
              item.onSelect();
              onClose();
            }}
            className={cn(
              "flex w-full items-center gap-2 px-3 py-2 text-left text-xs hover:bg-white/5 disabled:opacity-40",
              item.danger ? "text-red-300" : "text-zinc-200",
            )}
          >
            <Icon className="h-3.5 w-3.5" />
            {item.label}
          </button>
        );
      })}
    </div>
  );
}

function FileMenu({
  file,
  open,
  onOpenChange,
  onRename,
  onMove,
  onDelete,
  onEncrypt,
  onDecrypt,
  onDownload,
}: {
  file: FileItem;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onRename: () => void;
  onMove: () => void;
  onDelete: () => void;
  onEncrypt: () => void;
  onDecrypt: () => void;
  onDownload: () => void;
}) {
  const items: MenuItem[] = [
    { label: "Download", icon: Download, onSelect: onDownload },
    { label: "Rename", icon: Pencil, onSelect: onRename },
    { label: "Move", icon: ArrowUpDown, onSelect: onMove },
  ];
  if (file.library_id) {
    if (file.encryption_state === "plaintext") {
      items.push({ label: "Encrypt in place", icon: Lock, onSelect: onEncrypt });
    } else if (file.encryption_state === "encrypted") {
      items.push({ label: "Decrypt in place", icon: Unlock, onSelect: onDecrypt });
    }
  }
  items.push({ label: "Delete", icon: Trash2, onSelect: onDelete, danger: true });
  return <RowMenu open={open} onOpenChange={onOpenChange} items={items} />;
}

function RenameDialog({
  target,
  onClose,
  onSubmit,
}: {
  target: { kind: "file" | "folder"; id: string; name: string } | null;
  onClose: () => void;
  onSubmit: (name: string) => Promise<void>;
}) {
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setName(target?.name ?? "");
  }, [target]);
  return (
    <Modal
      open={target !== null}
      onClose={onClose}
      title={target?.kind === "folder" ? "Rename folder" : "Rename file"}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={busy}
            disabled={!name.trim() || name === target?.name}
            onClick={async () => {
              setBusy(true);
              try {
                await onSubmit(name.trim());
              } finally {
                setBusy(false);
              }
            }}
          >
            Rename
          </Button>
        </>
      }
    >
      <Field label="New name">
        <Input
          value={name}
          onChange={(e) => setName(e.target.value)}
          autoFocus
          onKeyDown={(e) => {
            if (e.key === "Enter" && name.trim()) {
              e.preventDefault();
              void onSubmit(name.trim());
            }
          }}
        />
      </Field>
    </Modal>
  );
}

function NewFolderDialog({
  open,
  onClose,
  onSubmit,
}: {
  open: boolean;
  onClose: () => void;
  onSubmit: (name: string) => Promise<void>;
}) {
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (open) setName("");
  }, [open]);
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="New folder"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={busy}
            disabled={!name.trim()}
            onClick={async () => {
              setBusy(true);
              try {
                await onSubmit(name.trim());
              } finally {
                setBusy(false);
              }
            }}
          >
            Create
          </Button>
        </>
      }
    >
      <Field label="Folder name" hint="Created inside the current folder, on disk.">
        <Input value={name} onChange={(e) => setName(e.target.value)} autoFocus />
      </Field>
    </Modal>
  );
}

function MoveDialog({
  target,
  currentFolderId,
  onClose,
  onSubmit,
}: {
  target: { kind: "file" | "folder"; id: string; name: string } | null;
  currentFolderId: string | null;
  onClose: () => void;
  onSubmit: (targetFolderId: string | null) => Promise<void>;
}) {
  const [destination, setDestination] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const folders = useQuery({
    queryKey: ["folder", "move-options", currentFolderId],
    queryFn: () => files.folder(currentFolderId),
    enabled: target !== null,
  });
  useEffect(() => {
    setDestination(currentFolderId);
  }, [currentFolderId, target]);
  return (
    <Modal
      open={target !== null}
      onClose={onClose}
      title="Move"
      description="Files stay inside their own library. Moving renames the real file on disk."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={busy}
            onClick={async () => {
              setBusy(true);
              try {
                await onSubmit(destination);
              } finally {
                setBusy(false);
              }
            }}
          >
            Move here
          </Button>
        </>
      }
    >
      <Field label="Destination folder">
        <Select
          value={destination ?? "__root__"}
          onChange={(e) => setDestination(e.target.value === "__root__" ? null : e.target.value)}
        >
          <option value="__root__">Root</option>
          {(folders.data?.folders ?? [])
            .filter((f) => !(target?.kind === "folder" && f.id === target.id))
            .map((folder) => (
              <option key={folder.id} value={folder.id}>
                {folder.name}
              </option>
            ))}
        </Select>
      </Field>
      {folders.data && folders.data.breadcrumbs.length > 0 && (
        <p className="mt-2 text-[11px] text-zinc-500">
          Browsing inside:{" "}
          {folders.data.breadcrumbs.map((b) => b.name).join(" / ")}
        </p>
      )}
    </Modal>
  );
}

function PreviewBody({ file }: { file: FileItem }) {
  const [url, setUrl] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);
  const isImage = isImageName(file.name) || file.media_kind === "image";

  useEffect(() => {
    if (!isImage) return;
    const controller = new AbortController();
    let objectUrl: string | null = null;
    fetch(file.stream_url, { credentials: "same-origin", signal: controller.signal })
      .then((response) => {
        if (!response.ok) throw new Error("preview failed");
        return response.blob();
      })
      .then((blob) => {
        if (controller.signal.aborted) return;
        objectUrl = URL.createObjectURL(blob);
        setUrl(objectUrl);
      })
      .catch(() => setFailed(true));
    return () => {
      controller.abort();
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [file.stream_url, isImage]);

  return (
    <div className="space-y-3">
      {isImage ? (
        failed ? (
          <p className="text-xs text-zinc-500">This image could not be decoded.</p>
        ) : url ? (
          <img src={url} alt={file.name} className="max-h-[60vh] w-full rounded-xl object-contain" />
        ) : (
          <div className="grid h-40 place-items-center">
            <Spinner />
          </div>
        )
      ) : (
        <p className="text-xs text-zinc-400">
          No inline preview for this file type. Use Download, or open it in the player if it is
          playable.
        </p>
      )}
      <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-[11px]">
        <div>
          <dt className="text-zinc-500">Size</dt>
          <dd className="text-zinc-300">{formatBytes(file.size_bytes)}</dd>
        </div>
        <div>
          <dt className="text-zinc-500">Type</dt>
          <dd className="truncate text-zinc-300">{file.mime_type}</dd>
        </div>
        <div>
          <dt className="text-zinc-500">Encryption</dt>
          <dd className="text-zinc-300">{encryptionLabel[file.encryption_state].text}</dd>
        </div>
        <div>
          <dt className="text-zinc-500">Library</dt>
          <dd className="text-zinc-300">{file.library}</dd>
        </div>
      </dl>
    </div>
  );
}
