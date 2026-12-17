/**
 * Virtual disk management.
 *
 * A virtual disk is a single ext4 image file on the host that is loop-mounted
 * and exposed as a normal library. Two allocation modes are offered: `sparse`
 * (the file starts small and grows as media is added) and `full` (the whole
 * capacity is reserved on the host up front).
 */
import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  Database,
  HardDrive,
  Link2,
  Link2Off,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
  TrendingUp,
} from "lucide-react";
import {
  ApiError,
  virtualDisks,
  type CreateVirtualDiskRequest,
  type VirtualDisk,
} from "@/lib/api";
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
  Select,
  Spinner,
  Switch,
} from "@/components/ui";

const MIB = 1024 * 1024;
const MIN_MIB = 64;
const MAX_MIB = 16 * 1024 * 1024; // 16 TiB

type PresetId = "sparse" | "full";

interface PresetOption {
  id: PresetId;
  label: string;
  description: string;
}

const PRESETS: PresetOption[] = [
  {
    id: "sparse",
    label: "Shared / dynamic",
    description:
      "The image file starts nearly empty and grows as media is added. Best when several disks share one host drive.",
  },
  {
    id: "full",
    label: "Fully allocated",
    description:
      "The whole capacity is reserved on the host immediately, so the disk can never run out of host space mid-write.",
  },
];

function stateBadge(disk: VirtualDisk) {
  if (disk.mounted) return <Badge tone="green">Mounted</Badge>;
  if (disk.state === "error") return <Badge tone="red">Error</Badge>;
  if (disk.state === "creating") return <Badge tone="amber">Creating</Badge>;
  return <Badge tone="neutral">Unmounted</Badge>;
}

function usagePercent(disk: VirtualDisk): number {
  if (disk.filesystem_total_bytes <= 0) return 0;
  return Math.min(
    100,
    (disk.used_bytes / disk.filesystem_total_bytes) * 100,
  );
}

export function VirtualDisksPage() {
  const queryClient = useQueryClient();
  const [creating, setCreating] = useState(false);
  const [deleting, setDeleting] = useState<VirtualDisk | null>(null);
  const [resizing, setResizing] = useState<VirtualDisk | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const list = useQuery({
    queryKey: ["virtual-disks"],
    queryFn: ({ signal }) => virtualDisks.list(signal),
    refetchInterval: (query) => {
      const data = query.state.data;
      return data?.items.some((disk) => disk.state === "creating") ? 2000 : false;
    },
  });

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 6000);
    return () => window.clearTimeout(timer);
  }, [notice]);

  const invalidate = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["virtual-disks"] }),
      queryClient.invalidateQueries({ queryKey: ["libraries"] }),
      queryClient.invalidateQueries({ queryKey: ["files"] }),
      queryClient.invalidateQueries({ queryKey: ["storage"] }),
    ]);
  };

  async function runAction(
    disk: VirtualDisk,
    action: () => Promise<unknown>,
    success: string,
  ) {
    setBusyId(disk.id);
    setError(null);
    try {
      await action();
      setNotice(success);
      await invalidate();
    } catch (e) {
      setError(
        e instanceof ApiError ? e.message : "The operation could not be completed.",
      );
    } finally {
      setBusyId(null);
    }
  }

  const capabilities = list.data?.capabilities;
  const items = useMemo(() => list.data?.items ?? [], [list.data]);
  const totalCapacity = useMemo(
    () => items.reduce((sum, disk) => sum + disk.capacity_bytes, 0),
    [items],
  );
  const totalUsed = useMemo(
    () => items.reduce((sum, disk) => sum + disk.used_bytes, 0),
    [items],
  );

  return (
    <div className="space-y-5">
      <PageHeader
        title="Virtual Disks"
        subtitle="Create an ext4 disk image on any folder the server can write, then mount it as a library. Media inside behaves like a normal disk."
        icon={<Database className="h-5 w-5" />}
        actions={
          <Button variant="primary" size="sm" onClick={() => setCreating(true)}>
            <Plus className="h-4 w-4" /> New disk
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

      {capabilities && !capabilities.helper_available && (
        <InfoBanner tone="warn" icon={<ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />}>
          The privileged disk helper is not running, so disks can be created, resized and
          deleted but not mounted. Install <code>amo-vault-disk-helper</code> (see
          INSTALLATION.md) and restart the service.
        </InfoBanner>
      )}
      {capabilities && capabilities.helper_available && !capabilities.loop_available && (
        <InfoBanner tone="warn" icon={<AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />}>
          The host has no free loop devices. Free one with <code>losetup -f</code> or raise
          <code> max_loop</code> before mounting a disk.
        </InfoBanner>
      )}

      {items.length > 0 && (
        <div className="grid gap-3 sm:grid-cols-3">
          <Card className="space-y-1">
            <p className="text-[11px] uppercase tracking-wider text-zinc-500">Disks</p>
            <p className="text-xl font-semibold text-white">{items.length}</p>
          </Card>
          <Card className="space-y-1">
            <p className="text-[11px] uppercase tracking-wider text-zinc-500">
              Total capacity
            </p>
            <p className="text-xl font-semibold text-white">{formatBytes(totalCapacity)}</p>
          </Card>
          <Card className="space-y-1">
            <p className="text-[11px] uppercase tracking-wider text-zinc-500">Used</p>
            <p className="text-xl font-semibold text-white">{formatBytes(totalUsed)}</p>
          </Card>
        </div>
      )}

      {list.isLoading ? (
        <div className="grid place-items-center py-16">
          <Spinner />
        </div>
      ) : items.length === 0 ? (
        <EmptyState
          icon={<HardDrive className="h-8 w-8" />}
          title="No virtual disks yet"
          description="Create an ext4 image such as /mnt/data/enc/vault.img. It is formatted, mounted and added as a library you can browse and upload to."
          action={
            <Button variant="primary" onClick={() => setCreating(true)}>
              <Plus className="h-4 w-4" /> Create your first disk
            </Button>
          }
        />
      ) : (
        <div className="grid gap-3 lg:grid-cols-2">
          {items.map((disk) => (
            <Card key={disk.id} className="space-y-3">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <HardDrive className="h-4 w-4 shrink-0 text-amber-300" />
                    <h2 className="truncate text-sm font-semibold text-white">{disk.name}</h2>
                    {stateBadge(disk)}
                    <Badge tone={disk.allocation === "full" ? "blue" : "neutral"}>
                      {disk.allocation === "full" ? "Fully allocated" : "Shared"}
                    </Badge>
                  </div>
                  <p className="mt-1 break-all font-mono text-[11px] text-zinc-500">
                    {disk.image_path}
                  </p>
                  {disk.mounted && disk.loop_device && (
                    <p className="mt-0.5 font-mono text-[11px] text-zinc-600">
                      {disk.loop_device} → {disk.mount_path}
                    </p>
                  )}
                </div>
                <Switch
                  checked={disk.mounted}
                  disabled={busyId === disk.id || disk.state === "error"}
                  onChange={(next) =>
                    void runAction(
                      disk,
                      () =>
                        next
                          ? virtualDisks.mount(disk.id)
                          : virtualDisks.unmount(disk.id),
                      next ? "Disk mounted." : "Disk unmounted.",
                    )
                  }
                  label={disk.mounted ? `Unmount ${disk.name}` : `Mount ${disk.name}`}
                />
              </div>

              <div>
                <div className="mb-1 flex justify-between text-[11px] text-zinc-500">
                  <span>
                    {formatBytes(disk.used_bytes)} of{" "}
                    {formatBytes(disk.filesystem_total_bytes || disk.capacity_bytes)} used
                  </span>
                  <span>{usagePercent(disk).toFixed(0)}%</span>
                </div>
                <ProgressBar value={usagePercent(disk)} />
                <div className="mt-1 flex justify-between text-[11px] text-zinc-600">
                  <span>Host file: {formatBytes(disk.allocated_bytes)}</span>
                  <span>
                    Free:{" "}
                    {formatBytes(
                      disk.filesystem_free_bytes ||
                        Math.max(0, disk.capacity_bytes - disk.used_bytes),
                    )}
                  </span>
                </div>
              </div>

              {disk.error && (
                <p className="rounded-lg border border-red-500/30 bg-red-500/10 px-2.5 py-1.5 text-[11px] text-red-200">
                  {disk.error}
                </p>
              )}

              <div className="flex flex-wrap items-center gap-2 border-t border-white/5 pt-3">
                <span className="text-[11px] text-zinc-500">
                  {disk.mounted
                    ? `Mounted ${formatRelative(disk.last_mounted_at)}`
                    : "Not mounted"}
                </span>
                <div className="ml-auto flex gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    loading={busyId === disk.id}
                    onClick={() => void runAction(disk, () => virtualDisks.mount(disk.id), "Disk mounted.")}
                  >
                    <Link2 className="h-3.5 w-3.5" /> Mount
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={!disk.mounted || busyId === disk.id}
                    onClick={() =>
                      void runAction(disk, () => virtualDisks.unmount(disk.id), "Disk unmounted.")
                    }
                  >
                    <Link2Off className="h-3.5 w-3.5" /> Unmount
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={disk.mounted || busyId === disk.id}
                    onClick={() => setResizing(disk)}
                    aria-label={`Resize ${disk.name}`}
                  >
                    <TrendingUp className="h-3.5 w-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={busyId === disk.id}
                    onClick={() => setDeleting(disk)}
                    aria-label={`Delete ${disk.name}`}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}

      <div className="flex items-center gap-2 text-[11px] text-zinc-600">
        <Button
          size="sm"
          variant="ghost"
          onClick={() => void invalidate()}
          aria-label="Refresh disk list"
        >
          <RefreshCw className="h-3.5 w-3.5" /> Refresh
        </Button>
        {capabilities && (
          <span className="truncate font-mono">
            mounts: {capabilities.mounts_dir} · images: {capabilities.disks_dir}
          </span>
        )}
      </div>

      <CreateDiskDialog
        open={creating}
        defaultDir={capabilities?.disks_dir ?? ""}
        onClose={() => setCreating(false)}
        onCreated={async (name) => {
          setCreating(false);
          setNotice(`Disk “${name}” created and added as a library.`);
          await invalidate();
        }}
      />

      <ResizeDiskDialog
        disk={resizing}
        onClose={() => setResizing(null)}
        onDone={async () => {
          setResizing(null);
          setNotice("Disk resized.");
          await invalidate();
        }}
      />

      <DeleteDiskDialog
        disk={deleting}
        onClose={() => setDeleting(null)}
        onDone={async (deletedImage) => {
          setDeleting(null);
          setNotice(
            deletedImage
              ? "Disk and image file deleted."
              : "Disk removed. The image file was kept on the host.",
          );
          await invalidate();
        }}
      />
    </div>
  );
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

function CreateDiskDialog({
  open,
  defaultDir,
  onClose,
  onCreated,
}: {
  open: boolean;
  defaultDir: string;
  onClose: () => void;
  onCreated: (name: string) => Promise<void>;
}) {
  const [name, setName] = useState("");
  const [directory, setDirectory] = useState(defaultDir);
  const [fileName, setFileName] = useState("vault.img");
  const [size, setSize] = useState("64");
  const [unit, setUnit] = useState<"MiB" | "GiB" | "TiB">("GiB");
  const [preset, setPreset] = useState<PresetId>("sparse");
  const [autoMount, setAutoMount] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    setName("");
    setDirectory(defaultDir);
    setFileName("vault.img");
    setSize("64");
    setUnit("GiB");
    setPreset("sparse");
    setAutoMount(true);
    setError(null);
  }, [open, defaultDir]);

  const capacityBytes = useMemo(() => {
    const value = Number.parseFloat(size);
    if (!Number.isFinite(value) || value <= 0) return 0;
    const factor =
      unit === "MiB" ? MIB : unit === "GiB" ? MIB * 1024 : MIB * 1024 * 1024;
    return Math.round(value * factor);
  }, [size, unit]);

  const tooSmall = capacityBytes > 0 && capacityBytes < MIN_MIB * MIB;
  const tooLarge = capacityBytes > MAX_MIB * MIB;
  const imagePath = `${directory.replace(/\/+$/, "")}/${fileName}`;
  const validName = name.trim().length > 0;
  const validFile = /\.img$/i.test(fileName) && !fileName.includes("/");

  async function submit() {
    setError(null);
    if (!validName) {
      setError("Give the disk a name.");
      return;
    }
    if (!directory.startsWith("/")) {
      setError("The folder must be an absolute path, for example /mnt/data/enc.");
      return;
    }
    if (!validFile) {
      setError("The image file name must end in .img and cannot contain a slash.");
      return;
    }
    if (capacityBytes <= 0) {
      setError("Enter a capacity.");
      return;
    }
    if (tooSmall) {
      setError(`The minimum capacity is ${MIN_MIB} MiB.`);
      return;
    }
    if (tooLarge) {
      setError("The maximum capacity is 16 TiB.");
      return;
    }
    const request: CreateVirtualDiskRequest = {
      name: name.trim(),
      image_path: imagePath,
      capacity_bytes: capacityBytes,
      allocation: preset,
      auto_mount: autoMount,
    };
    setBusy(true);
    try {
      const disk = await virtualDisks.create(request);
      await onCreated(disk.name);
    } catch (e) {
      setError(
        e instanceof ApiError ? e.message : "The disk could not be created.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Create virtual disk"
      description="A single ext4 image file on the host, mounted as its own disk and exposed as a library."
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button variant="primary" loading={busy} onClick={() => void submit()}>
            Create disk
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Field label="Name" hint="Shown in the sidebar and as the library name.">
          <Input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Encrypted media"
            autoFocus
          />
        </Field>

        <div className="grid gap-3 sm:grid-cols-[1fr_auto]">
          <Field
            label="Folder on the host"
            hint="Any folder the service account can write, including an exFAT or NTFS mount."
          >
            <Input
              value={directory}
              onChange={(e) => setDirectory(e.target.value)}
              placeholder="/mnt/data/enc"
              spellCheck={false}
              className="font-mono text-xs"
            />
          </Field>
          <Field label="File name" hint="Must end in .img.">
            <Input
              value={fileName}
              onChange={(e) => setFileName(e.target.value)}
              placeholder="vault.img"
              spellCheck={false}
              className="font-mono text-xs"
            />
          </Field>
        </div>
        <p className="break-all rounded-lg bg-white/5 px-2.5 py-1.5 font-mono text-[11px] text-zinc-400">
          {imagePath}
        </p>

        <div className="grid gap-3 sm:grid-cols-[1fr_auto]">
          <Field
            label="Capacity"
            hint={
              tooSmall
                ? `Minimum ${MIN_MIB} MiB.`
                : tooLarge
                  ? "Maximum 16 TiB."
                  : undefined
            }
            error={tooSmall || tooLarge ? "Capacity is outside the allowed range." : null}
          >
            <Input
              type="number"
              min={1}
              step="1"
              value={size}
              onChange={(e) => setSize(e.target.value)}
              inputMode="decimal"
            />
          </Field>
          <Field label="Unit">
            <Select value={unit} onChange={(e) => setUnit(e.target.value as typeof unit)}>
              <option value="MiB">MiB</option>
              <option value="GiB">GiB</option>
              <option value="TiB">TiB</option>
            </Select>
          </Field>
        </div>

        <div className="space-y-2">
          <p className="label">Allocation</p>
          {PRESETS.map((option) => (
            <button
              key={option.id}
              type="button"
              onClick={() => setPreset(option.id)}
              className={
                "w-full rounded-xl border px-3 py-2.5 text-left transition-colors " +
                (preset === option.id
                  ? "border-amber-400/60 bg-amber-400/10"
                  : "border-white/10 bg-white/[0.02] hover:border-white/20")
              }
            >
              <span className="flex items-center gap-2 text-xs font-medium text-white">
                {option.id === "full" ? (
                  <HardDrive className="h-3.5 w-3.5 text-sky-300" />
                ) : (
                  <TrendingUp className="h-3.5 w-3.5 text-amber-300" />
                )}
                {option.label}
              </span>
              <span className="mt-1 block text-[11px] leading-relaxed text-zinc-400">
                {option.description}
              </span>
            </button>
          ))}
        </div>

        <label className="flex items-center justify-between gap-3 rounded-xl border border-white/10 px-3 py-2.5">
          <span>
            <span className="block text-xs font-medium text-zinc-200">Mount at startup</span>
            <span className="block text-[11px] text-zinc-500">
              Attach this disk automatically when the server starts.
            </span>
          </span>
          <Switch
            checked={autoMount}
            onChange={setAutoMount}
            label="Mount at startup"
          />
        </label>

        {error && (
          <p className="rounded-lg border border-red-500/30 bg-red-500/10 px-2.5 py-1.5 text-[11px] text-red-200">
            {error}
          </p>
        )}
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// Resize
// ---------------------------------------------------------------------------

function ResizeDiskDialog({
  disk,
  onClose,
  onDone,
}: {
  disk: VirtualDisk | null;
  onClose: () => void;
  onDone: () => Promise<void>;
}) {
  const [size, setSize] = useState("");
  const [unit, setUnit] = useState<"MiB" | "GiB">("GiB");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!disk) return;
    const gib = disk.capacity_bytes / (MIB * 1024);
    setSize(gib >= 1 ? String(Math.round(gib)) : String(Math.round(disk.capacity_bytes / MIB)));
    setUnit(gib >= 1 ? "GiB" : "MiB");
    setError(null);
  }, [disk]);

  const capacityBytes = useMemo(() => {
    const value = Number.parseFloat(size);
    if (!Number.isFinite(value) || value <= 0) return 0;
    return Math.round(value * (unit === "MiB" ? MIB : MIB * 1024));
  }, [size, unit]);

  if (!disk) return null;

  async function submit() {
    setError(null);
    if (capacityBytes <= 0) {
      setError("Enter a capacity.");
      return;
    }
    setBusy(true);
    try {
      await virtualDisks.resize(disk!.id, capacityBytes);
      await onDone();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "The disk could not be resized.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open
      onClose={onClose}
      title={`Resize “${disk.name}”`}
      description="The disk must stay unmounted. Growing is instant; shrinking first moves data so nothing is cut off."
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button variant="primary" loading={busy} onClick={() => void submit()}>
            Resize
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <p className="text-[11px] text-zinc-500">
          Current capacity: <span className="text-zinc-300">{formatBytes(disk.capacity_bytes)}</span>
          {" · "}used{" "}
          <span className="text-zinc-300">{formatBytes(disk.used_bytes)}</span>
        </p>
        <div className="grid gap-3 sm:grid-cols-[1fr_auto]">
          <Field label="New capacity">
            <Input
              type="number"
              min={1}
              value={size}
              onChange={(e) => setSize(e.target.value)}
              inputMode="decimal"
            />
          </Field>
          <Field label="Unit">
            <Select value={unit} onChange={(e) => setUnit(e.target.value as typeof unit)}>
              <option value="MiB">MiB</option>
              <option value="GiB">GiB</option>
            </Select>
          </Field>
        </div>
        {capacityBytes > 0 && capacityBytes < disk.used_bytes && (
          <p className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-200">
            That is smaller than the data already stored. The resize will be refused.
          </p>
        )}
        {error && (
          <p className="rounded-lg border border-red-500/30 bg-red-500/10 px-2.5 py-1.5 text-[11px] text-red-200">
            {error}
          </p>
        )}
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

function DeleteDiskDialog({
  disk,
  onClose,
  onDone,
}: {
  disk: VirtualDisk | null;
  onClose: () => void;
  onDone: (deletedImage: boolean) => Promise<void>;
}) {
  const [deleteImage, setDeleteImage] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!disk) return;
    setDeleteImage(true);
    setError(null);
  }, [disk]);

  if (!disk) return null;

  async function submit() {
    setError(null);
    setBusy(true);
    try {
      await virtualDisks.remove(disk!.id, deleteImage);
      await onDone(deleteImage);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "The disk could not be deleted.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open
      onClose={onClose}
      title={`Delete “${disk.name}”?`}
      description="The disk is unmounted and its library entry is removed. This cannot be undone."
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button variant="danger" loading={busy} onClick={() => void submit()}>
            <Trash2 className="h-4 w-4" /> Delete disk
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <p className="break-all rounded-lg bg-white/5 px-2.5 py-1.5 font-mono text-[11px] text-zinc-400">
          {disk.image_path}
        </p>
        <label className="flex items-center justify-between gap-3 rounded-xl border border-white/10 px-3 py-2.5">
          <span>
            <span className="block text-xs font-medium text-zinc-200">
              Also delete the image file
            </span>
            <span className="block text-[11px] text-zinc-500">
              Turn this off to keep the ext4 image on the host for manual recovery.
            </span>
          </span>
          <Switch
            checked={deleteImage}
            onChange={setDeleteImage}
            label="Delete the image file"
          />
        </label>
        {error && (
          <p className="rounded-lg border border-red-500/30 bg-red-500/10 px-2.5 py-1.5 text-[11px] text-red-200">
            {error}
          </p>
        )}
      </div>
    </Modal>
  );
}
