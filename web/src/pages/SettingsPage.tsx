/**
 * Settings: security, streaming, transcoding, sessions, storage verification,
 * theme, and vault maintenance. Every control maps to a real endpoint; nothing
 * here is decorative.
 */
import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  HardDrive,
  KeyRound,
  Lock,
  Monitor,
  Moon,
  RefreshCw,
  Server,
  ShieldCheck,
  Sun,
  Trash2,
  Users,
  XCircle,
} from "lucide-react";
import {
  ApiError,
  auth,
  settings as settingsApi,
  type ConsistencyReport,
  type Settings,
  type UpdateSettingsRequest,
} from "@/lib/api";
import { formatBytes, formatDate, formatRelative } from "@/lib/utils";
import { PageHeader, InfoBanner } from "@/components/layout";
import {
  Badge,
  Button,
  Card,
  CopyButton,
  Field,
  Input,
  Modal,
  ProgressBar,
  Select,
  Spinner,
  Switch,
} from "@/components/ui";
import { useAuth } from "@/lib/auth";

type Theme = "dark" | "light" | "system";

function applyTheme(theme: Theme) {
  const root = document.documentElement;
  const light =
    theme === "light" ||
    (theme === "system" && window.matchMedia("(prefers-color-scheme: light)").matches);
  root.classList.toggle("light", light);
  root.classList.toggle("dark", !light);
}

export function SettingsPage() {
  const queryClient = useQueryClient();
  const { refresh } = useAuth();
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [theme, setTheme] = useState<Theme>(
    () => (localStorage.getItem("amo-theme") as Theme | null) ?? "dark",
  );

  const settingsQuery = useQuery({
    queryKey: ["settings"],
    queryFn: () => settingsApi.get(),
  });
  const about = useQuery({
    queryKey: ["settings", "about"],
    queryFn: () => settingsApi.about(),
  });
  const sessions = useQuery({
    queryKey: ["settings", "sessions"],
    queryFn: () => settingsApi.sessions(),
  });

  const [draft, setDraft] = useState<UpdateSettingsRequest>({});
  const [passwordOpen, setPasswordOpen] = useState(false);
  const [rotateOpen, setRotateOpen] = useState(false);
  const [recoveryOpen, setRecoveryOpen] = useState(false);
  const [verifyOpen, setVerifyOpen] = useState(false);
  const [report, setReport] = useState<ConsistencyReport | null>(null);
  const [verifying, setVerifying] = useState(false);

  useEffect(() => {
    applyTheme(theme);
    localStorage.setItem("amo-theme", theme);
  }, [theme]);

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 6000);
    return () => window.clearTimeout(timer);
  }, [notice]);

  async function save(patch: UpdateSettingsRequest) {
    setSaving(true);
    setError(null);
    try {
      const updated = await settingsApi.update(patch);
      queryClient.setQueryData(["settings"], updated);
      setDraft({});
      setNotice("Settings saved.");
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Settings could not be saved.");
    } finally {
      setSaving(false);
    }
  }

  const data: Settings | undefined = settingsQuery.data;

  if (settingsQuery.isLoading || !data) {
    return (
      <div className="grid place-items-center py-24">
        <Spinner />
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="Settings"
        subtitle="Security, streaming limits, storage health, and appearance."
        icon={<Server className="h-5 w-5" />}
        actions={
          <Button
            variant="outline"
            size="sm"
            loading={settingsQuery.isFetching}
            onClick={() => void settingsQuery.refetch()}
          >
            <RefreshCw className="h-4 w-4" /> Refresh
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

      <div className="grid gap-4 lg:grid-cols-2">
        {/* Security */}
        <Card className="space-y-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-200">
            <ShieldCheck className="h-4 w-4 text-amber-300" /> Security
          </h2>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-[11px]">
            <div>
              <dt className="text-zinc-500">Key version</dt>
              <dd className="text-zinc-200">{data.security.key_version}</dd>
            </div>
            <div>
              <dt className="text-zinc-500">Format version</dt>
              <dd className="text-zinc-200">v{data.security.format_version}</dd>
            </div>
            <div>
              <dt className="text-zinc-500">Vault unlocked</dt>
              <dd className={data.security.unlocked ? "text-emerald-300" : "text-amber-300"}>
                {data.security.unlocked ? "Yes" : "No"}
              </dd>
            </div>
            <div>
              <dt className="text-zinc-500">Recovery key</dt>
              <dd className={data.security.recovery_configured ? "text-emerald-300" : "text-red-300"}>
                {data.security.recovery_configured ? "Configured" : "Not configured"}
              </dd>
            </div>
            <div>
              <dt className="text-zinc-500">Argon2id ops</dt>
              <dd className="text-zinc-200">{data.security.kdf_opslimit}</dd>
            </div>
            <div>
              <dt className="text-zinc-500">Argon2id memory</dt>
              <dd className="text-zinc-200">{formatBytes(data.security.kdf_memlimit)}</dd>
            </div>
          </dl>
          <div className="flex flex-wrap gap-2 border-t border-white/5 pt-3">
            <Button size="sm" variant="outline" onClick={() => setPasswordOpen(true)}>
              <KeyRound className="h-3.5 w-3.5" /> Change password
            </Button>
            <Button size="sm" variant="outline" onClick={() => setRotateOpen(true)}>
              <RefreshCw className="h-3.5 w-3.5" /> Rotate master key
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setRecoveryOpen(true)}>
              <Lock className="h-3.5 w-3.5" /> New recovery key
            </Button>
          </div>
        </Card>

        {/* Appearance */}
        <Card className="space-y-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-200">
            <Sun className="h-4 w-4 text-amber-300" /> Appearance
          </h2>
          <div className="grid grid-cols-3 gap-2">
            {(
              [
                { value: "dark", label: "Dark", icon: Moon },
                { value: "light", label: "Light", icon: Sun },
                { value: "system", label: "System", icon: Monitor },
              ] as const
            ).map((option) => {
              const Icon = option.icon;
              return (
                <button
                  key={option.value}
                  type="button"
                  onClick={() => setTheme(option.value)}
                  aria-pressed={theme === option.value}
                  className={
                    theme === option.value
                      ? "flex flex-col items-center gap-1.5 rounded-xl border border-amber-400/50 bg-amber-400/10 p-3 text-amber-200"
                      : "flex flex-col items-center gap-1.5 rounded-xl border border-white/10 p-3 text-zinc-400 hover:bg-white/5"
                  }
                >
                  <Icon className="h-4 w-4" />
                  <span className="text-[11px]">{option.label}</span>
                </button>
              );
            })}
          </div>
          <p className="text-[11px] leading-relaxed text-zinc-500">
            The dark theme is the default cinematic look. The choice is stored in this browser
            only; the server theme setting is separate.
          </p>
          <div className="flex items-center justify-between gap-3 border-t border-white/5 pt-3">
            <div>
              <p className="text-xs text-zinc-200">Server default theme</p>
              <p className="text-[11px] text-zinc-500">Used by clients that have no local choice.</p>
            </div>
            <Select
              value={data.theme}
              className="w-32"
              onChange={(e) => void save({ theme: e.target.value })}
            >
              <option value="dark">dark</option>
              <option value="light">light</option>
            </Select>
          </div>
        </Card>

        {/* Streaming limits */}
        <Card className="space-y-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-200">
            <HardDrive className="h-4 w-4 text-amber-300" /> Streaming and limits
          </h2>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Concurrent streams" hint={`${data.streaming.max_concurrent_streams} now`}>
              <Input
                type="number"
                min={1}
                max={64}
                value={draft.max_concurrent_streams ?? data.streaming.max_concurrent_streams}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, max_concurrent_streams: Number(e.target.value) }))
                }
              />
            </Field>
            <Field label="Concurrent uploads" hint={`${data.streaming.max_concurrent_uploads} now`}>
              <Input
                type="number"
                min={1}
                max={16}
                value={draft.max_concurrent_uploads ?? data.streaming.max_concurrent_uploads}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, max_concurrent_uploads: Number(e.target.value) }))
                }
              />
            </Field>
            <Field label="Decryption cache" hint={formatBytes(data.storage.cache_bytes)}>
              <Input
                type="number"
                min={1024 * 1024}
                step={1024 * 1024}
                value={draft.cache_bytes ?? data.storage.cache_bytes}
                onChange={(e) => setDraft((d) => ({ ...d, cache_bytes: Number(e.target.value) }))}
              />
            </Field>
            <Field label="Storage concurrency" hint={`${data.storage.max_concurrent_storage_ops} now`}>
              <Input
                type="number"
                min={1}
                max={32}
                value={
                  draft.max_concurrent_storage_ops ?? data.storage.max_concurrent_storage_ops
                }
                onChange={(e) =>
                  setDraft((d) => ({ ...d, max_concurrent_storage_ops: Number(e.target.value) }))
                }
              />
            </Field>
            <Field
              label="Max upload size (bytes)"
              hint={formatBytes(data.streaming.max_upload_size_bytes)}
            >
              <Input
                type="number"
                min={0}
                step={1024 * 1024}
                value={draft.max_upload_size_bytes ?? data.streaming.max_upload_size_bytes}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, max_upload_size_bytes: Number(e.target.value) }))
                }
              />
            </Field>
            <Field label="Default chunk size" hint={`${data.streaming.default_chunk_size} bytes`}>
              <Input
                type="number"
                min={data.streaming.min_chunk_size}
                max={data.streaming.max_chunk_size}
                step={65536}
                value={draft.default_chunk_size ?? data.streaming.default_chunk_size}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, default_chunk_size: Number(e.target.value) }))
                }
              />
            </Field>
          </div>
          <div className="flex justify-end">
            <Button
              size="sm"
              variant="primary"
              loading={saving}
              disabled={Object.keys(draft).length === 0}
              onClick={() => void save(draft)}
            >
              Save limits
            </Button>
          </div>
        </Card>

        {/* Transcoding */}
        <Card className="space-y-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-200">
            <RefreshCw className="h-4 w-4 text-amber-300" /> Transcoding
          </h2>
          <div className="flex items-center justify-between gap-3">
            <div>
              <p className="text-xs text-zinc-200">Enable on-demand transcoding</p>
              <p className="text-[11px] text-zinc-500">
                Converts a stream to a browser-compatible format when the source cannot play
                natively.
              </p>
            </div>
            <Switch
              checked={data.transcoding.enabled}
              onChange={(next) => void save({ transcoding_enabled: next })}
              label="Enable transcoding"
            />
          </div>
          <div className="grid gap-2 text-[11px]">
            <div className="flex items-center justify-between">
              <span className="text-zinc-500">FFmpeg</span>
              <span className={data.transcoding.ffmpeg_available ? "text-emerald-300" : "text-red-300"}>
                {data.transcoding.ffmpeg_available
                  ? (data.transcoding.resolved_ffmpeg_path ?? "available")
                  : "not found"}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-zinc-500">FFprobe</span>
              <span className={data.transcoding.ffprobe_available ? "text-emerald-300" : "text-red-300"}>
                {data.transcoding.ffprobe_available
                  ? (data.transcoding.resolved_ffprobe_path ?? "available")
                  : "not found"}
              </span>
            </div>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="FFmpeg path" hint="Leave empty to use PATH">
              <Input
                value={draft.ffmpeg_path ?? data.transcoding.ffmpeg_path}
                onChange={(e) => setDraft((d) => ({ ...d, ffmpeg_path: e.target.value }))}
                className="font-mono text-xs"
              />
            </Field>
            <Field label="FFprobe path" hint="Leave empty to use PATH">
              <Input
                value={draft.ffprobe_path ?? data.transcoding.ffprobe_path}
                onChange={(e) => setDraft((d) => ({ ...d, ffprobe_path: e.target.value }))}
                className="font-mono text-xs"
              />
            </Field>
            <Field label="Max transcode jobs" hint={`${data.transcoding.max_jobs} now`}>
              <Input
                type="number"
                min={1}
                max={8}
                value={draft.max_transcode_jobs ?? data.transcoding.max_jobs}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, max_transcode_jobs: Number(e.target.value) }))
                }
              />
            </Field>
          </div>
          {!data.transcoding.ffmpeg_available && (
            <InfoBanner tone="warn" icon={<AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />}>
              FFmpeg is not installed on this server. Playback still works for browser-compatible
              files; probing, thumbnails, and transcoding are unavailable until a binary is
              provided.
            </InfoBanner>
          )}
          <div className="flex justify-end">
            <Button
              size="sm"
              variant="outline"
              loading={saving}
              disabled={Object.keys(draft).length === 0}
              onClick={() => void save(draft)}
            >
              Save transcoding
            </Button>
          </div>
        </Card>

        {/* Storage health */}
        <Card className="space-y-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-200">
            <Database className="h-4 w-4 text-amber-300" /> Storage health
          </h2>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-[11px]">
            <div>
              <dt className="text-zinc-500">Files</dt>
              <dd className="text-zinc-200">{data.storage.file_count}</dd>
            </div>
            <div>
              <dt className="text-zinc-500">Logical size</dt>
              <dd className="text-zinc-200">{formatBytes(data.storage.logical_bytes)}</dd>
            </div>
            <div>
              <dt className="text-zinc-500">Managed blobs</dt>
              <dd className="text-zinc-200">{formatBytes(data.storage.blob_bytes)}</dd>
            </div>
            <div>
              <dt className="text-zinc-500">Free disk</dt>
              <dd className="text-zinc-200">{formatBytes(data.storage.disk_available_bytes)}</dd>
            </div>
          </dl>
          {data.storage.disk_total_bytes > 0 && (
            <ProgressBar
              value={
                ((data.storage.disk_total_bytes - data.storage.disk_available_bytes) /
                  data.storage.disk_total_bytes) *
                100
              }
            />
          )}
          <div className="flex flex-wrap gap-2 border-t border-white/5 pt-3">
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                setReport(null);
                setVerifyOpen(true);
              }}
            >
              <ShieldCheck className="h-3.5 w-3.5" /> Verify consistency
            </Button>
          </div>
          <p className="break-all font-mono text-[10px] text-zinc-600">
            data: {data.storage.data_dir}
          </p>
        </Card>

        {/* Sessions */}
        <Card className="space-y-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-zinc-200">
            <Users className="h-4 w-4 text-amber-300" /> Sessions
          </h2>
          {sessions.isLoading ? (
            <div className="grid place-items-center py-6">
              <Spinner />
            </div>
          ) : (
            <ul className="space-y-2">
              {(sessions.data?.items ?? []).map((session) => (
                <li
                  key={session.id}
                  className="flex items-start justify-between gap-2 rounded-lg border border-white/5 px-2.5 py-2"
                >
                  <div className="min-w-0">
                    <p className="flex items-center gap-1.5 text-[11px] text-zinc-200">
                      {session.is_current && <Badge tone="green">This device</Badge>}
                      {!session.active && <Badge tone="neutral">Expired</Badge>}
                      <span className="truncate">
                        {session.user_agent?.slice(0, 48) ?? "Unknown client"}
                      </span>
                    </p>
                    <p className="text-[10px] text-zinc-500">
                      Seen {formatRelative(session.last_seen_at)} · expires{" "}
                      {formatDate(session.expires_at)}
                    </p>
                  </div>
                  {!session.is_current && session.active && (
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label="Revoke session"
                      onClick={async () => {
                        try {
                          await settingsApi.revokeSession(session.id);
                          await sessions.refetch();
                        } catch (e) {
                          setError(
                            e instanceof ApiError ? e.message : "Could not revoke the session.",
                          );
                        }
                      }}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          )}
          <Button
            size="sm"
            variant="outline"
            onClick={async () => {
              try {
                const result = await settingsApi.revokeOthers();
                setNotice(`${result.revoked} other session(s) revoked.`);
                await sessions.refetch();
              } catch (e) {
                setError(e instanceof ApiError ? e.message : "Could not revoke sessions.");
              }
            }}
          >
            Sign out all other devices
          </Button>
        </Card>
      </div>

      {/* About */}
      <Card className="space-y-2">
        <h2 className="text-sm font-semibold text-zinc-200">About</h2>
        {about.data ? (
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-[11px] sm:grid-cols-4">
            <div>
              <dt className="text-zinc-500">Version</dt>
              <dd className="text-zinc-200">{about.data.version}</dd>
            </div>
            <div>
              <dt className="text-zinc-500">Format</dt>
              <dd className="text-zinc-200">v{about.data.format_version}</dd>
            </div>
            <div>
              <dt className="text-zinc-500">Platform</dt>
              <dd className="text-zinc-200">
                {about.data.os}/{about.data.arch}
              </dd>
            </div>
            <div>
              <dt className="text-zinc-500">Uptime</dt>
              <dd className="text-zinc-200">{Math.floor(about.data.uptime_seconds / 60)} min</dd>
            </div>
          </dl>
        ) : (
          <Spinner />
        )}
      </Card>

      <PasswordDialog
        open={passwordOpen}
        onClose={() => setPasswordOpen(false)}
        onDone={() => setNotice("Password changed. Media was not re-encrypted.")}
      />
      <RotateDialog
        open={rotateOpen}
        onClose={() => setRotateOpen(false)}
        onDone={async () => {
          setNotice("Master key rotated. All file keys were re-wrapped.");
          await refresh();
          await queryClient.invalidateQueries();
        }}
      />
      <RecoveryDialog
        open={recoveryOpen}
        onClose={() => setRecoveryOpen(false)}
        onDone={() => setNotice("A new recovery key was generated.")}
      />
      <VerifyDialog
        open={verifyOpen}
        report={report}
        verifying={verifying}
        onClose={() => setVerifyOpen(false)}
        onRun={async (deep) => {
          setVerifying(true);
          setError(null);
          try {
            setReport(await settingsApi.verify(deep));
          } catch (e) {
            setError(e instanceof ApiError ? e.message : "Verification failed.");
          } finally {
            setVerifying(false);
          }
        }}
      />
    </div>
  );
}

function PasswordDialog({
  open,
  onClose,
  onDone,
}: {
  open: boolean;
  onClose: () => void;
  onDone: () => void;
}) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) {
      setCurrent("");
      setNext("");
      setError(null);
    }
  }, [open]);

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Change password"
      description="Only the key-encryption key changes. Media files are not re-encrypted."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={busy}
            disabled={current.length === 0 || next.length < 12}
            onClick={async () => {
              setBusy(true);
              setError(null);
              try {
                await auth.changePassword(current, next);
                onDone();
                onClose();
              } catch (e) {
                setError(e instanceof ApiError ? e.message : "Could not change the password.");
              } finally {
                setBusy(false);
              }
            }}
          >
            Change password
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        {error && <p className="text-xs text-red-300">{error}</p>}
        <Field label="Current password">
          <Input
            type="password"
            autoComplete="current-password"
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
          />
        </Field>
        <Field label="New password" hint="At least 12 characters.">
          <Input
            type="password"
            autoComplete="new-password"
            value={next}
            onChange={(e) => setNext(e.target.value)}
          />
        </Field>
      </div>
    </Modal>
  );
}

function RotateDialog({
  open,
  onClose,
  onDone,
}: {
  open: boolean;
  onClose: () => void;
  onDone: () => Promise<void>;
}) {
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) {
      setPassword("");
      setError(null);
    }
  }, [open]);

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Rotate master key"
      description="Generates a new master key and re-wraps every file key. Media is not re-encrypted; only the wrapped keys change."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="danger"
            loading={busy}
            disabled={password.length === 0}
            onClick={async () => {
              setBusy(true);
              setError(null);
              try {
                await auth.rotateMaster(password);
                await onDone();
                onClose();
              } catch (e) {
                setError(e instanceof ApiError ? e.message : "Rotation failed.");
              } finally {
                setBusy(false);
              }
            }}
          >
            Rotate now
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        {error && <p className="text-xs text-red-300">{error}</p>}
        <InfoBanner tone="warn">
          Keep this server running until rotation completes. If it is interrupted, the vault
          remains readable with the previous key version.
        </InfoBanner>
        <Field label="Confirm with your password">
          <Input
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </Field>
      </div>
    </Modal>
  );
}

function RecoveryDialog({
  open,
  onClose,
  onDone,
}: {
  open: boolean;
  onClose: () => void;
  onDone: () => void;
}) {
  const [password, setPassword] = useState("");
  const [key, setKey] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [ack, setAck] = useState(false);

  useEffect(() => {
    if (!open) {
      setPassword("");
      setKey(null);
      setError(null);
      setAck(false);
    }
  }, [open]);

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Generate a new recovery key"
      description="The previous recovery key stops working immediately. Store the new one offline."
      footer={
        key ? (
          <Button variant="primary" disabled={!ack} onClick={onClose}>
            Done
          </Button>
        ) : (
          <>
            <Button variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button
              variant="primary"
              loading={busy}
              disabled={password.length === 0}
              onClick={async () => {
                setBusy(true);
                setError(null);
                try {
                  const result = await auth.regenerateRecovery(password);
                  setKey(result.recovery_key);
                  onDone();
                } catch (e) {
                  setError(e instanceof ApiError ? e.message : "Could not generate a key.");
                } finally {
                  setBusy(false);
                }
              }}
            >
              Generate
            </Button>
          </>
        )
      }
    >
      <div className="space-y-3">
        {error && <p className="text-xs text-red-300">{error}</p>}
        {key ? (
          <>
            <InfoBanner tone="warn">
              This is shown once. Anyone with it can reset the vault password.
            </InfoBanner>
            <div className="rounded-xl border border-white/10 bg-ink-950 p-3">
              <code className="block select-all break-all font-mono text-sm text-amber-200">
                {key}
              </code>
            </div>
            <CopyButton value={key} label="Copy recovery key" />
            <label className="flex items-start gap-2 text-xs text-zinc-400">
              <input
                type="checkbox"
                checked={ack}
                onChange={(e) => setAck(e.target.checked)}
                className="mt-0.5 h-4 w-4 rounded border-white/30 bg-ink-900 accent-amber-400"
              />
              I stored the new key safely.
            </label>
          </>
        ) : (
          <Field label="Confirm with your password">
            <Input
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </Field>
        )}
      </div>
    </Modal>
  );
}

function VerifyDialog({
  open,
  report,
  verifying,
  onClose,
  onRun,
}: {
  open: boolean;
  report: ConsistencyReport | null;
  verifying: boolean;
  onClose: () => void;
  onRun: (deep: boolean) => Promise<void>;
}) {
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Verify storage consistency"
      description="Metadata checks compare the database with what is on disk. A deep check authenticates every encrypted chunk."
      wide
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
          <Button variant="outline" loading={verifying} onClick={() => void onRun(false)}>
            Metadata check
          </Button>
          <Button variant="primary" loading={verifying} onClick={() => void onRun(true)}>
            Deep check
          </Button>
        </>
      }
    >
      {!report ? (
        <p className="text-xs text-zinc-400">
          A deep check reads every chunk and verifies its authentication tag. It can take a while
          on large libraries and uses only bounded memory.
        </p>
      ) : (
        <div className="space-y-3">
          <div
            className={
              report.ok
                ? "flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200"
                : "flex items-center gap-2 rounded-xl border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200"
            }
          >
            {report.ok ? <CheckCircle2 className="h-4 w-4" /> : <XCircle className="h-4 w-4" />}
            {report.ok ? "All checks passed." : "Problems were found."}
            <span className="ml-auto text-zinc-400">{report.duration_ms} ms</span>
          </div>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-[11px] sm:grid-cols-3">
            {(
              [
                ["Files checked", report.files_checked],
                ["Library files", report.library_files_checked],
                ["Plaintext files", report.plaintext_files_checked],
                ["Missing", report.missing_blobs],
                ["Mismatched", report.mismatched_blobs],
                ["Key errors", report.key_errors],
                ["Corrupted", report.corrupted_blobs],
                ["Orphan blobs", report.orphan_blobs],
                ["Staging issues", report.invalid_staging + report.orphan_staging],
              ] as const
            ).map(([label, value]) => (
              <div key={label} className="flex justify-between">
                <dt className="text-zinc-500">{label}</dt>
                <dd className={value === 0 ? "text-zinc-300" : "text-red-300"}>{value}</dd>
              </div>
            ))}
          </dl>
          {report.issues.length > 0 && (
            <ul className="max-h-56 space-y-1 overflow-y-auto rounded-xl border border-white/10 p-2">
              {report.issues.map((issue, index) => (
                <li key={`${issue.kind}-${index}`} className="text-[11px] text-zinc-400">
                  <span className="font-mono text-red-300">{issue.kind}</span> — {issue.detail}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </Modal>
  );
}
