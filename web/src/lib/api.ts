/**
 * Typed API client.
 *
 * All requests are same-origin, send the session cookie, and attach the
 * double-submit CSRF header for unsafe methods. Errors are surfaced as
 * `ApiError` with the server's public message so the UI never shows a stack
 * trace or an internal detail.
 */

export type MediaKind = "video" | "audio" | "image" | "subtitle" | "other";
export type VirtualLibrary =
  | "movies"
  | "tv"
  | "videos"
  | "music"
  | "photos"
  | "files";

export interface ApiErrorBody {
  error: { code: string; message: string };
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
    this.name = "ApiError";
  }
}

let csrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

function csrfHeader(): Record<string, string> {
  return csrfToken ? { "x-csrf-token": csrfToken } : {};
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  signal?: AbortSignal;
  /** Suppress the global "session expired" handling for expected 401s. */
  allowUnauthorized?: boolean;
}

async function request<T>(
  path: string,
  options: RequestOptions = {},
): Promise<T> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = {
    accept: "application/json",
    ...csrfHeader(),
  };
  let body: BodyInit | undefined;
  if (options.body !== undefined) {
    headers["content-type"] = "application/json";
    body = JSON.stringify(options.body);
  }
  const response = await fetch(path, {
    method,
    headers,
    body,
    credentials: "same-origin",
    signal: options.signal ?? null,
    redirect: "error",
  });

  if (response.status === 204) {
    return undefined as T;
  }
  const text = await response.text();
  let payload: unknown = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = null;
    }
  }
  if (!response.ok) {
    const errBody = payload as ApiErrorBody | null;
    const code = errBody?.error?.code ?? `http_${response.status}`;
    const message =
      errBody?.error?.message ??
      (response.status === 0
        ? "The server is unreachable."
        : `Request failed (${response.status}).`);
    if (response.status === 401 && !options.allowUnauthorized) {
      window.dispatchEvent(new CustomEvent("amo:unauthorized"));
    }
    throw new ApiError(response.status, code, message);
  }
  return payload as T;
}

const get = <T>(path: string, signal?: AbortSignal) =>
  request<T>(path, { signal });
const post = <T>(path: string, body?: unknown) =>
  request<T>(path, { method: "POST", body });
const patch = <T>(path: string, body?: unknown) =>
  request<T>(path, { method: "PATCH", body });
const del = <T>(path: string) => request<T>(path, { method: "DELETE" });

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

export interface AuthStatus {
  initialized: boolean;
  locked: boolean;
  authenticated: boolean;
  csrf_token: string | null;
  username: string | null;
  key_version: number | null;
  format_version: number;
}

export interface AuthSession {
  initialized: boolean;
  authenticated: boolean;
  username: string;
  csrf_token: string;
  key_version: number;
}

export interface SetupResponse extends AuthSession {
  recovery_key: string;
}

export interface MeResponse {
  username: string;
  session_id: string;
  csrf_token: string;
  key_version: number | null;
  initialized: boolean;
}

export const auth = {
  status: (signal?: AbortSignal) =>
    request<AuthStatus>("/api/auth/status", { signal, allowUnauthorized: true }),
  setup: (password: string) => post<SetupResponse>("/api/auth/setup", { password }),
  login: (password: string) => post<AuthSession>("/api/auth/login", { password }),
  logout: () => post<void>("/api/auth/logout"),
  me: () => get<MeResponse>("/api/auth/me"),
  lock: () => post<void>("/api/auth/lock"),
  changePassword: (current_password: string, new_password: string) =>
    post<void>("/api/auth/password", { current_password, new_password }),
  regenerateRecovery: (password: string) =>
    post<{ recovery_key: string }>("/api/auth/recovery/regenerate", { password }),
  recoveryReset: (recovery_key: string, new_password: string) =>
    post<AuthSession>("/api/auth/recovery/reset", { recovery_key, new_password }),
  rotateMaster: (password: string) =>
    post<{ key_version: number }>("/api/auth/rotate-master", { password }),
  exportBackup: () => get<Record<string, unknown>>("/api/settings/backup"),
  importBackup: (backup: Record<string, unknown>, password: string) =>
    post<AuthSession>("/api/auth/import-backup", { backup, password }),
};

// ---------------------------------------------------------------------------
// Files, folders, media
// ---------------------------------------------------------------------------

export interface FileItem {
  id: string;
  name: string;
  folder_id: string | null;
  size_bytes: number;
  mime_type: string;
  media_kind: MediaKind;
  library: string;
  is_favorite: boolean;
  width: number | null;
  height: number | null;
  duration_ms: number | null;
  created_at: number;
  updated_at: number;
  season: number | null;
  episode: number | null;
  browser_compatible: boolean | null;
  compatibility_reason: string | null;
  progress_ms: number | null;
  last_played_at: number | null;
  stream_url: string;
  thumbnail_url: string | null;
  download_url: string;
  library_id: string | null;
  encryption_state: EncryptionState;
  encrypted: boolean;
  missing: boolean;
  name_encrypted: boolean;
}

export type EncryptionState =
  | "plaintext"
  | "encrypted"
  | "encrypting"
  | "decrypting";

export interface FolderItem {
  id: string;
  name: string;
  parent_id: string | null;
  created_at: number;
  updated_at: number;
  library_id: string | null;
  encryption_state: EncryptionState;
  missing: boolean;
}

export interface Breadcrumb {
  id: string;
  name: string;
}

export interface FolderListing {
  folder_id: string | null;
  breadcrumbs: Breadcrumb[];
  folders: FolderItem[];
  files: FileItem[];
}

export interface FileListResponse {
  items: FileItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface StreamInfo {
  index: number;
  codec: string | null;
  language: string | null;
  title: string | null;
  channels: number | null;
  width: number | null;
  height: number | null;
}

export interface MediaMetadata {
  container: string | null;
  video_codec: string | null;
  audio_codec: string | null;
  duration_ms: number | null;
  width: number | null;
  height: number | null;
  bit_rate: number | null;
  video_streams: StreamInfo[];
  audio_streams: StreamInfo[];
  subtitle_streams: StreamInfo[];
  browser_compatible: boolean;
  compatibility_reason: string | null;
  probed_at: number;
}

export interface SubtitleTrack {
  id: string;
  label: string;
  language: string | null;
  source: "embedded" | "sidecar" | "converted";
  format: string | null;
}

export interface FileDetail {
  file: FileItem;
  metadata: MediaMetadata | null;
  subtitles: SubtitleTrack[];
}

export interface ListFilesQuery {
  folder_id?: string;
  library?: VirtualLibrary;
  kind?: MediaKind;
  q?: string;
  favorite?: boolean;
  recent?: boolean;
  in_progress?: boolean;
  sort?: string;
  limit?: number;
  offset?: number;
}

function queryString(params: Record<string, unknown>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    search.set(key, String(value));
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : "";
}

export const files = {
  folder: (parentId?: string | null, signal?: AbortSignal) =>
    get<FolderListing>(
      `/api/folders${queryString({ parent_id: parentId ?? undefined })}`,
      signal,
    ),
  createFolder: (name: string, parentId?: string | null) =>
    post<FolderItem>("/api/folders", { name, parent_id: parentId ?? null }),
  renameFolder: (id: string, name: string) =>
    patch<FolderItem>(`/api/folders/${id}`, { name }),
  moveFolder: (id: string, parentId: string | null) =>
    patch<FolderItem>(`/api/folders/${id}/move`, { parent_id: parentId }),
  deleteFolder: (id: string, recursive: boolean) =>
    del<{ message: string }>(
      `/api/folders/${id}${recursive ? "?recursive=true" : ""}`,
    ),
  list: (query: ListFilesQuery = {}, signal?: AbortSignal) =>
    get<FileListResponse>(
      `/api/files${queryString(query as Record<string, unknown>)}`,
      signal,
    ),
  detail: (id: string, signal?: AbortSignal) =>
    get<FileDetail>(`/api/files/${id}`, signal),
  rename: (id: string, name: string) =>
    patch<FileItem>(`/api/files/${id}`, { name }),
  move: (id: string, folderId: string | null) =>
    patch<FileItem>(`/api/files/${id}/move`, { folder_id: folderId }),
  remove: (id: string) => del<{ message: string }>(`/api/files/${id}`),
  favorite: (id: string, favorite: boolean) =>
    post<{ file_id: string; is_favorite: boolean }>(
      `/api/files/${id}/favorite`,
      { favorite },
    ),
  progress: (id: string, positionMs: number, durationMs?: number) =>
    post<void>(`/api/files/${id}/progress`, {
      position_ms: Math.max(0, Math.round(positionMs)),
      duration_ms:
        durationMs === undefined ? undefined : Math.max(0, Math.round(durationMs)),
    }),
  bulk: (
    action: "delete" | "move" | "favorite" | "unfavorite",
    fileIds: string[],
    folderId?: string | null,
  ) =>
    post<{ processed: number; action: string }>("/api/files/bulk", {
      action,
      file_ids: fileIds,
      folder_id: folderId ?? null,
    }),
  // Encrypted thumbnails/previews require the session cookie, so they are
  // fetched as blobs instead of being used directly as <img src>.
  thumbnailBlob: async (id: string, signal?: AbortSignal): Promise<Blob> => {
    const response = await fetch(`/api/files/${id}/thumbnail`, {
      credentials: "same-origin",
      signal: signal ?? null,
    });
    if (!response.ok) {
      throw new ApiError(response.status, "thumbnail", "No thumbnail available.");
    }
    return response.blob();
  },
  previewBlob: async (id: string, t: number, signal?: AbortSignal) => {
    const response = await fetch(
      `/api/files/${id}/preview${queryString({ t })}`,
      { credentials: "same-origin", signal: signal ?? null },
    );
    if (!response.ok) {
      throw new ApiError(response.status, "preview", "No preview available.");
    }
    return response.blob();
  },
  transcodeUrl: (id: string, opts: { start?: number; height?: number; audio?: number }) =>
    `/api/files/${id}/transcode${queryString(opts)}`,
};

// ---------------------------------------------------------------------------
// Libraries
// ---------------------------------------------------------------------------

export interface Library {
  id: string;
  name: string;
  root_path: string;
  enabled: boolean;
  available: boolean;
  encrypt_names: boolean;
  file_count: number;
  folder_count: number;
  total_bytes: number;
  last_scan_at: number | null;
  scan_status: "idle" | "scanning" | "error";
  scan_error: string | null;
  scan_total: number;
  scan_processed: number;
  created_at: number;
  updated_at: number;
}

export interface BrowseEntry {
  name: string;
  path: string;
}

export interface BrowseResponse {
  path: string;
  parent: string | null;
  entries: BrowseEntry[];
  writable: boolean;
}

export const libraries = {
  list: (signal?: AbortSignal) =>
    get<{ items: Library[] }>("/api/libraries", signal),
  get: (id: string, signal?: AbortSignal) =>
    get<Library>(`/api/libraries/${id}`, signal),
  add: (name: string, path: string, encryptNames: boolean) =>
    post<Library>("/api/libraries", {
      name,
      path,
      encrypt_names: encryptNames,
      confirm_read_only: true,
    }),
  update: (
    id: string,
    update: { name?: string; enabled?: boolean; encrypt_names?: boolean },
  ) => patch<Library>(`/api/libraries/${id}`, update),
  remove: (id: string) => del<{ message: string }>(`/api/libraries/${id}`),
  scan: (id: string) =>
    post<{ library_id: string; status: string; message: string }>(
      `/api/libraries/${id}/scan`,
    ),
  browse: (path?: string, signal?: AbortSignal) =>
    get<BrowseResponse>(
      `/api/libraries/browse${queryString({ path: path ?? "/" })}`,
      signal,
    ),
};


// ---------------------------------------------------------------------------
// Virtual disks
// ---------------------------------------------------------------------------

export interface VirtualDiskCapabilities {
  helper_available: boolean;
  loop_available: boolean;
  ext4_available: boolean;
  mounts_dir: string;
  disks_dir: string;
}

export interface VirtualDisk {
  id: string;
  name: string;
  image_path: string;
  mount_path: string;
  capacity_bytes: number;
  allocated_bytes: number;
  filesystem_total_bytes: number;
  filesystem_free_bytes: number;
  used_bytes: number;
  allocation: "sparse" | "full";
  filesystem: string;
  state: "creating" | "ready" | "mounted" | "error";
  mounted: boolean;
  loop_device: string | null;
  auto_mount: boolean;
  library_id: string | null;
  error: string | null;
  last_mounted_at: number | null;
  created_at: number;
  updated_at: number;
}

export interface VirtualDiskList {
  items: VirtualDisk[];
  capabilities: VirtualDiskCapabilities;
}

export interface CreateVirtualDiskRequest {
  name: string;
  image_path: string;
  capacity_bytes: number;
  allocation: "sparse" | "full";
  auto_mount: boolean;
}

export const virtualDisks = {
  list: (signal?: AbortSignal) =>
    get<VirtualDiskList>("/api/virtual-disks", signal),
  get: (id: string, signal?: AbortSignal) =>
    get<VirtualDisk>(`/api/virtual-disks/${id}`, signal),
  create: (request: CreateVirtualDiskRequest) =>
    post<VirtualDisk>("/api/virtual-disks", request),
  mount: (id: string) => post<VirtualDisk>(`/api/virtual-disks/${id}/mount`),
  unmount: (id: string) =>
    post<VirtualDisk>(`/api/virtual-disks/${id}/unmount`),
  resize: (id: string, capacityBytes: number) =>
    post<VirtualDisk>(`/api/virtual-disks/${id}/resize`, {
      capacity_bytes: capacityBytes,
      confirm: true,
    }),
  remove: (id: string, deleteImage: boolean) =>
    request<{ message: string }>(`/api/virtual-disks/${id}`, {
      method: "DELETE",
      body: { confirm: true, delete_image: deleteImage },
    }),
};

// ---------------------------------------------------------------------------
// In-place encryption
// ---------------------------------------------------------------------------

export interface EncryptionOperation {
  id: string;
  file_id: string;
  library_id: string | null;
  kind: "encrypt" | "decrypt";
  state:
    | "preparing"
    | "copying"
    | "prepared"
    | "done"
    | "failed"
    | "cancelled";
  progress_percent: number;
  processed_bytes: number;
  total_bytes: number;
  error: string | null;
  created_at: number;
  updated_at: number;
  completed_at: number | null;
}

export interface BatchConvertResponse {
  queued: EncryptionOperation[];
  rejected: { file_id: string; reason: string }[];
}

export interface RecoverySummary {
  recovered: number;
  failed: number;
  skipped: number;
  details: string[];
}

export const encryption = {
  encrypt: (fileId: string) =>
    post<EncryptionOperation>(`/api/encryption/files/${fileId}/encrypt`, {
      confirm: true,
    }),
  decrypt: (fileId: string) =>
    post<EncryptionOperation>(`/api/encryption/files/${fileId}/decrypt`, {
      confirm: true,
    }),
  batch: (fileIds: string[], kind: "encrypt" | "decrypt") =>
    post<BatchConvertResponse>("/api/encryption/files/batch", {
      file_ids: fileIds,
      kind,
      confirm: true,
    }),
  operations: (activeOnly = false, limit = 100, signal?: AbortSignal) =>
    get<{ items: EncryptionOperation[] }>(
      `/api/encryption/operations${queryString({ active: activeOnly ? 1 : undefined, limit })}`,
      signal,
    ),
  operation: (id: string, signal?: AbortSignal) =>
    get<EncryptionOperation>(`/api/encryption/operations/${id}`, signal),
  cancel: (id: string) =>
    post<EncryptionOperation>(`/api/encryption/operations/${id}/cancel`),
  recover: () => post<RecoverySummary>("/api/encryption/recover"),
};

// ---------------------------------------------------------------------------
// Uploads
// ---------------------------------------------------------------------------

export interface UploadSession {
  id: string;
  file_id: string;
  folder_id: string | null;
  name: string;
  size_bytes: number;
  chunk_size: number;
  total_chunks: number;
  next_chunk_index: number;
  received_bytes: number;
  mime_type: string;
  media_kind: MediaKind;
  status: string;
  created_at: number;
  updated_at: number;
  expires_at: number;
}

export interface InitUploadResponse {
  upload_id: string;
  file_id: string;
  library_id: string | null;
  chunk_size: number;
  total_chunks: number;
  total_size: number;
  mime_type: string;
  media_kind: MediaKind;
  expires_at: number;
}

export interface ChunkResponse {
  upload_id: string;
  next_chunk_index: number;
  received_bytes: number;
  total_chunks: number;
  total_size: number;
  complete: boolean;
  already_received: boolean;
}

export const uploads = {
  init: (params: {
    name: string;
    size_bytes: number;
    folder_id?: string | null;
    library_id?: string | null;
    chunk_size?: number;
  }) => post<InitUploadResponse>("/api/uploads/init", params),
  list: (signal?: AbortSignal) =>
    get<{ items: UploadSession[] }>("/api/uploads", signal),
  get: (id: string, signal?: AbortSignal) =>
    get<UploadSession>(`/api/uploads/${id}`, signal),
  putChunk: async (
    uploadId: string,
    index: number,
    chunk: Blob,
    signal?: AbortSignal,
  ): Promise<ChunkResponse> => {
    const response = await fetch(
      `/api/uploads/${uploadId}/chunks/${index}`,
      {
        method: "PUT",
        headers: { "content-type": "application/octet-stream", ...csrfHeader() },
        body: chunk,
        credentials: "same-origin",
        signal: signal ?? null,
      },
    );
    const text = await response.text();
    const payload = text ? JSON.parse(text) : null;
    if (!response.ok) {
      throw new ApiError(
        response.status,
        payload?.error?.code ?? "upload_chunk",
        payload?.error?.message ?? "Chunk upload failed.",
      );
    }
    return payload as ChunkResponse;
  },
  complete: (id: string) => post<FileItem>(`/api/uploads/${id}/complete`),
  cancel: (id: string) => del<{ message: string }>(`/api/uploads/${id}`),
};

// ---------------------------------------------------------------------------
// Settings and storage
// ---------------------------------------------------------------------------

export interface Settings {
  account: {
    username: string;
    created_at: number;
    password_changed_at: number;
  };
  security: {
    key_version: number;
    format_version: number;
    vault_id: string;
    kdf_opslimit: number;
    kdf_memlimit: number;
    recovery_configured: boolean;
    unlocked: boolean;
  };
  storage: {
    storage_root: string;
    data_dir: string;
    cache_bytes: number;
    max_concurrent_storage_ops: number;
    disk_total_bytes: number;
    disk_available_bytes: number;
    blob_bytes: number;
    blob_count: number;
    logical_bytes: number;
    file_count: number;
  };
  streaming: {
    max_concurrent_streams: number;
    max_concurrent_uploads: number;
    default_chunk_size: number;
    max_upload_size_bytes: number;
    min_chunk_size: number;
    max_chunk_size: number;
  };
  transcoding: {
    enabled: boolean;
    max_jobs: number;
    ffmpeg_path: string;
    ffprobe_path: string;
    ffmpeg_available: boolean;
    ffprobe_available: boolean;
    resolved_ffmpeg_path: string | null;
    resolved_ffprobe_path: string | null;
  };
  network: { bind_address: string; cookie_secure: boolean };
  theme: string;
}

export interface UpdateSettingsRequest {
  cache_bytes?: number;
  max_concurrent_storage_ops?: number;
  max_concurrent_streams?: number;
  max_concurrent_uploads?: number;
  default_chunk_size?: number;
  max_upload_size_bytes?: number;
  transcoding_enabled?: boolean;
  max_transcode_jobs?: number;
  ffmpeg_path?: string;
  ffprobe_path?: string;
  bind_address?: string;
  theme?: string;
}

export interface SessionItem {
  id: string;
  created_at: number;
  last_seen_at: number;
  expires_at: number;
  idle_expires_at: number;
  user_agent: string | null;
  is_current: boolean;
  active: boolean;
}

export interface StorageUsage {
  storage_root: string;
  disk_total_bytes: number;
  disk_available_bytes: number;
  blob_bytes: number;
  blob_count: number;
  logical_bytes: number;
  file_count: number;
  folder_count: number;
  active_uploads: number;
  encrypted_bytes: number;
}

export interface ConsistencyIssue {
  kind: string;
  file_id: string | null;
  storage_id: string | null;
  detail: string;
}

export interface ConsistencyReport {
  ok: boolean;
  deep: boolean;
  files_checked: number;
  library_files_checked: number;
  plaintext_files_checked: number;
  missing_blobs: number;
  mismatched_blobs: number;
  key_errors: number;
  corrupted_blobs: number;
  orphan_blobs: number;
  missing_staging: number;
  invalid_staging: number;
  orphan_staging: number;
  issues: ConsistencyIssue[];
  duration_ms: number;
}

export interface ToolStatus {
  ffmpeg_available: boolean;
  ffprobe_available: boolean;
  ffmpeg_path: string | null;
  ffprobe_path: string | null;
}

export interface AboutInfo {
  name: string;
  version: string;
  format_version: number;
  started_at: number;
  uptime_seconds: number;
  arch: string;
  os: string;
  data_dir: string;
  storage_root: string;
  ffmpeg: ToolStatus;
}

export const settings = {
  get: (signal?: AbortSignal) => get<Settings>("/api/settings", signal),
  update: (update: UpdateSettingsRequest) =>
    patch<Settings>("/api/settings", update),
  sessions: (signal?: AbortSignal) =>
    get<{ items: SessionItem[] }>("/api/settings/sessions", signal),
  revokeSession: (id: string) =>
    del<{ message: string }>(`/api/settings/sessions/${id}`),
  revokeOthers: () =>
    post<{ revoked: number }>("/api/settings/sessions/revoke-others"),
  about: (signal?: AbortSignal) =>
    get<AboutInfo>("/api/settings/about", signal),
  storage: (signal?: AbortSignal) =>
    get<StorageUsage>("/api/storage/usage", signal),
  verify: (deep: boolean) =>
    post<ConsistencyReport>(
      `/api/storage/verify${queryString({ deep: deep ? 1 : 0 })}`,
    ),
};

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  initialized: boolean;
}

export const health = (signal?: AbortSignal) =>
  get<HealthResponse>("/api/health", signal);
