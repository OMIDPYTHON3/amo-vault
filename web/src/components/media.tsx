/**
 * Authenticated media thumbnails.
 *
 * Thumbnails are served only to an authenticated session and carry
 * `Cache-Control: no-store`, so they are fetched as blobs and turned into an
 * object URL. The URL is revoked on unmount to avoid leaking memory.
 */
import { useEffect, useState } from "react";
import { Film, Image as ImageIcon, Music, FileText, File as FileIcon, Play } from "lucide-react";
import { files, type FileItem, type MediaKind } from "@/lib/api";
import { cn, formatBytes, formatDuration } from "@/lib/utils";

const kindIcon: Record<MediaKind, typeof Film> = {
  video: Film,
  audio: Music,
  image: ImageIcon,
  subtitle: FileText,
  other: FileIcon,
};

export function MediaThumbnail({
  file,
  className,
  eager,
}: {
  file: FileItem;
  className?: string;
  eager?: boolean;
}) {
  const [url, setUrl] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (!file.thumbnail_url || file.missing) {
      setFailed(true);
      return;
    }
    const controller = new AbortController();
    let objectUrl: string | null = null;
    files
      .thumbnailBlob(file.id, controller.signal)
      .then((blob) => {
        if (controller.signal.aborted) return;
        objectUrl = URL.createObjectURL(blob);
        setUrl(objectUrl);
      })
      .catch(() => {
        if (!controller.signal.aborted) setFailed(true);
      });
    return () => {
      controller.abort();
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [file.id, file.thumbnail_url, file.missing]);

  const Icon = kindIcon[file.media_kind] ?? FileIcon;

  return (
    <div
      className={cn(
        "relative overflow-hidden rounded-xl bg-ink-850",
        className,
      )}
    >
      {url ? (
        <img
          src={url}
          alt=""
          loading={eager ? "eager" : "lazy"}
          decoding="async"
          className="h-full w-full object-cover"
        />
      ) : (
        <div className="grid h-full w-full place-items-center bg-gradient-to-br from-ink-800 to-ink-900">
          <Icon className="h-7 w-7 text-zinc-600" aria-hidden />
        </div>
      )}
      {file.duration_ms ? (
        <span className="absolute bottom-1.5 right-1.5 rounded bg-black/75 px-1.5 py-0.5 text-[10px] font-medium text-zinc-100">
          {formatDuration(file.duration_ms)}
        </span>
      ) : null}
      {file.media_kind === "video" && url && (
        <span className="absolute inset-0 grid place-items-center bg-black/0 opacity-0 transition group-hover:bg-black/25 group-hover:opacity-100">
          <span className="grid h-9 w-9 place-items-center rounded-full bg-amber-400/90 text-ink-950">
            <Play className="h-4 w-4 translate-x-[1px]" />
          </span>
        </span>
      )}
      {file.missing && (
        <span className="absolute left-1.5 top-1.5 rounded bg-red-500/85 px-1.5 py-0.5 text-[10px] font-semibold text-white">
          Missing
        </span>
      )}
      {failed && !file.missing && file.media_kind !== "video" && (
        <span className="sr-only">No preview available</span>
      )}
    </div>
  );
}

export function MediaCard({
  file,
  onOpen,
  onSelect,
  selected,
  selectionMode,
}: {
  file: FileItem;
  onOpen: (file: FileItem) => void;
  onSelect?: (id: string, checked: boolean) => void;
  selected?: boolean;
  selectionMode?: boolean;
}) {
  const progressPct =
    file.duration_ms && file.progress_ms
      ? Math.min(100, (file.progress_ms / file.duration_ms) * 100)
      : 0;
  return (
    <div className="group relative">
      {selectionMode && onSelect && (
        <input
          type="checkbox"
          checked={!!selected}
          onChange={(e) => onSelect(file.id, e.target.checked)}
          aria-label={`Select ${file.name}`}
          className="absolute left-2 top-2 z-10 h-4 w-4 rounded border-white/30 bg-ink-900 accent-amber-400"
        />
      )}
      <button
        type="button"
        onClick={() => (selectionMode && onSelect ? onSelect(file.id, !selected) : onOpen(file))}
        className={cn(
          "block w-full text-left",
          selected && "ring-2 ring-amber-400 ring-offset-2 ring-offset-ink-950 rounded-2xl",
        )}
      >
        <MediaThumbnail file={file} className="aspect-video w-full card-hover" />
        <div className="mt-2 min-w-0">
          <p className="truncate text-sm font-medium text-zinc-100">{file.name}</p>
          <p className="mt-0.5 flex items-center gap-1.5 truncate text-[11px] text-zinc-500">
            <span>{formatBytes(file.size_bytes)}</span>
            {file.season !== null && file.episode !== null && (
              <>
                <span aria-hidden>·</span>
                <span>
                  S{String(file.season).padStart(2, "0")}E
                  {String(file.episode).padStart(2, "0")}
                </span>
              </>
            )}
            {file.encryption_state === "encrypted" && (
              <>
                <span aria-hidden>·</span>
                <span className="text-emerald-400/80">Encrypted</span>
              </>
            )}
          </p>
          {progressPct > 0 && (
            <div className="mt-1.5 h-0.5 w-full overflow-hidden rounded-full bg-white/10">
              <div className="h-full bg-amber-400" style={{ width: `${progressPct}%` }} />
            </div>
          )}
        </div>
      </button>
    </div>
  );
}
