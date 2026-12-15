import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, Download, Heart, Lock, Unlock } from "lucide-react";
import { ApiError, encryption, files, settings, type FileItem } from "@/lib/api";
import { formatBytes, formatDuration } from "@/lib/utils";
import { PageHeader } from "@/components/layout";
import { VideoPlayer } from "@/components/player";
import { Badge, Button, EmptyState, Spinner } from "@/components/ui";

export function WatchPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [favoriteBusy, setFavoriteBusy] = useState(false);
  const [convertBusy, setConvertBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const detail = useQuery({
    queryKey: ["file", id],
    queryFn: () => files.detail(id as string),
    enabled: Boolean(id),
  });

  const appSettings = useQuery({
    queryKey: ["settings"],
    queryFn: () => settings.get(),
  });

  const file = detail.data?.file;
  const isPlayable = file?.media_kind === "video" || file?.media_kind === "audio";
  const transcodingAvailable = appSettings.data?.transcoding.enabled ?? false;

  const reportProgress = useCallback(
    (positionMs: number, durationMs: number) => {
      if (!id) return;
      void files.progress(id, positionMs, durationMs).catch(() => {
        /* progress is best-effort; never interrupt playback */
      });
    },
    [id],
  );

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 6000);
    return () => window.clearTimeout(timer);
  }, [notice]);

  async function toggleFavorite(target: FileItem) {
    setFavoriteBusy(true);
    setError(null);
    try {
      await files.favorite(target.id, !target.is_favorite);
      await detail.refetch();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not update the favorite.");
    } finally {
      setFavoriteBusy(false);
    }
  }

  async function convert(target: FileItem) {
    setConvertBusy(true);
    setError(null);
    try {
      const kind = target.encryption_state === "encrypted" ? "decrypt" : "encrypt";
      await encryption.batch([target.id], kind);
      setNotice(
        kind === "encrypt"
          ? "Encryption queued. Track progress in Encryption."
          : "Decryption queued. Track progress in Encryption.",
      );
      await detail.refetch();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not start the conversion.");
    } finally {
      setConvertBusy(false);
    }
  }

  if (!id) return <EmptyState title="No file selected" />;

  if (detail.isLoading) {
    return (
      <div className="grid place-items-center py-24">
        <Spinner />
      </div>
    );
  }

  if (detail.isError || !detail.data || !file) {
    return (
      <EmptyState
        icon={<Lock className="h-8 w-8" />}
        title="This file could not be opened"
        description={
          detail.error instanceof ApiError
            ? detail.error.message
            : "It may be missing from its library, or a conversion is still in progress."
        }
        action={
          <Button variant="outline" onClick={() => navigate("/files")}>
            <ArrowLeft className="h-4 w-4" /> Back to Files
          </Button>
        }
      />
    );
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title={file.name}
        subtitle={[
          file.library,
          file.duration_ms ? formatDuration(file.duration_ms) : null,
          formatBytes(file.size_bytes),
        ]
          .filter(Boolean)
          .join(" · ")}
        actions={
          <>
            <Button
              variant="ghost"
              size="sm"
              loading={favoriteBusy}
              onClick={() => void toggleFavorite(file)}
            >
              <Heart
                className={file.is_favorite ? "h-4 w-4 fill-amber-400 text-amber-400" : "h-4 w-4"}
              />
              {file.is_favorite ? "Favorited" : "Favorite"}
            </Button>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                window.location.href = file.download_url;
              }}
            >
              <Download className="h-4 w-4" /> Download
            </Button>
            {file.library_id && file.encryption_state !== "encrypting" && file.encryption_state !== "decrypting" && (
              <Button
                variant="outline"
                size="sm"
                loading={convertBusy}
                onClick={() => void convert(file)}
              >
                {file.encryption_state === "encrypted" ? (
                  <>
                    <Unlock className="h-4 w-4" /> Decrypt in place
                  </>
                ) : (
                  <>
                    <Lock className="h-4 w-4" /> Encrypt in place
                  </>
                )}
              </Button>
            )}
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
      {file.missing && (
        <p className="rounded-xl border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
          The underlying file is missing from its library. Reconnect the storage and rescan, or
          remove the entry.
        </p>
      )}
      {(file.encryption_state === "encrypting" || file.encryption_state === "decrypting") && (
        <p className="rounded-xl border border-amber-400/30 bg-amber-400/10 px-3 py-2 text-xs text-amber-200">
          An in-place conversion is running for this file. Playback resumes when it completes.
        </p>
      )}

      {isPlayable ? (
        <VideoPlayer
          detail={detail.data}
          transcodingAvailable={transcodingAvailable}
          onProgress={reportProgress}
        />
      ) : (
        <EmptyState
          icon={<Download className="h-8 w-8" />}
          title="This file type has no inline player"
          description="Download it, or open it from the Files page."
        />
      )}

      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={file.encryption_state === "encrypted" ? "green" : "amber"}>
          {file.encryption_state === "encrypted" ? "Encrypted at rest" : "Plaintext on disk"}
        </Badge>
        {file.browser_compatible === false && (
          <Badge tone="blue">{file.compatibility_reason ?? "May need transcoding"}</Badge>
        )}
        {detail.data.subtitles.length > 0 && (
          <Badge tone="neutral">{detail.data.subtitles.length} subtitle track(s)</Badge>
        )}
        <Link to="/files" className="ml-auto text-xs text-zinc-500 hover:text-zinc-200">
          Back to Files
        </Link>
      </div>
    </div>
  );
}
