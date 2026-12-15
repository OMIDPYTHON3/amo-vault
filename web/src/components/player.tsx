/**
 * Custom Video.js player.
 *
 * - Streams the encrypted container through `/api/files/:id/stream`, which
 *   supports HTTP Range so seeking works without downloading the whole file.
 * - Resume: the saved position is offered as a dismissible prompt; playback
 *   position is reported every 10 seconds and on pause/seek/unmount.
 * - Subtitles: embedded tracks (via the subtitle API) plus sidecar tracks.
 * - Fallback: if the browser cannot decode the source, the user is offered
 *   on-demand transcoding (only when the server reports it is enabled).
 * - Keyboard and touch friendly: Video.js handles space/arrows/fullscreen and
 *   the touch tap-to-toggle is enabled explicitly.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import videojs from "video.js";
import type Player from "video.js/dist/types/player";
import "video.js/dist/video-js.css";
import { AlertTriangle, RotateCcw, X } from "lucide-react";
import { files, type FileDetail, type SubtitleTrack } from "@/lib/api";
import { formatDuration } from "@/lib/utils";
import { Button } from "@/components/ui";

type PlayerWithTech = Player & {
  tech_: { el: () => HTMLVideoElement } | null;
};

interface SubtitleChoice {
  track: SubtitleTrack;
  url: string;
  label: string;
}

function subtitleUrl(fileId: string, track: SubtitleTrack): string {
  // Sidecar subtitles are stored as their own file rows; embedded tracks are
  // extracted and converted to WebVTT on demand.
  if (track.source === "sidecar") {
    return `/api/files/${track.id}/stream`;
  }
  return `/api/files/${fileId}/subtitles/${encodeURIComponent(track.id)}`;
}

export function VideoPlayer({
  detail,
  startAtMs,
  transcodingAvailable,
  onProgress,
}: {
  detail: FileDetail;
  startAtMs?: number;
  transcodingAvailable: boolean;
  onProgress?: (positionMs: number, durationMs: number) => void;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const playerRef = useRef<Player | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [resume, setResume] = useState<number | null>(null);
  const [usingTranscode, setUsingTranscode] = useState(false);
  const [retryKey, setRetryKey] = useState(0);
  const file = detail.file;

  const savedPosition = startAtMs ?? file.progress_ms ?? 0;
  const durationMs = detail.metadata?.duration_ms ?? file.duration_ms ?? 0;

  useEffect(() => {
    if (savedPosition > 15_000 && (!durationMs || savedPosition < durationMs - 10_000)) {
      setResume(savedPosition);
    } else {
      setResume(null);
    }
  }, [savedPosition, durationMs]);

  const subtitleChoices = useMemo<SubtitleChoice[]>(
    () =>
      detail.subtitles.map((track) => ({
        track,
        url: subtitleUrl(file.id, track),
        label: track.label || track.language || track.id,
      })),
    [detail.subtitles, file.id],
  );

  const reportProgress = useCallback(() => {
    const player = playerRef.current;
    if (!player || !onProgress) return;
    const position = player.currentTime() ?? 0;
    const duration = player.duration() ?? 0;
    if (position > 0) {
      onProgress(Math.round(position * 1000), Math.round(duration * 1000));
    }
  }, [onProgress]);

  useEffect(() => {
    const element = containerRef.current;
    if (!element) return;

    const source = usingTranscode
      ? {
          src: files.transcodeUrl(file.id, {
            start: Math.max(0, Math.floor((resume ?? savedPosition) / 1000)),
            height: 720,
          }),
          type: "video/mp4",
        }
      : { src: file.stream_url, type: file.mime_type };

    if (!playerRef.current) {
      const video = document.createElement("video-js");
      video.classList.add("vjs-big-play-centered", "vjs-16-9");
      video.setAttribute("playsinline", "true");
      element.appendChild(video);
      const player = videojs(video, {
        controls: true,
        preload: "metadata",
        fluid: false,
        responsive: true,
        fill: true,
        playbackRates: [0.5, 0.75, 1, 1.25, 1.5, 1.75, 2],
        userActions: { hotkeys: true, doubleClick: true, touch: true },
        sources: [source],
        controlBar: {
          pictureInPictureToggle: true,
          remainingTimeDisplay: true,
          playbackRateMenuButton: true,
        },
      });
      playerRef.current = player;

      player.on("loadedmetadata", () => {
        setError(null);
        const resumeAt = resume ?? savedPosition / 1000;
        if (resumeAt > 0) player.currentTime(resumeAt);
      });
      player.on("error", () => {
        const err = player.error();
        if (usingTranscode) {
          setError(
            "This file could not be played even after transcoding. The source may be damaged or the server cannot decode it.",
          );
        } else if (err?.code === 4) {
          setError(
            "This format is not supported by your browser. Try on-demand transcoding to a browser-compatible stream.",
          );
        } else {
          setError(
            "Playback failed. The encrypted stream could not be read; the file may be missing or corrupted.",
          );
        }
      });
      player.on("ended", reportProgress);
      player.on("pause", reportProgress);
      const interval = window.setInterval(() => {
        if (player.paused()) return;
        reportProgress();
      }, 10_000);
      player.on("dispose", () => window.clearInterval(interval));
    } else {
      playerRef.current.src([source]);
      playerRef.current.load();
    }

    return () => {
      // keep the player alive across re-renders; dispose on unmount only
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [file.id, file.mime_type, usingTranscode, retryKey]);

  useEffect(() => {
    const player = playerRef.current;
    if (!player) return;
    const remoteTracks = player.remoteTextTracks() as unknown as TextTrackList;
    const tracks: TextTrack[] = [];
    for (let i = 0; i < remoteTracks.length; i += 1) {
      const track = remoteTracks[i];
      if (track) tracks.push(track);
    }
    for (const track of tracks.reverse()) {
      player.removeRemoteTextTrack(track);
    }
    for (const choice of subtitleChoices) {
      player.addRemoteTextTrack(
        {
          kind: "subtitles",
          src: choice.url,
          srclang: choice.track.language ?? "und",
          label: choice.label,
          default: false,
        },
        false,
      );
    }
  }, [detail.file.id, subtitleChoices]);

  useEffect(() => {
    const container = containerRef.current;
    return () => {
      const player = playerRef.current;
      if (player) {
        try {
          player.dispose();
        } catch {
          // already disposed
        }
        playerRef.current = null;
      }
      if (container) container.innerHTML = "";
    };
  }, []);

  useEffect(() => {
    const onHide = () => reportProgress();
    window.addEventListener("beforeunload", onHide);
    return () => {
      window.removeEventListener("beforeunload", onHide);
      reportProgress();
    };
  }, [reportProgress]);

  return (
    <div className="space-y-3">
      {resume !== null && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-400/25 bg-amber-400/10 px-3 py-2 text-xs text-amber-200">
          <span className="inline-flex items-center gap-2">
            <RotateCcw className="h-3.5 w-3.5" />
            Resuming from {formatDuration(resume)}.{" "}
            <button
              type="button"
              className="underline underline-offset-2 hover:text-amber-100"
              onClick={() => {
                setResume(null);
                playerRef.current?.currentTime(0);
              }}
            >
              Start over
            </button>
          </span>
          <button
            type="button"
            aria-label="Dismiss resume notice"
            onClick={() => setResume(null)}
            className="rounded p-1 hover:bg-white/10"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      <div className="overflow-hidden rounded-2xl border border-white/5 bg-black shadow-cinematic">
        <div ref={containerRef} className="aspect-video w-full" data-vjs-player />
      </div>

      {error && (
        <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-200">
          <p className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{error}</span>
          </p>
          <div className="mt-2.5 flex flex-wrap gap-2">
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                setError(null);
                setRetryKey((k) => k + 1);
              }}
            >
              Retry
            </Button>
            {transcodingAvailable && !usingTranscode && (
              <Button
                size="sm"
                variant="primary"
                onClick={() => {
                  setError(null);
                  setUsingTranscode(true);
                  setRetryKey((k) => k + 1);
                }}
              >
                Transcode to a compatible stream
              </Button>
            )}
            {usingTranscode && (
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  setUsingTranscode(false);
                  setError(null);
                  setRetryKey((k) => k + 1);
                }}
              >
                Play original instead
              </Button>
            )}
          </div>
        </div>
      )}

      {detail.metadata && (
        <dl className="grid grid-cols-2 gap-x-4 gap-y-2 rounded-xl border border-white/5 bg-ink-900/50 p-3 text-[11px] sm:grid-cols-4">
          <div>
            <dt className="text-zinc-500">Container</dt>
            <dd className="truncate text-zinc-300">{detail.metadata.container ?? "—"}</dd>
          </div>
          <div>
            <dt className="text-zinc-500">Video</dt>
            <dd className="truncate text-zinc-300">{detail.metadata.video_codec ?? "—"}</dd>
          </div>
          <div>
            <dt className="text-zinc-500">Audio</dt>
            <dd className="truncate text-zinc-300">{detail.metadata.audio_codec ?? "—"}</dd>
          </div>
          <div>
            <dt className="text-zinc-500">Resolution</dt>
            <dd className="truncate text-zinc-300">
              {detail.metadata.width && detail.metadata.height
                ? `${detail.metadata.width}×${detail.metadata.height}`
                : "—"}
            </dd>
          </div>
        </dl>
      )}
    </div>
  );
}

export type { PlayerWithTech };
