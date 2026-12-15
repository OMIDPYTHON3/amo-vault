import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Clock, Play } from "lucide-react";
import { files, type FileItem } from "@/lib/api";
import { formatDuration, formatRelative } from "@/lib/utils";
import { PageHeader } from "@/components/layout";
import { MediaThumbnail } from "@/components/media";
import { EmptyState, ProgressBar, Spinner } from "@/components/ui";

export function RecentPage() {
  const navigate = useNavigate();
  const query = useQuery({
    queryKey: ["files", "recent", "all"],
    queryFn: () => files.list({ recent: true, limit: 200 }),
  });

  const openFile = (file: FileItem) => {
    if (file.media_kind === "video" || file.media_kind === "audio") {
      navigate(`/watch/${file.id}`);
    } else {
      navigate(`/files?preview=${file.id}`);
    }
  };

  const items = (query.data?.items ?? []).filter((f) => f.last_played_at);

  return (
    <div className="space-y-5">
      <PageHeader
        title="Recently Played"
        subtitle="Your playback history, newest first. Resume from where you stopped."
        icon={<Clock className="h-5 w-5" />}
      />
      {query.isLoading ? (
        <div className="grid place-items-center py-16">
          <Spinner />
        </div>
      ) : items.length === 0 ? (
        <EmptyState
          icon={<Clock className="h-8 w-8" />}
          title="Nothing played yet"
          description="Start a movie, episode, or track and it will show up here."
        />
      ) : (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {items.map((file) => {
            const pct =
              file.duration_ms && file.progress_ms
                ? Math.min(100, (file.progress_ms / file.duration_ms) * 100)
                : 0;
            return (
              <button
                key={file.id}
                type="button"
                onClick={() => openFile(file)}
                className="surface flex items-center gap-3 p-2.5 text-left transition hover:bg-white/5"
              >
                <div className="relative h-16 w-28 shrink-0">
                  <MediaThumbnail file={file} className="h-16 w-28" />
                  <span className="absolute inset-0 grid place-items-center bg-black/20">
                    <span className="grid h-7 w-7 place-items-center rounded-full bg-amber-400/90 text-ink-950">
                      <Play className="h-3 w-3 translate-x-[1px]" />
                    </span>
                  </span>
                </div>
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm font-medium text-zinc-100">{file.name}</p>
                  <p className="mt-0.5 text-[11px] text-zinc-500">
                    {formatRelative(file.last_played_at)}
                    {file.duration_ms ? ` · ${formatDuration(file.duration_ms)}` : ""}
                  </p>
                  {pct > 0 && <ProgressBar value={pct} className="mt-2" />}
                </div>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
