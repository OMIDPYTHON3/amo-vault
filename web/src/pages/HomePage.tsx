import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { Clock, Film, HardDrive, Images, Music, Sparkles, Tv, Video } from "lucide-react";
import { files, settings, type FileItem, type VirtualLibrary } from "@/lib/api";
import { formatBytes, formatDuration, formatRelative } from "@/lib/utils";
import { PageHeader, InfoBanner } from "@/components/layout";
import { MediaCard, MediaThumbnail } from "@/components/media";
import { Card, EmptyState, ProgressBar, Spinner } from "@/components/ui";

const shelves: { library: VirtualLibrary; title: string; icon: typeof Film }[] = [
  { library: "movies", title: "Movies", icon: Film },
  { library: "tv", title: "TV Shows", icon: Tv },
  { library: "videos", title: "Videos", icon: Video },
  { library: "music", title: "Music", icon: Music },
  { library: "photos", title: "Photos", icon: Images },
];

function Shelf({
  title,
  icon: Icon,
  items,
  onOpen,
}: {
  title: string;
  icon: typeof Film;
  items: FileItem[];
  onOpen: (file: FileItem) => void;
}) {
  if (items.length === 0) return null;
  return (
    <section>
      <div className="mb-3 flex items-center gap-2">
        <Icon className="h-4 w-4 text-amber-300" />
        <h2 className="text-sm font-semibold text-zinc-200">{title}</h2>
        <span className="text-[11px] text-zinc-600">{items.length}</span>
      </div>
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-5">
        {items.slice(0, 10).map((file) => (
          <MediaCard key={file.id} file={file} onOpen={onOpen} />
        ))}
      </div>
    </section>
  );
}

export function HomePage() {
  const navigate = useNavigate();
  const usage = useQuery({ queryKey: ["storage", "usage"], queryFn: () => settings.storage() });
  const recent = useQuery({
    queryKey: ["files", "recent"],
    queryFn: () => files.list({ recent: true, limit: 12 }),
  });
  const inProgress = useQuery({
    queryKey: ["files", "in-progress"],
    queryFn: () => files.list({ in_progress: true, limit: 12 }),
  });
  const libraries = useQuery({
    queryKey: ["libraries"],
    queryFn: () => files.list({ kind: "video", limit: 500 }),
  });

  const openFile = (file: FileItem) => {
    if (file.media_kind === "video" || file.media_kind === "audio") {
      navigate(`/watch/${file.id}`);
    } else if (file.media_kind === "image") {
      navigate(`/files?preview=${file.id}`);
    } else {
      navigate(`/files`);
    }
  };

  const shelfData = shelves.map((shelf) => ({
    ...shelf,
    items: (libraries.data?.items ?? []).filter((item) => item.library === shelf.library),
  }));

  const diskPct =
    usage.data && usage.data.disk_total_bytes > 0
      ? ((usage.data.disk_total_bytes - usage.data.disk_available_bytes) /
          usage.data.disk_total_bytes) *
        100
      : 0;

  return (
    <div className="space-y-8">
      <PageHeader
        title="Home"
        subtitle="Everything in your vault, decrypted only while it streams."
        icon={<Sparkles className="h-5 w-5" />}
      />

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card className="space-y-2">
          <div className="flex items-center gap-2 text-xs text-zinc-500">
            <HardDrive className="h-3.5 w-3.5" /> Storage used
          </div>
          <p className="text-xl font-semibold text-white">
            {formatBytes(usage.data?.logical_bytes ?? 0)}
          </p>
          {usage.data && (
            <>
              <ProgressBar value={diskPct} />
              <p className="text-[11px] text-zinc-500">
                {formatBytes(usage.data.disk_available_bytes)} free on the server disk
              </p>
            </>
          )}
        </Card>
        <Card className="space-y-1">
          <div className="flex items-center gap-2 text-xs text-zinc-500">
            <Film className="h-3.5 w-3.5" /> Files indexed
          </div>
          <p className="text-xl font-semibold text-white">{usage.data?.file_count ?? 0}</p>
          <p className="text-[11px] text-zinc-500">
            {usage.data?.folder_count ?? 0} folders ·{" "}
            {formatBytes(usage.data?.encrypted_bytes ?? 0)} encrypted
          </p>
        </Card>
        <Card className="space-y-1">
          <div className="flex items-center gap-2 text-xs text-zinc-500">
            <Clock className="h-3.5 w-3.5" /> Continue watching
          </div>
          <p className="text-xl font-semibold text-white">
            {inProgress.data?.total ?? 0}
          </p>
          <p className="text-[11px] text-zinc-500">Partially played titles</p>
        </Card>
        <Card className="space-y-1">
          <div className="flex items-center gap-2 text-xs text-zinc-500">
            <Sparkles className="h-3.5 w-3.5" /> Recently played
          </div>
          <p className="text-xl font-semibold text-white">{recent.data?.total ?? 0}</p>
          <p className="text-[11px] text-zinc-500">Items in your history</p>
        </Card>
      </div>

      {(inProgress.data?.items.length ?? 0) > 0 && (
        <section>
          <div className="mb-3 flex items-center gap-2">
            <Clock className="h-4 w-4 text-amber-300" />
            <h2 className="text-sm font-semibold text-zinc-200">Continue watching</h2>
          </div>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {inProgress.data?.items.slice(0, 6).map((file) => {
              const pct =
                file.duration_ms && file.progress_ms
                  ? (file.progress_ms / file.duration_ms) * 100
                  : 0;
              return (
                <button
                  key={file.id}
                  type="button"
                  onClick={() => openFile(file)}
                  className="surface flex items-center gap-3 p-2.5 text-left transition hover:bg-white/5"
                >
                  <MediaThumbnail file={file} className="h-16 w-28 shrink-0" />
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium text-zinc-100">{file.name}</p>
                    <p className="mt-0.5 text-[11px] text-zinc-500">
                      {formatDuration(file.progress_ms)} of {formatDuration(file.duration_ms)}
                    </p>
                    <ProgressBar value={pct} className="mt-2" />
                  </div>
                </button>
              );
            })}
          </div>
        </section>
      )}

      {libraries.isLoading ? (
        <div className="grid place-items-center py-16">
          <Spinner />
        </div>
      ) : (libraries.data?.items.length ?? 0) === 0 ? (
        <EmptyState
          icon={<Film className="h-8 w-8" />}
          title="Your vault is empty"
          description="Add a library folder to index media that already lives on this server, or upload files. Adding a library never modifies your files."
        />
      ) : (
        <>
          {shelfData.map((shelf) => (
            <Shelf
              key={shelf.library}
              title={shelf.title}
              icon={shelf.icon}
              items={shelf.items}
              onOpen={openFile}
            />
          ))}
        </>
      )}

      {recent.data && recent.data.items.length > 0 && (
        <section>
          <div className="mb-3 flex items-center gap-2">
            <Clock className="h-4 w-4 text-amber-300" />
            <h2 className="text-sm font-semibold text-zinc-200">Recently played</h2>
          </div>
          <div className="surface divide-y divide-white/5">
            {recent.data.items.slice(0, 6).map((file) => (
              <button
                key={file.id}
                type="button"
                onClick={() => openFile(file)}
                className="flex w-full items-center justify-between gap-3 px-3 py-2.5 text-left hover:bg-white/5"
              >
                <span className="min-w-0 truncate text-sm text-zinc-200">{file.name}</span>
                <span className="shrink-0 text-[11px] text-zinc-500">
                  {formatRelative(file.last_played_at)}
                </span>
              </button>
            ))}
          </div>
        </section>
      )}

      <InfoBanner tone="info" icon={<Sparkles className="mt-0.5 h-4 w-4 shrink-0" />}>
        File names are stored encrypted. Media is decrypted only in memory while it streams,
        never written back to disk in plaintext.
      </InfoBanner>
    </div>
  );
}
