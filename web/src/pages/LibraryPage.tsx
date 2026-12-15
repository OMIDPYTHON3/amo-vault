import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Film, Search, SlidersHorizontal } from "lucide-react";
import { files, type FileItem, type VirtualLibrary } from "@/lib/api";
import { PageHeader } from "@/components/layout";
import { MediaCard } from "@/components/media";
import { EmptyState, Input, Select, Spinner } from "@/components/ui";

export function LibraryPage({
  library,
  title,
}: {
  library: VirtualLibrary;
  title: string;
}) {
  const navigate = useNavigate();
  const [search, setSearch] = useState("");
  const [sort, setSort] = useState("created_desc");

  const query = useQuery({
    queryKey: ["files", "library", library, search, sort],
    queryFn: () => files.list({ library, q: search || undefined, sort, limit: 500 }),
  });

  const items = useMemo(() => query.data?.items ?? [], [query.data]);

  const openFile = (file: FileItem) => {
    if (file.media_kind === "video" || file.media_kind === "audio") {
      navigate(`/watch/${file.id}`);
    } else {
      navigate(`/files?preview=${file.id}`);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title={title}
        subtitle="Classified from your indexed metadata. Everything plays from its encrypted source."
        icon={<Film className="h-5 w-5" />}
      />

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-0 flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={`Search ${title.toLowerCase()}…`}
            className="pl-9"
            aria-label="Search"
          />
        </div>
        <div className="flex items-center gap-2">
          <SlidersHorizontal className="h-4 w-4 text-zinc-500" />
          <Select
            value={sort}
            onChange={(e) => setSort(e.target.value)}
            aria-label="Sort order"
            className="w-44"
          >
            <option value="created_desc">Newest first</option>
            <option value="name_asc">Name A–Z</option>
            <option value="name_desc">Name Z–A</option>
            <option value="size_desc">Largest first</option>
            <option value="updated_desc">Recently updated</option>
          </Select>
        </div>
      </div>

      {query.isLoading ? (
        <div className="grid place-items-center py-16">
          <Spinner />
        </div>
      ) : items.length === 0 ? (
        <EmptyState
          icon={<Film className="h-8 w-8" />}
          title={search ? "No matches" : `No ${title.toLowerCase()} yet`}
          description={
            search
              ? "Try a shorter search term."
              : "Add a library folder in Libraries and scan it. Files are indexed read-only and never modified."
          }
        />
      ) : (
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-5">
          {items.map((file) => (
            <MediaCard key={file.id} file={file} onOpen={openFile} />
          ))}
        </div>
      )}
    </div>
  );
}
