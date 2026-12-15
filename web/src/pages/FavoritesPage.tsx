import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Heart } from "lucide-react";
import { files, type FileItem } from "@/lib/api";
import { PageHeader } from "@/components/layout";
import { MediaCard } from "@/components/media";
import { EmptyState, Spinner } from "@/components/ui";

export function FavoritesPage() {
  const navigate = useNavigate();
  const query = useQuery({
    queryKey: ["files", "favorites"],
    queryFn: () => files.list({ favorite: true, limit: 500, sort: "updated_desc" }),
  });

  const openFile = (file: FileItem) => {
    if (file.media_kind === "video" || file.media_kind === "audio") {
      navigate(`/watch/${file.id}`);
    } else {
      navigate(`/files?preview=${file.id}`);
    }
  };

  const items = query.data?.items ?? [];

  return (
    <div className="space-y-5">
      <PageHeader
        title="Favorites"
        subtitle="Starred titles from every library."
        icon={<Heart className="h-5 w-5" />}
      />
      {query.isLoading ? (
        <div className="grid place-items-center py-16">
          <Spinner />
        </div>
      ) : items.length === 0 ? (
        <EmptyState
          icon={<Heart className="h-8 w-8" />}
          title="No favorites yet"
          description="Use the heart action on any file to keep it here."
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
