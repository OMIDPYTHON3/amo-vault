import { Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "@/components/layout";
import { HomePage } from "@/pages/HomePage";
import { LibraryPage } from "@/pages/LibraryPage";
import { FilesPage } from "@/pages/FilesPage";
import { FavoritesPage } from "@/pages/FavoritesPage";
import { RecentPage } from "@/pages/RecentPage";
import { UploadsPage } from "@/pages/UploadsPage";
import { LibrariesPage } from "@/pages/LibrariesPage";
import { EncryptionPage } from "@/pages/EncryptionPage";
import { VirtualDisksPage } from "@/pages/VirtualDisksPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { WatchPage } from "@/pages/WatchPage";

export function AppRoutes() {
  return (
    <AppShell>
      <Routes>
        <Route path="/" element={<HomePage />} />
        <Route path="/movies" element={<LibraryPage library="movies" title="Movies" />} />
        <Route path="/tv" element={<LibraryPage library="tv" title="TV Shows" />} />
        <Route path="/videos" element={<LibraryPage library="videos" title="Videos" />} />
        <Route path="/music" element={<LibraryPage library="music" title="Music" />} />
        <Route path="/photos" element={<LibraryPage library="photos" title="Photos" />} />
        <Route path="/files" element={<FilesPage />} />
        <Route path="/favorites" element={<FavoritesPage />} />
        <Route path="/recent" element={<RecentPage />} />
        <Route path="/uploads" element={<UploadsPage />} />
        <Route path="/libraries" element={<LibrariesPage />} />
        <Route path="/virtual-disks" element={<VirtualDisksPage />} />
        <Route path="/encryption" element={<EncryptionPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/watch/:id" element={<WatchPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </AppShell>
  );
}
