import { useCallback, useEffect, useState } from "react";
import { NavLink, useLocation } from "react-router-dom";
import {
  Clock,
  Database,
  Film,
  FolderOpen,
  Heart,
  Home,
  Images,
  Info,
  Lock,
  LogOut,
  Menu,
  Music,
  Server,
  Settings as SettingsIcon,
  ShieldCheck,
  Tv,
  Upload,
  Video,
  X,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useAuth } from "@/lib/auth";
import { Button } from "@/components/ui";

interface NavItem {
  to: string;
  label: string;
  icon: typeof Home;
}

const primaryNav: NavItem[] = [
  { to: "/", label: "Home", icon: Home },
  { to: "/movies", label: "Movies", icon: Film },
  { to: "/tv", label: "TV Shows", icon: Tv },
  { to: "/videos", label: "Videos", icon: Video },
  { to: "/music", label: "Music", icon: Music },
  { to: "/photos", label: "Photos", icon: Images },
  { to: "/files", label: "Files", icon: FolderOpen },
];

const secondaryNav: NavItem[] = [
  { to: "/favorites", label: "Favorites", icon: Heart },
  { to: "/recent", label: "Recently Played", icon: Clock },
  { to: "/uploads", label: "Upload Manager", icon: Upload },
  { to: "/libraries", label: "Libraries", icon: Server },
  { to: "/virtual-disks", label: "Virtual Disks", icon: Database },
  { to: "/encryption", label: "Encryption", icon: ShieldCheck },
  { to: "/settings", label: "Settings", icon: SettingsIcon },
];

function SidebarLink({ item, onNavigate }: { item: NavItem; onNavigate?: () => void }) {
  const Icon = item.icon;
  return (
    <NavLink
      to={item.to}
      end={item.to === "/"}
      onClick={onNavigate}
      className={({ isActive }) => cn("nav-link", isActive && "nav-link-active")}
    >
      <Icon className="h-[18px] w-[18px] shrink-0" aria-hidden />
      <span className="truncate">{item.label}</span>
    </NavLink>
  );
}

function SidebarContent({ onNavigate }: { onNavigate?: () => void }) {
  const { username, lock, logout } = useAuth();
  return (
    <div className="flex h-full flex-col gap-6 p-4">
      <div className="flex items-center gap-2.5 px-2 pt-1">
        <div className="grid h-9 w-9 place-items-center rounded-xl bg-amber-400 text-ink-950">
          <ShieldCheck className="h-5 w-5" />
        </div>
        <div className="min-w-0">
          <p className="truncate text-sm font-semibold tracking-tight text-white">amo-vault</p>
          <p className="truncate text-[11px] text-zinc-500">Encrypted media</p>
        </div>
      </div>

      <nav className="flex flex-1 flex-col gap-6 overflow-y-auto">
        <div className="space-y-1">
          {primaryNav.map((item) => (
            <SidebarLink key={item.to} item={item} onNavigate={onNavigate} />
          ))}
        </div>
        <div className="space-y-1">
          <p className="px-3 pb-1 text-[10px] font-semibold uppercase tracking-widest text-zinc-600">
            Library
          </p>
          {secondaryNav.map((item) => (
            <SidebarLink key={item.to} item={item} onNavigate={onNavigate} />
          ))}
        </div>
      </nav>

      <div className="space-y-2 border-t border-white/5 pt-3">
        <p className="truncate px-3 text-xs text-zinc-500">
          Signed in as <span className="text-zinc-300">{username ?? "admin"}</span>
        </p>
        <div className="flex gap-2 px-1">
          <Button variant="ghost" size="sm" className="flex-1" onClick={() => void lock()}>
            <Lock className="h-3.5 w-3.5" /> Lock
          </Button>
          <Button variant="ghost" size="sm" className="flex-1" onClick={() => void logout()}>
            <LogOut className="h-3.5 w-3.5" /> Sign out
          </Button>
        </div>
      </div>
    </div>
  );
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const location = useLocation();

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  const close = useCallback(() => setMobileOpen(false), []);

  return (
    <div className="flex min-h-full">
      {/* Desktop sidebar */}
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 border-r border-white/5 bg-ink-900/60 lg:block">
        <SidebarContent />
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <button
            type="button"
            aria-label="Close navigation"
            className="absolute inset-0 bg-black/70 backdrop-blur-sm"
            onClick={close}
          />
          <aside className="relative h-full w-64 animate-fade-in border-r border-white/10 bg-ink-900">
            <SidebarContent onNavigate={close} />
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center gap-3 border-b border-white/5 bg-ink-950/80 px-4 backdrop-blur lg:hidden">
          <button
            type="button"
            onClick={() => setMobileOpen((v) => !v)}
            className="rounded-lg p-2 text-zinc-300 hover:bg-white/5"
            aria-label={mobileOpen ? "Close menu" : "Open menu"}
            aria-expanded={mobileOpen}
          >
            {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
          </button>
          <span className="text-sm font-semibold tracking-tight text-white">amo-vault</span>
        </header>

        <main className="min-w-0 flex-1 px-4 pb-16 pt-5 sm:px-6 lg:px-8 lg:pt-8">
          {children}
        </main>
      </div>
    </div>
  );
}

export function PageHeader({
  title,
  subtitle,
  actions,
  icon,
}: {
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
  icon?: React.ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-wrap items-start justify-between gap-3">
      <div className="flex min-w-0 items-start gap-3">
        {icon && (
          <div className="mt-0.5 grid h-10 w-10 shrink-0 place-items-center rounded-xl bg-white/5 text-amber-300">
            {icon}
          </div>
        )}
        <div className="min-w-0">
          <h1 className="truncate text-xl font-semibold tracking-tight text-white sm:text-2xl">
            {title}
          </h1>
          {subtitle && (
            <p className="mt-1 max-w-2xl text-xs leading-relaxed text-zinc-500">{subtitle}</p>
          )}
        </div>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function InfoBanner({
  children,
  tone = "neutral",
  icon,
}: {
  children: React.ReactNode;
  tone?: "neutral" | "warn" | "danger" | "info";
  icon?: React.ReactNode;
}) {
  const tones = {
    neutral: "border-white/10 bg-white/5 text-zinc-300",
    warn: "border-amber-400/30 bg-amber-400/10 text-amber-200",
    danger: "border-red-500/30 bg-red-500/10 text-red-200",
    info: "border-sky-500/30 bg-sky-500/10 text-sky-200",
  } as const;
  return (
    <div className={cn("flex items-start gap-2.5 rounded-xl border p-3 text-xs leading-relaxed", tones[tone])}>
      {icon ?? <Info className="mt-0.5 h-4 w-4 shrink-0" />}
      <div className="min-w-0">{children}</div>
    </div>
  );
}
