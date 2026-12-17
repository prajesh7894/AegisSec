import React, { Suspense, lazy, useEffect, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import {
  LayoutDashboard,
  FileText,
  Target,
  LogOut,
  Settings as SettingsIcon,
  Shield,
  Menu,
  X,
  Moon,
  Sun,
  Zap,
  ChevronRight,
  Search,
} from "lucide-react";
import { BrandLogo } from "./BrandLogo";
import { useAuth } from "../context/AuthContext";
import { useTheme } from "../context/ThemeContext";

const CommandPalette = lazy(() => import("./CommandPalette").then((m) => ({ default: m.CommandPalette })));

const PAGE_TITLES: Record<string, { title: string; group: string }> = {
  "/": { title: "Security Overview", group: "Operations" },
  "/targets": { title: "Assets & Targets", group: "Operations" },
  "/reports": { title: "Scan Reports", group: "Operations" },
  "/settings": { title: "Account & Security", group: "Governance" },
  "/admin": { title: "Admin Governance", group: "Governance" },
};

export function Layout({ children }: { children: React.ReactNode }) {
  const { logout, user } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const location = useLocation();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const coreItems = [
    { name: "Overview", href: "/", icon: LayoutDashboard },
    { name: "Assets", href: "/targets", icon: Target },
    { name: "Reports", href: "/reports", icon: FileText },
  ];

  const governanceItems = [
    { name: "Account & Security", href: "/settings", icon: SettingsIcon },
    ...(user?.role === "admin" ? [{ name: "Admin Console", href: "/admin", icon: Shield }] : []),
  ];

  const currentMeta = PAGE_TITLES[location.pathname] || PAGE_TITLES["/"];

  const renderNavLink = (item: { name: string; href: string; icon: React.ComponentType<{ className?: string }> }) => {
    const isActive = location.pathname === item.href;
    return (
      <Link
        key={item.href}
        to={item.href}
        onClick={() => setMobileOpen(false)}
        className={`group relative flex items-center justify-between rounded-lg px-3 py-2 text-[13px] font-medium transition-all ${
          isActive
            ? "bg-sky-50/90 text-sky-800 border border-sky-200/75 shadow-[0_1px_2px_rgba(2,132,199,0.06)] dark:bg-sky-500/15 dark:text-sky-300 dark:border-sky-500/30"
            : "border border-transparent text-zinc-600 hover:bg-zinc-100/80 hover:text-zinc-900 dark:text-zinc-400 dark:hover:bg-zinc-900/90 dark:hover:text-zinc-100"
        }`}
      >
        <span className="flex items-center gap-2.5 min-w-0">
          <item.icon
            className={`h-4 w-4 shrink-0 transition-colors ${
              isActive
                ? "text-sky-600 dark:text-sky-400"
                : "text-zinc-400 group-hover:text-zinc-700 dark:text-zinc-500 dark:group-hover:text-zinc-300"
            }`}
          />
          <span className="truncate">{item.name}</span>
        </span>
        {isActive && <span className="h-1.5 w-1.5 rounded-full bg-sky-500 shrink-0" />}
      </Link>
    );
  };

  const sidebarContent = (
    <div className="flex h-full flex-col bg-white dark:bg-[#0b0b0e] border-r border-zinc-200/85 dark:border-zinc-800/90">
      <div className="flex h-14 items-center justify-between px-4 border-b border-zinc-200/80 dark:border-zinc-800/90">
        <Link to="/" onClick={() => setMobileOpen(false)} className="flex items-center gap-2.5 group">
          <BrandLogo size="sm" className="transition-transform group-hover:scale-[1.04]" />
          <div className="flex flex-col leading-none">
            <div className="flex items-baseline gap-1.5">
              <span className="text-sm font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">AegisSec</span>
              <span className="rounded bg-zinc-100 dark:bg-zinc-800 px-1 py-0.5 text-[9px] font-semibold uppercase tracking-wider text-zinc-600 dark:text-zinc-400">
                v2.0
              </span>
            </div>
            <span className="text-[10px] text-zinc-600 dark:text-zinc-400 mt-0.5">Security Platform</span>
          </div>
        </Link>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          aria-label="Close navigation"
          className="md:hidden rounded-md p-1 text-zinc-500 hover:bg-zinc-100 dark:hover:bg-zinc-800"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto px-3 py-4 space-y-6">
        <div>
          <p className="px-3 mb-1.5 text-[10px] font-semibold uppercase tracking-widest text-zinc-600 dark:text-zinc-400">
            Operations
          </p>
          <nav className="space-y-1">{coreItems.map(renderNavLink)}</nav>
        </div>

        <div>
          <p className="px-3 mb-1.5 text-[10px] font-semibold uppercase tracking-widest text-zinc-600 dark:text-zinc-400">
            Governance
          </p>
          <nav className="space-y-1">{governanceItems.map(renderNavLink)}</nav>
        </div>
      </div>

      <div className="border-t border-zinc-200/80 dark:border-zinc-800/90 p-3 space-y-2.5">
        <button
          type="button"
          onClick={toggleTheme}
          className="flex w-full items-center justify-between rounded-lg border border-zinc-200/80 bg-zinc-50/80 px-3 py-2 text-xs font-medium text-zinc-700 hover:bg-zinc-100 dark:border-zinc-800 dark:bg-zinc-900/70 dark:text-zinc-300 dark:hover:bg-zinc-800 transition-colors"
        >
          <span className="flex items-center gap-2">
            {theme === "dark" ? (
              <Sun className="h-3.5 w-3.5 text-amber-400" />
            ) : (
              <Moon className="h-3.5 w-3.5 text-sky-600" />
            )}
            <span>{theme === "dark" ? "Switch to Light" : "Switch to Dark"}</span>
          </span>
          <span className="rounded bg-white dark:bg-zinc-800 border border-zinc-200/80 dark:border-zinc-700 px-1.5 py-0.5 text-[10px] uppercase tracking-wider text-zinc-600 dark:text-zinc-400">
            {theme}
          </span>
        </button>

        <div className="flex items-center justify-between gap-2 rounded-xl border border-zinc-200/70 dark:border-zinc-800/80 bg-zinc-50/60 dark:bg-zinc-900/50 p-2">
          <Link
            to="/settings"
            onClick={() => setMobileOpen(false)}
            className="flex items-center gap-2.5 min-w-0 flex-1 group"
          >
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-sky-100 to-sky-200 text-xs font-semibold text-sky-800 dark:from-sky-500/25 dark:to-sky-600/20 dark:text-sky-300">
              {user?.full_name?.charAt(0).toUpperCase() || "U"}
            </div>
            <div className="min-w-0">
              <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate group-hover:text-sky-600 dark:group-hover:text-sky-400 transition-colors">
                {user?.full_name || "Security Operator"}
              </div>
              <div className="text-[11px] text-zinc-500 capitalize truncate">{user?.role || "user"}</div>
            </div>
          </Link>
          <button
            onClick={logout}
            title="Sign out"
            aria-label="Sign out"
            className="rounded-lg p-1.5 text-zinc-400 hover:bg-red-50 hover:text-red-600 dark:hover:bg-red-500/10 dark:hover:text-red-400 transition-colors"
          >
            <LogOut className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex h-screen supports-[height:100dvh]:h-dvh bg-[#f7f8fa] dark:bg-[#070709] font-sans text-zinc-900 dark:text-zinc-100 overflow-hidden">
      <aside className="hidden md:block w-56 lg:w-60 xl:w-64 shrink-0">{sidebarContent}</aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex md:hidden">
          <div className="fixed inset-0 bg-zinc-950/60 backdrop-blur-xs" onClick={() => setMobileOpen(false)} />
          <aside className="relative z-50 w-72 max-w-[85vw]">{sidebarContent}</aside>
        </div>
      )}

      <div className="flex-1 flex flex-col min-w-0 overflow-hidden relative">
        <header className="flex h-14 shrink-0 items-center justify-between gap-2 border-b border-zinc-200/80 dark:border-zinc-800/90 bg-white/85 dark:bg-[#0b0b0e]/85 backdrop-blur-md px-3.5 sm:px-6 z-20">
          <div className="flex items-center gap-2 sm:gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation"
              className="md:hidden inline-flex h-10 w-10 items-center justify-center rounded-lg text-zinc-600 hover:bg-zinc-100 dark:text-zinc-400 dark:hover:bg-zinc-800"
            >
              <Menu className="h-5 w-5" />
            </button>
            <nav aria-label="Breadcrumb" className="flex items-center gap-1.5 text-xs text-zinc-600 dark:text-zinc-400 min-w-0">
              <span className="hidden sm:inline font-medium text-zinc-600 dark:text-zinc-400">{currentMeta.group}</span>
              <ChevronRight className="hidden sm:inline h-3.5 w-3.5 text-zinc-500 shrink-0" />
              <span className="font-semibold text-zinc-900 dark:text-zinc-100 text-sm truncate">
                {currentMeta.title}
              </span>
            </nav>
          </div>

          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="btn-secondary min-h-[36px] py-1.5 px-2.5 text-xs text-zinc-700 dark:text-zinc-300"
              title="Quick Command Palette (Ctrl+K)"
              aria-label="Quick Command Palette"
            >
              <Search className="h-3.5 w-3.5" />
              <span className="hidden md:inline">Quick Jump...</span>
              <kbd className="hidden lg:inline rounded border border-zinc-300 dark:border-zinc-700 bg-zinc-100 dark:bg-zinc-800 px-1.5 py-0.5 font-mono text-[10px] text-zinc-600 dark:text-zinc-300">
                Ctrl K
              </kbd>
            </button>
            {location.pathname !== "/" && (
              <button
                type="button"
                onClick={() => navigate("/", { state: { focusLaunch: true } })}
                className="btn-accent min-h-[36px] py-1.5 px-2.5 sm:px-3 text-xs inline-flex"
                aria-label="New Assessment"
              >
                <Zap className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">New Assessment</span>
              </button>
            )}
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-200/90 bg-emerald-50/90 px-2 sm:px-2.5 py-1 text-[11px] font-medium text-emerald-800 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-400">
              <span className="h-2 w-2 rounded-full bg-emerald-600 dark:bg-emerald-400" />
              <span className="hidden xs:inline sm:inline">Engine Ready</span>
              <span className="sm:hidden">Ready</span>
            </span>
          </div>
        </header>

        <main className="flex-1 overflow-y-auto relative">
          <div
            className="pointer-events-none fixed inset-x-0 top-14 h-72 opacity-60 dark:opacity-35"
            style={{
              background:
                "radial-gradient(ellipse 65% 50% at 50% 0%, rgba(2, 132, 199, 0.08), transparent 75%)",
            }}
          />
          <div key={location.pathname} className="relative z-10 animate-page-in mx-auto max-w-[1440px] px-3.5 sm:px-6 lg:px-8 py-5 sm:py-7">
            {children}
          </div>
        </main>
      </div>
      {paletteOpen && (
        <Suspense fallback={null}>
          <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
        </Suspense>
      )}
    </div>
  );
}
