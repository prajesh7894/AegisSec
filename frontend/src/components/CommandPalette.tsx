import React, { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  LayoutDashboard,
  Target,
  FileText,
  Settings as SettingsIcon,
  Shield,
  Search,
  Zap,
  Eye,
  Sun,
  Moon,
  ArrowRight,
  X,
} from "lucide-react";
import { fetchScans, fetchTargets } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { useTheme } from "../context/ThemeContext";
import type { ScanSummary, TargetItem } from "../types/api";

interface CommandItem {
  id: string;
  section: string;
  label: string;
  hint?: string;
  icon: React.ComponentType<{ className?: string }>;
  onSelect: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
}

/** Keyboard-navigable quick command palette (Ctrl+K / Cmd+K) for pages, targets, scans, and theme. */
export function CommandPalette({ open, onClose }: CommandPaletteProps) {
  const navigate = useNavigate();
  const { user } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const [targets, setTargets] = useState<TargetItem[]>([]);
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setActiveIndex(0);
    window.setTimeout(() => inputRef.current?.focus(), 20);
    Promise.all([fetchTargets().catch(() => []), fetchScans().catch(() => [])]).then(([t, s]) => {
      setTargets(t.slice(0, 6));
      setScans(s.slice(0, 6));
    });
  }, [open]);

  const items = useMemo<CommandItem[]>(() => {
    const base: CommandItem[] = [
      {
        id: "nav-overview",
        section: "Navigate",
        label: "Security Overview",
        hint: "Dashboard & Live Scanner",
        icon: LayoutDashboard,
        onSelect: () => navigate("/"),
      },
      {
        id: "nav-new-scan",
        section: "Actions",
        label: "Launch New Assessment",
        hint: "Focus live scan target",
        icon: Zap,
        onSelect: () => navigate("/", { state: { focusLaunch: true } }),
      },
      {
        id: "nav-targets",
        section: "Navigate",
        label: "Assets & Targets",
        hint: "Manage authorized inventory",
        icon: Target,
        onSelect: () => navigate("/targets"),
      },
      {
        id: "nav-reports",
        section: "Navigate",
        label: "Scan Reports",
        hint: "Findings, OWASP & Exports",
        icon: FileText,
        onSelect: () => navigate("/reports"),
      },
      {
        id: "nav-settings",
        section: "Navigate",
        label: "Account & Security",
        hint: "Profile, password & logs",
        icon: SettingsIcon,
        onSelect: () => navigate("/settings"),
      },
      ...(user?.role === "admin"
        ? [
            {
              id: "nav-admin",
              section: "Navigate",
              label: "Admin Governance",
              hint: "Operators & system audit trail",
              icon: Shield,
              onSelect: () => navigate("/admin"),
            },
          ]
        : []),
      {
        id: "action-theme",
        section: "Actions",
        label: theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode",
        hint: "Appearance",
        icon: theme === "dark" ? Sun : Moon,
        onSelect: () => toggleTheme(),
      },
    ];

    const targetCommands: CommandItem[] = targets.map((t) => ({
      id: `target-${t.id}`,
      section: "Quick Scan Asset",
      label: t.value,
      hint: `${t.target_type.toUpperCase()} · ${t.scan_count ?? 0} scan(s)`,
      icon: Zap,
      onSelect: () => navigate("/", { state: { preselectedTarget: t.value } }),
    }));

    const scanCommands: CommandItem[] = scans.map((s) => ({
      id: `scan-${s.id}`,
      section: "Recent Reports",
      label: `#${s.id} · ${s.target_value || s.name}`,
      hint: s.status === "completed" ? `Risk ${s.risk_score}/100` : s.status,
      icon: Eye,
      onSelect: () => navigate(`/reports?scanId=${s.id}`),
    }));

    const all = [...base, ...targetCommands, ...scanCommands];
    const q = query.trim().toLowerCase();
    if (!q) return all;
    return all.filter(
      (i) =>
        i.label.toLowerCase().includes(q) ||
        i.section.toLowerCase().includes(q) ||
        (i.hint || "").toLowerCase().includes(q)
    );
  }, [navigate, user?.role, theme, toggleTheme, targets, scans, query]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query, open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setActiveIndex((prev) => (items.length ? (prev + 1) % items.length : 0));
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setActiveIndex((prev) => (items.length ? (prev - 1 + items.length) % items.length : 0));
      } else if (e.key === "Enter" && items[activeIndex]) {
        e.preventDefault();
        items[activeIndex].onSelect();
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, items, activeIndex, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-zinc-950/60 backdrop-blur-sm pt-16 sm:pt-24 px-4"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="surface-card animate-page-in w-full max-w-lg overflow-hidden rounded-2xl shadow-2xl"
      >
        <div className="flex items-center gap-2.5 border-b border-zinc-200/80 dark:border-zinc-800 px-4 py-3">
          <Search className="h-4 w-4 text-zinc-400 shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to page, scan asset, or inspect report..."
            className="w-full bg-transparent text-sm text-zinc-900 placeholder:text-zinc-400 focus:outline-none dark:text-zinc-100"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close command palette"
            className="rounded-md p-1 text-zinc-400 hover:bg-zinc-100 hover:text-zinc-700 dark:hover:bg-zinc-800"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="max-h-80 overflow-y-auto p-2 space-y-1">
          {items.length === 0 ? (
            <div className="py-10 text-center text-xs text-zinc-500">No matching commands or assets.</div>
          ) : (
            items.map((item, idx) => {
              const selected = idx === activeIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => {
                    item.onSelect();
                    onClose();
                  }}
                  className={`flex w-full items-center justify-between gap-3 rounded-xl px-3 py-2.5 text-left transition-colors ${
                    selected
                      ? "bg-sky-50 text-sky-900 dark:bg-sky-500/15 dark:text-sky-100"
                      : "text-zinc-700 hover:bg-zinc-100/70 dark:text-zinc-300 dark:hover:bg-zinc-900"
                  }`}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <div
                      className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border ${
                        selected
                          ? "border-sky-200 bg-white text-sky-600 dark:border-sky-500/30 dark:bg-zinc-900 dark:text-sky-400"
                          : "border-zinc-200/80 bg-zinc-50 text-zinc-500 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-400"
                      }`}
                    >
                      <item.icon className="h-3.5 w-3.5" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-xs font-semibold truncate">{item.label}</div>
                      {item.hint && <div className="text-[11px] text-zinc-500 truncate">{item.hint}</div>}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="text-[10px] font-medium uppercase tracking-wider text-zinc-400">
                      {item.section}
                    </span>
                    {selected && <ArrowRight className="h-3.5 w-3.5 text-sky-500" />}
                  </div>
                </button>
              );
            })
          )}
        </div>

        <div className="flex items-center justify-between border-t border-zinc-200/80 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-900/50 px-4 py-2 text-[11px] text-zinc-400">
          <span>↑↓ Navigate · ↵ Select</span>
          <span>ESC to close</span>
        </div>
      </div>
    </div>
  );
}
