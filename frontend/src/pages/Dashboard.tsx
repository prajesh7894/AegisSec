import React, { Suspense, lazy, useState, useEffect, useRef } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { useDashboard } from "../hooks/useDashboard";
import { useAuth } from "../context/AuthContext";
import { useToast } from "../context/ToastContext";
import { createScan, cancelScan, fetchScans, fetchTargets, loadSampleWorkspace, API_URL } from "../api/client";
import type { ScanLog, ScanProfile, ScanSummary, TargetItem } from "../types/api";

const RiskTrendChart = lazy(() => import("../components/RiskTrendChart"));
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  ArrowUpRight,
  Check,
  CheckCircle2,
  Copy,
  Shield,
  ShieldCheck,
  Terminal,
  X,
  XCircle,
  Zap,
} from "lucide-react";

interface LiveScanState {
  scan_id: number;
  target: string;
  status: string;
  progress: number;
  current_step: string;
  risk_score?: number;
  logs: ScanLog[];
}

const PROFILE_OPTIONS: { id: ScanProfile; label: string; badge: string; desc: string }[] = [
  { id: "quick", label: "Quick", badge: "~5s", desc: "Top 5 ports + TLS + Headers" },
  { id: "standard", label: "Standard", badge: "~15s", desc: "16 ports + TLS + HTTP + DNS/RDAP" },
  { id: "deep", label: "Deep", badge: "~30s", desc: "36 ports + CT Subdomains + GraphQL" },
];

const PIPELINE_STAGES = [
  { label: "Resolve", threshold: 10 },
  { label: "Ports", threshold: 25 },
  { label: "TLS", threshold: 55 },
  { label: "HTTP & Paths", threshold: 72 },
  { label: "DNS & RDAP", threshold: 88 },
];

function detectTargetHint(value: string): string | null {
  const v = value.trim();
  if (!v) return null;
  if (/^https:\/\//i.test(v)) return "HTTPS URL";
  if (/^http:\/\//i.test(v)) return "HTTP URL";
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(v)) return "IPv4";
  if (v.includes(":")) return "IPv6";
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(v)) return "Domain";
  return null;
}

export function Dashboard() {
  const { stats, loading, error, refreshStats } = useDashboard();
  const { token } = useAuth();
  const { notify } = useToast();
  const location = useLocation();
  const navigate = useNavigate();

  const [target, setTarget] = useState("");
  const [scanName, setScanName] = useState("");
  const [profile, setProfile] = useState<ScanProfile>("standard");
  const [confirmed, setConfirmed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [actionError, setActionError] = useState("");
  const [savedTargets, setSavedTargets] = useState<TargetItem[]>([]);
  const [recentScans, setRecentScans] = useState<ScanSummary[]>([]);
  const [liveScan, setLiveScan] = useState<LiveScanState | null>(null);
  const [copiedLogs, setCopiedLogs] = useState(false);
  const [seedingSample, setSeedingSample] = useState(false);

  const handleLoadSample = async () => {
    setSeedingSample(true);
    setActionError("");
    try {
      const res = await loadSampleWorkspace();
      notify(
        res.scans_created > 0
          ? `Loaded ${res.scans_created} sample assessments & ${res.findings_created} findings`
          : "Sample data already available",
        "success"
      );
      await Promise.all([refreshStats(), loadSidebarAndRecent()]);
    } catch (err: any) {
      setActionError(err?.message || "Failed to load sample workspace");
    } finally {
      setSeedingSample(false);
    }
  };

  const ws = useRef<WebSocket | null>(null);
  const logContainerRef = useRef<HTMLDivElement | null>(null);
  const targetInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const state = location.state as { preselectedTarget?: string; focusLaunch?: boolean } | null;
    if (state?.preselectedTarget) {
      setTarget(state.preselectedTarget);
      window.setTimeout(() => targetInputRef.current?.focus(), 60);
    } else if (state?.focusLaunch) {
      window.setTimeout(() => targetInputRef.current?.focus(), 60);
    }
  }, [location.state]);

  const loadSidebarAndRecent = async () => {
    try {
      const [targetsData, scansData] = await Promise.all([fetchTargets(), fetchScans()]);
      setSavedTargets(targetsData.slice(0, 6));
      setRecentScans(scansData.slice(0, 5));

      const active = scansData.find((s) => s.status === "running" || s.status === "queued");
      if (active) {
        setLiveScan((prev) =>
          prev && prev.scan_id === active.id
            ? prev
            : {
                scan_id: active.id,
                target: active.target_value || `Scan #${active.id}`,
                status: active.status,
                progress: active.progress,
                current_step: active.current_step,
                risk_score: active.risk_score,
                logs: [],
              }
        );
      }
    } catch {
      // Non-blocking
    }
  };

  useEffect(() => {
    loadSidebarAndRecent();
  }, []);

  useEffect(() => {
    if (logContainerRef.current) {
      logContainerRef.current.scrollTop = logContainerRef.current.scrollHeight;
    }
  }, [liveScan?.logs]);

  useEffect(() => {
    if (!liveScan?.scan_id || !token) return;

    const baseUrl = API_URL.startsWith("http")
      ? API_URL.replace(/^http/, "ws")
      : `${window.location.protocol === "https:" ? "wss:" : "ws:"}//${window.location.host}${API_URL}`;

    const wsUrl = `${baseUrl}/scans/${liveScan.scan_id}/ws?token=${encodeURIComponent(token)}`;
    ws.current = new WebSocket(wsUrl);

    ws.current.onmessage = (event) => {
      const data = JSON.parse(event.data);
      if (data.error) return;
      setLiveScan((prev) =>
        prev
          ? {
              ...prev,
              status: data.status ?? prev.status,
              progress: data.progress ?? prev.progress,
              current_step: data.current_step ?? prev.current_step,
              risk_score: data.risk_score ?? prev.risk_score,
              logs: Array.isArray(data.logs) ? data.logs : prev.logs,
            }
          : null
      );
      if (data.status === "completed" || data.status === "failed" || data.status === "cancelled") {
        refreshStats();
        loadSidebarAndRecent();
      }
    };

    return () => {
      ws.current?.close();
    };
  }, [liveScan?.scan_id, token, refreshStats]);

  const handleStartScan = async () => {
    if (!target.trim() || !confirmed) return;
    setSubmitting(true);
    setActionError("");
    try {
      const scan = await createScan(target.trim(), scanName.trim() || undefined, profile);
      setLiveScan({
        scan_id: scan.id,
        target: scan.target_value || target.trim(),
        status: scan.status,
        progress: scan.progress,
        current_step: scan.current_step,
        risk_score: scan.risk_score,
        logs: [],
      });
      notify(`Started ${profile} assessment on ${scan.target_value || target.trim()}`, "success");
      setTarget("");
      setScanName("");
      setConfirmed(false);
      refreshStats();
      loadSidebarAndRecent();
    } catch (err: any) {
      setActionError(err?.message || "Failed to start scan");
    } finally {
      setSubmitting(false);
    }
  };

  const handleCancelLiveScan = async () => {
    if (!liveScan) return;
    try {
      const updated = await cancelScan(liveScan.scan_id);
      setLiveScan((prev) => (prev ? { ...prev, status: updated.status, current_step: updated.current_step } : null));
      notify("Assessment cancelled", "info");
      refreshStats();
      loadSidebarAndRecent();
    } catch (err: any) {
      setActionError(err?.message || "Failed to cancel scan");
    }
  };

  const handleCopyLogs = async () => {
    if (!liveScan?.logs.length) return;
    const text = liveScan.logs
      .map((l) => `[${new Date(l.created_at).toLocaleTimeString([], { hour12: false })}] [${l.level}] ${l.message}`)
      .join("\n");
    try {
      await navigator.clipboard.writeText(text);
      setCopiedLogs(true);
      notify("Telemetry stream copied to clipboard", "success");
      setTimeout(() => setCopiedLogs(false), 1800);
    } catch {
      notify("Clipboard access unavailable", "error");
    }
  };

  const severityBars = [
    {
      name: "Critical",
      value: stats?.critical_findings || 0,
      color: "bg-red-500",
      dot: "bg-red-500",
      text: "text-red-600 dark:text-red-400",
    },
    {
      name: "High",
      value: stats?.high_findings || 0,
      color: "bg-orange-500",
      dot: "bg-orange-500",
      text: "text-orange-600 dark:text-orange-400",
    },
    {
      name: "Medium",
      value: stats?.medium_findings || 0,
      color: "bg-amber-500",
      dot: "bg-amber-500",
      text: "text-amber-600 dark:text-amber-400",
    },
    {
      name: "Low",
      value: stats?.low_findings || 0,
      color: "bg-sky-500",
      dot: "bg-sky-500",
      text: "text-sky-600 dark:text-sky-400",
    },
  ];
  const totalSeverityFindings = severityBars.reduce((acc, s) => acc + s.value, 0);
  const trendData = stats?.historical_trend || [];
  const isScanActive = liveScan?.status === "queued" || liveScan?.status === "running";

  const avgScore = stats?.average_risk_score ?? 0;
  const kpis = [
    {
      label: "Total Assessments",
      value: stats?.total_scans ?? 0,
      meta: `${stats?.running_scans ?? 0} running now`,
      icon: Activity,
      accentBorder: "border-t-sky-500",
      iconWrap: "bg-sky-50 border-sky-200/80 text-sky-600 dark:bg-sky-500/10 dark:border-sky-500/20 dark:text-sky-400",
    },
    {
      label: "Average Risk Score",
      value: `${avgScore}`,
      suffix: "/100",
      meta: `${stats?.completed_scans ?? 0} completed scans`,
      icon: Shield,
      accentBorder: avgScore >= 70 ? "border-t-red-500" : avgScore >= 40 ? "border-t-amber-500" : "border-t-emerald-500",
      iconWrap:
        avgScore >= 70
          ? "bg-red-50 border-red-200/80 text-red-600 dark:bg-red-500/10 dark:border-red-500/20 dark:text-red-400"
          : avgScore >= 40
          ? "bg-amber-50 border-amber-200/80 text-amber-600 dark:bg-amber-500/10 dark:border-amber-500/20 dark:text-amber-400"
          : "bg-emerald-50 border-emerald-200/80 text-emerald-600 dark:bg-emerald-500/10 dark:border-emerald-500/20 dark:text-emerald-400",
    },
    {
      label: "Critical & High",
      value: (stats?.critical_findings ?? 0) + (stats?.high_findings ?? 0),
      meta: `${stats?.critical_findings ?? 0} critical · ${stats?.high_findings ?? 0} high`,
      icon: AlertTriangle,
      accentBorder: "border-t-red-500",
      iconWrap: "bg-red-50 border-red-200/80 text-red-600 dark:bg-red-500/10 dark:border-red-500/20 dark:text-red-400",
    },
    {
      label: "Medium & Low",
      value: (stats?.medium_findings ?? 0) + (stats?.low_findings ?? 0),
      meta: `${stats?.medium_findings ?? 0} medium · ${stats?.low_findings ?? 0} low`,
      icon: CheckCircle2,
      accentBorder: "border-t-emerald-500",
      iconWrap:
        "bg-emerald-50 border-emerald-200/80 text-emerald-600 dark:bg-emerald-500/10 dark:border-emerald-500/20 dark:text-emerald-400",
    },
  ];

  const activeStageIndex = liveScan
    ? PIPELINE_STAGES.reduce((acc, s, idx) => (liveScan.progress >= s.threshold ? idx : acc), -1)
    : -1;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
            Security Overview
          </h1>
          <p className="text-sm text-zinc-500 mt-0.5">
            Monitor attack surface posture, run live network/web assessments, and track exposure trends.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => {
              document.getElementById("launch-assessment")?.scrollIntoView({ behavior: "smooth" });
              window.setTimeout(() => targetInputRef.current?.focus(), 250);
            }}
            className="btn-accent lg:hidden"
          >
            <Zap className="h-3.5 w-3.5" /> New Scan
          </button>
          <button onClick={() => navigate("/targets")} className="btn-secondary">
            Manage Assets
          </button>
          <button onClick={() => navigate("/reports")} className="btn-secondary">
            All Reports <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-xs font-medium text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-400">
          {error}
        </div>
      )}

      {/* KPI Strip */}
      <section className="grid gap-3 sm:gap-4 grid-cols-2 xl:grid-cols-4">
        {kpis.map((kpi) => (
          <div
            key={kpi.label}
            className={`surface-card-hover rounded-xl border-t-2 ${kpi.accentBorder} p-4 sm:p-5 flex items-start justify-between gap-2`}
          >
            <div className="min-w-0">
              <p className="text-xs font-medium text-zinc-600 dark:text-zinc-400">{kpi.label}</p>
              {loading ? (
                <div className="mt-2.5 space-y-2">
                  <div className="skeleton h-7 w-16" />
                  <div className="skeleton h-3 w-28" />
                </div>
              ) : (
                <>
                  <div className="mt-2 flex items-baseline gap-0.5 tabular-nums">
                    <span className="text-2xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
                      {kpi.value}
                    </span>
                    {kpi.suffix && <span className="text-xs font-medium text-zinc-500 dark:text-zinc-400">{kpi.suffix}</span>}
                  </div>
                  <p className="mt-1 text-xs text-zinc-600 dark:text-zinc-400">{kpi.meta}</p>
                </>
              )}
            </div>
            <div className={`rounded-xl border p-2.5 ${kpi.iconWrap}`}>
              <kpi.icon className="h-4 w-4" />
            </div>
          </div>
        ))}
      </section>

      {/* Main Command Grid */}
      <section className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_340px] xl:grid-cols-[minmax(0,1fr)_380px] items-start">
        <div className="space-y-6 min-w-0">
          {/* Live Execution Tracker */}
          <div className="surface-card rounded-xl overflow-hidden">
            <div className="flex items-center justify-between border-b border-zinc-200/80 dark:border-zinc-800 px-5 py-3.5 bg-zinc-50/50 dark:bg-zinc-900/40">
              <div className="flex items-center gap-2 min-w-0">
                <span className="flex h-6 w-6 items-center justify-center rounded-md bg-sky-500/10 text-sky-600 dark:text-sky-400">
                  <Activity className="h-3.5 w-3.5 shrink-0" />
                </span>
                <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">Live Assessment Runner</h2>
                {liveScan && (
                  <span className="truncate rounded-md bg-zinc-100 dark:bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-600 dark:text-zinc-300 font-mono">
                    {liveScan.target}
                  </span>
                )}
              </div>
              <div className="flex items-center gap-2 shrink-0">
                {isScanActive && (
                  <button
                    onClick={handleCancelLiveScan}
                    className="inline-flex items-center gap-1 rounded-lg border border-red-200 bg-red-50 px-2.5 py-1 text-xs font-medium text-red-700 hover:bg-red-100 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-400 transition-colors"
                  >
                    <XCircle className="h-3.5 w-3.5" /> Cancel
                  </button>
                )}
                {liveScan?.status === "completed" && (
                  <button
                    onClick={() => navigate(`/reports?scanId=${liveScan.scan_id}`)}
                    className="btn-accent py-1 px-2.5 text-xs"
                  >
                    Inspect Report <ArrowUpRight className="h-3.5 w-3.5" />
                  </button>
                )}
                {liveScan && !isScanActive && (
                  <button
                    type="button"
                    onClick={() => setLiveScan(null)}
                    title="Clear tracker"
                    aria-label="Clear live assessment tracker"
                    className="rounded-lg p-1 text-zinc-400 hover:bg-zinc-200/70 hover:text-zinc-700 dark:hover:bg-zinc-800"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            </div>

            <div className="p-5">
              {!liveScan ? (
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 py-2">
                  <div className="flex items-center gap-3.5">
                    <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl surface-subtle">
                      <ShieldCheck className="h-5 w-5 text-sky-500" />
                    </div>
                    <div>
                      <p className="text-sm font-medium text-zinc-900 dark:text-zinc-100">Engine ready for live probing</p>
                      <p className="text-xs text-zinc-500 mt-0.5">
                        Configure an authorized target on the right to stream real-time port, TLS, HTTP, and DNS telemetry.
                      </p>
                    </div>
                  </div>
                </div>
              ) : (
                <div className="space-y-4">
                  {/* Pipeline steps */}
                  <div className="grid grid-cols-5 gap-2">
                    {PIPELINE_STAGES.map((stage, idx) => {
                      const done = liveScan.progress >= stage.threshold;
                      const failed = liveScan.status === "failed" || liveScan.status === "cancelled";
                      const isCurrent = isScanActive && idx === activeStageIndex + 1;
                      return (
                        <div key={stage.label} className="space-y-1.5">
                          <div className="h-1.5 rounded-full bg-zinc-200 dark:bg-zinc-800 overflow-hidden">
                            <div
                              className={`h-full rounded-full transition-all duration-500 ${
                                failed
                                  ? "bg-red-500/80 w-full"
                                  : done
                                  ? "bg-sky-500 w-full"
                                  : isCurrent
                                  ? "bg-sky-400/80 w-1/2 animate-pulse"
                                  : "w-0"
                              }`}
                            />
                          </div>
                          <div className="flex items-center gap-1">
                            {done && !failed && <Check className="h-3 w-3 text-sky-500 shrink-0" />}
                            <p
                              className={`text-[11px] font-medium truncate ${
                                done ? "text-zinc-900 dark:text-zinc-100" : "text-zinc-600 dark:text-zinc-400"
                              }`}
                            >
                              {stage.label}
                            </p>
                          </div>
                        </div>
                      );
                    })}
                  </div>

                  <div className="flex items-center justify-between gap-2 text-xs rounded-lg surface-subtle px-3 py-2">
                    <span className="font-medium text-zinc-700 dark:text-zinc-300 truncate">{liveScan.current_step}</span>
                    <div className="flex items-center gap-2 shrink-0 tabular-nums">
                      <span className="font-semibold text-zinc-900 dark:text-zinc-100">{liveScan.progress}%</span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                          liveScan.status === "completed"
                            ? "bg-emerald-50 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-400"
                            : liveScan.status === "failed" || liveScan.status === "cancelled"
                            ? "bg-red-50 text-red-700 dark:bg-red-500/10 dark:text-red-400"
                            : "bg-sky-50 text-sky-700 dark:bg-sky-500/10 dark:text-sky-400 animate-pulse"
                        }`}
                      >
                        {liveScan.status}
                      </span>
                    </div>
                  </div>

                  {liveScan.logs.length > 0 && (
                    <div className="rounded-xl border border-zinc-800 bg-[#09090b] p-3 text-xs font-mono text-zinc-300">
                      <div className="flex items-center justify-between text-zinc-400 pb-2 mb-2 border-b border-zinc-800/90 text-[11px]">
                        <span className="flex items-center gap-1.5">
                          <Terminal className="h-3.5 w-3.5 text-sky-400" />
                          <span>Telemetry Stream</span>
                          <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] text-zinc-400 tabular-nums">
                            {liveScan.logs.length} lines
                          </span>
                        </span>
                        <button
                          type="button"
                          onClick={handleCopyLogs}
                          className="inline-flex items-center gap-1 rounded bg-zinc-800/90 px-2 py-0.5 text-[10px] font-medium text-zinc-200 hover:bg-zinc-700 transition-colors"
                        >
                          {copiedLogs ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                          {copiedLogs ? "Copied" : "Copy Logs"}
                        </button>
                      </div>
                      <div ref={logContainerRef} className="max-h-40 overflow-y-auto space-y-1">
                        {liveScan.logs.map((log) => (
                          <div key={log.id} className="flex gap-2 leading-relaxed">
                            <span className="text-zinc-500 shrink-0">
                              {new Date(log.created_at).toLocaleTimeString([], { hour12: false })}
                            </span>
                            <span
                              className={
                                log.level === "ERROR"
                                  ? "text-red-400"
                                  : log.level === "WARN"
                                  ? "text-amber-400"
                                  : "text-sky-400"
                              }
                            >
                              [{log.level}]
                            </span>
                            <span className="text-zinc-200 break-all">{log.message}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* Analytics Row */}
          <div className="grid gap-6 md:grid-cols-2">
            <div className="surface-card rounded-xl p-5">
              <div className="flex items-start justify-between gap-2 mb-4">
                <div>
                  <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">Risk Score Trend</h2>
                  <p className="text-[11px] text-zinc-600 dark:text-zinc-400 mt-0.5">Historical exposure trajectory</p>
                </div>
                <span className="shrink-0 whitespace-nowrap rounded-md bg-zinc-100 dark:bg-zinc-800 px-2 py-0.5 text-[11px] font-medium text-zinc-600 dark:text-zinc-300">
                  Latest 10
                </span>
              </div>
              {trendData.length > 0 ? (
                <div className="h-[210px] text-zinc-200 dark:text-zinc-800">
                  <Suspense fallback={<div className="skeleton h-full w-full rounded-lg" />}>
                    <RiskTrendChart data={trendData} />
                  </Suspense>
                </div>
              ) : (
                <div className="flex h-[210px] items-center justify-center rounded-lg surface-subtle text-xs text-zinc-600 dark:text-zinc-400">
                  Complete assessments to visualize risk trends.
                </div>
              )}
            </div>

            <div className="surface-card rounded-xl p-5 flex flex-col justify-between">
              <div className="flex items-start justify-between gap-2 mb-4">
                <div>
                  <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">Exposure by Severity</h2>
                  <p className="text-[11px] text-zinc-600 dark:text-zinc-400 mt-0.5">Active findings across completed scans</p>
                </div>
                <span className="shrink-0 whitespace-nowrap rounded-md bg-zinc-100 dark:bg-zinc-800 px-2 py-0.5 text-[11px] font-medium text-zinc-600 dark:text-zinc-300 tabular-nums">
                  {totalSeverityFindings} total
                </span>
              </div>
              {totalSeverityFindings > 0 ? (
                <div className="space-y-4 my-auto">
                  {/* Segmented overview bar */}
                  <div className="flex h-2.5 w-full rounded-full overflow-hidden bg-zinc-100 dark:bg-zinc-800 gap-0.5">
                    {severityBars.map((bar) => {
                      const pct = (bar.value / totalSeverityFindings) * 100;
                      if (bar.value === 0) return null;
                      return (
                        <div
                          key={bar.name}
                          className={`${bar.color} transition-all duration-500`}
                          style={{ width: `${Math.max(3, pct)}%` }}
                          title={`${bar.name}: ${bar.value}`}
                        />
                      );
                    })}
                  </div>

                  <div className="space-y-3">
                    {severityBars.map((bar) => {
                      const pct = Math.round((bar.value / totalSeverityFindings) * 100);
                      return (
                        <div key={bar.name} className="space-y-1">
                          <div className="flex items-center justify-between text-xs">
                            <span className="flex items-center gap-2 font-medium text-zinc-700 dark:text-zinc-300">
                              <span className={`h-2 w-2 rounded-full ${bar.dot}`} />
                              <span className={bar.text}>{bar.name}</span>
                            </span>
                            <span className="tabular-nums text-zinc-700 dark:text-zinc-300 font-semibold">
                              {bar.value} <span className="text-zinc-500 dark:text-zinc-400 font-normal">({pct}%)</span>
                            </span>
                          </div>
                          <div className="h-1.5 rounded-full bg-zinc-100 dark:bg-zinc-800/80 overflow-hidden">
                            <div
                              className={`h-full rounded-full ${bar.color} transition-all duration-500`}
                              style={{ width: `${Math.max(bar.value > 0 ? 4 : 0, pct)}%` }}
                            />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ) : (
                <div className="flex h-[210px] items-center justify-center rounded-lg surface-subtle text-xs text-zinc-600 dark:text-zinc-400">
                  No vulnerability metrics recorded yet.
                </div>
              )}
            </div>
          </div>

          {/* Recent Assessments */}
          <div className="surface-card rounded-xl overflow-hidden">
            <div className="flex items-center justify-between border-b border-zinc-200/80 dark:border-zinc-800 px-5 py-3.5 bg-zinc-50/50 dark:bg-zinc-900/40">
              <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">Recent Assessments</h2>
              <button
                onClick={() => navigate("/reports")}
                className="inline-flex items-center gap-1 text-xs font-medium text-sky-600 hover:text-sky-700 dark:text-sky-400"
              >
                All reports <ArrowRight className="h-3 w-3" />
              </button>
            </div>
            {recentScans.length === 0 ? (
              <div className="p-8 text-center space-y-3">
                <p className="text-xs text-zinc-600 dark:text-zinc-400">
                  No assessments run yet. Launch a real scan from the panel or load baseline sample assessments to explore the workspace.
                </p>
                <button
                  type="button"
                  disabled={seedingSample}
                  onClick={handleLoadSample}
                  className="btn-secondary inline-flex"
                >
                  <Zap className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                  <span>{seedingSample ? "Loading Sample Data..." : "Load Sample Assessments"}</span>
                </button>
              </div>
            ) : (
              <div className="divide-y divide-zinc-200/70 dark:divide-zinc-800/80">
                {recentScans.map((scan) => (
                  <div
                    key={scan.id}
                    onClick={() => navigate(`/reports?scanId=${scan.id}`)}
                    className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 sm:gap-4 px-4 sm:px-5 py-3 text-sm cursor-pointer hover:bg-zinc-50/90 dark:hover:bg-zinc-900/50 transition-colors"
                  >
                    <div className="min-w-0">
                      <div className="font-mono text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                        {scan.target_value || scan.name}
                      </div>
                      <div className="text-[11px] text-zinc-600 dark:text-zinc-400 truncate mt-0.5">
                        #{scan.id} · {scan.name} · {new Date(scan.created_at).toLocaleString()}
                      </div>
                    </div>
                    <div className="flex items-center justify-between sm:justify-end gap-2.5 shrink-0">
                      {scan.status === "completed" ? (
                        <span
                          className={`tabular-nums rounded-md px-2 py-0.5 text-xs font-semibold ${
                            scan.risk_score >= 70
                              ? "bg-red-50 text-red-700 dark:bg-red-500/10 dark:text-red-400"
                              : scan.risk_score >= 40
                              ? "bg-amber-50 text-amber-700 dark:bg-amber-500/10 dark:text-amber-400"
                              : "bg-emerald-50 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-400"
                          }`}
                        >
                          {scan.risk_score}/100
                        </span>
                      ) : (
                        <span className="rounded-md bg-zinc-100 dark:bg-zinc-800 px-2 py-0.5 text-[11px] font-medium uppercase text-zinc-600 dark:text-zinc-400">
                          {scan.status}
                        </span>
                      )}
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          navigate(`/reports?scanId=${scan.id}`);
                        }}
                        className="btn-secondary"
                      >
                        Inspect
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Launch Assessment Panel */}
        <div id="launch-assessment" className="h-fit lg:sticky lg:top-6 surface-card rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-zinc-200/70 dark:border-zinc-800/80 pb-3">
            <div className="flex items-center gap-2">
              <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-sky-500/10 text-sky-600 dark:text-sky-400">
                <Zap className="h-4 w-4" />
              </span>
              <div>
                <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">Launch Assessment</h2>
                <p className="text-[11px] text-zinc-500">Live non-destructive scanner</p>
              </div>
            </div>
          </div>

          {actionError && (
            <div className="flex items-start justify-between gap-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs font-medium text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-400">
              <span>{actionError}</span>
              <button type="button" onClick={() => setActionError("")} aria-label="Dismiss error" className="shrink-0">
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          <div>
            <div className="flex items-center justify-between mb-1.5">
              <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">Target Asset</label>
              {detectTargetHint(target) && (
                <span className="rounded bg-sky-50 dark:bg-sky-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-sky-700 dark:text-sky-300">
                  {detectTargetHint(target)}
                </span>
              )}
            </div>
            <input
              ref={targetInputRef}
              className="input-base font-mono text-xs"
              placeholder="example.com, https://app.com, or IP"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              disabled={submitting}
            />
            {savedTargets.length > 0 && (
              <div className="mt-2 flex flex-wrap gap-1.5">
                {savedTargets.map((item) => {
                  const selected = target.trim() === item.value;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setTarget(item.value)}
                      className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium transition-all ${
                        selected
                          ? "border-sky-500 bg-sky-50 text-sky-700 dark:bg-sky-500/15 dark:text-sky-300"
                          : "border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-900 text-zinc-600 dark:text-zinc-300 hover:border-sky-400 hover:text-sky-600 dark:hover:text-sky-400"
                      }`}
                    >
                      {item.value}
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          <div>
            <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-1.5">Scan Depth</label>
            <div className="grid grid-cols-3 rounded-xl bg-zinc-100 dark:bg-zinc-900 p-1 gap-1 border border-zinc-200/70 dark:border-zinc-800">
              {PROFILE_OPTIONS.map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setProfile(opt.id)}
                  className={`rounded-lg py-1.5 px-1 text-xs font-medium transition-colors flex flex-col items-center ${
                    profile === opt.id
                      ? "bg-white text-zinc-900 shadow-sm dark:bg-zinc-800 dark:text-zinc-100"
                      : "text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200"
                  }`}
                >
                  <span>{opt.label}</span>
                  <span className="text-[10px] font-normal text-zinc-500 dark:text-zinc-400">{opt.badge}</span>
                </button>
              ))}
            </div>
            <p className="mt-1.5 text-[11px] text-zinc-500">
              {PROFILE_OPTIONS.find((p) => p.id === profile)?.desc}
            </p>
          </div>

          <div>
            <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300 mb-1.5">
              Assessment Label <span className="text-zinc-500 dark:text-zinc-400 font-normal">(Optional)</span>
            </label>
            <input
              className="input-base"
              placeholder="e.g. Production Edge Baseline"
              value={scanName}
              onChange={(e) => setScanName(e.target.value)}
              disabled={submitting}
            />
          </div>

          <label className="flex items-start gap-2.5 rounded-xl surface-subtle p-3 cursor-pointer hover:border-zinc-300 dark:hover:border-zinc-700 transition-colors">
            <input
              type="checkbox"
              className="mt-0.5 h-3.5 w-3.5 rounded border-zinc-300 text-sky-600 focus:ring-sky-500 cursor-pointer"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
              disabled={submitting}
            />
            <span className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
              I confirm explicit authorization to run non-destructive security checks against this target.
            </span>
          </label>

          <button
            className="btn-accent w-full py-2.5"
            onClick={handleStartScan}
            disabled={!target.trim() || !confirmed || submitting}
          >
            {submitting ? (
              <>
                <div className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-current border-t-transparent" />
                Initializing...
              </>
            ) : (
              <>
                <Zap className="h-3.5 w-3.5" />
                <span>Start {profile.charAt(0).toUpperCase() + profile.slice(1)} Scan</span>
              </>
            )}
          </button>
        </div>
      </section>
    </div>
  );
}
