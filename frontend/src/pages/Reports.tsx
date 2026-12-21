import React, { Suspense, lazy, useEffect, useMemo, useState } from "react";
import { createPortal } from "react-dom";
import { useSearchParams } from "react-router-dom";
import {
  deleteScan,
  downloadPdfReport,
  duplicateScan,
  fetchScanDetail,
  fetchScans,
  generateExportReport,
  loadSampleWorkspace,
  triageFinding,
} from "../api/client";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { useToast } from "../context/ToastContext";
import type { Finding, ScanDetail, ScanSummary, TriageStatus } from "../types/api";
import {
  computePostureAndCompliance,
  detectStackFromFindings,
  getRemediationSnippet,
} from "../utils/securityIntelligence";

const PostureRadarChart = lazy(() => import("../components/PostureRadarChart"));
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  FileCode2,
  FileSpreadsheet,
  FileText,
  FileWarning,
  GitCompare,
  MessageSquarePlus,
  RefreshCw,
  Search,
  Shield,
  ShieldCheck,
  Terminal,
  Trash2,
  Wrench,
  X,
} from "lucide-react";

const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const SEVERITY_BADGES: Record<string, string> = {
  critical: "bg-red-50 text-red-700 border-red-200 dark:bg-red-500/10 dark:text-red-400 dark:border-red-500/30",
  high: "bg-orange-50 text-orange-700 border-orange-200 dark:bg-orange-500/10 dark:text-orange-400 dark:border-orange-500/30",
  medium: "bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-500/10 dark:text-amber-400 dark:border-amber-500/30",
  low: "bg-sky-50 text-sky-700 border-sky-200 dark:bg-sky-500/10 dark:text-sky-400 dark:border-sky-500/30",
  info: "bg-zinc-100 text-zinc-700 border-zinc-200 dark:bg-zinc-800 dark:text-zinc-300 dark:border-zinc-700",
};

const SEVERITY_STRIPE: Record<string, string> = {
  critical: "border-l-[3px] border-l-red-500",
  high: "border-l-[3px] border-l-orange-500",
  medium: "border-l-[3px] border-l-amber-500",
  low: "border-l-[3px] border-l-sky-500",
  info: "border-l-[3px] border-l-zinc-400",
};

function csvEscape(val: unknown): string {
  return `"${String(val ?? "").replace(/"/g, '""')}"`;
}

export function Reports() {
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [errorMsg, setErrorMsg] = useState("");

  const [selectedScan, setSelectedScan] = useState<ScanDetail | null>(null);
  const [modalTab, setModalTab] = useState<"findings" | "overview" | "logs">("findings");
  const [findingSeverityFilter, setFindingSeverityFilter] = useState<string>("all");
  const [findingTriageFilter, setFindingTriageFilter] = useState<string>("all");
  const [findingSearch, setFindingSearch] = useState("");
  const [logLevelFilter, setLogLevelFilter] = useState<"ALL" | "INFO" | "WARN" | "ERROR">("ALL");
  const [editingNoteId, setEditingNoteId] = useState<number | null>(null);
  const [noteDraft, setNoteDraft] = useState("");
  const [detailLoading, setDetailLoading] = useState(false);
  const [copiedFindingId, setCopiedFindingId] = useState<number | null>(null);
  const [copiedLogs, setCopiedLogs] = useState(false);
  const [triagingId, setTriagingId] = useState<number | null>(null);
  const [pendingDeleteScan, setPendingDeleteScan] = useState<ScanSummary | null>(null);
  const [deletingScan, setDeletingScan] = useState(false);
  const [searchParams, setSearchParams] = useSearchParams();

  const [compareBaselineId, setCompareBaselineId] = useState<string>("");
  const [compareTargetId, setCompareTargetId] = useState<string>("");
  const [comparison, setComparison] = useState<{
    baseline: ScanDetail;
    current: ScanDetail;
    newFindings: Finding[];
    resolvedFindings: Finding[];
    persistentFindings: Finding[];
  } | null>(null);
  const [comparing, setComparing] = useState(false);
  const [seedingSample, setSeedingSample] = useState(false);

  const { notify } = useToast();

  useEffect(() => {
    loadScans();
  }, []);

  useEffect(() => {
    const scanIdParam = searchParams.get("scanId");
    if (scanIdParam) {
      const idNum = Number(scanIdParam);
      if (!Number.isNaN(idNum)) openScanDetail(idNum);
    }
  }, [searchParams]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || pendingDeleteScan) return;
      if (comparison) {
        setComparison(null);
      } else if (selectedScan || detailLoading) {
        closeModal();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  async function loadScans() {
    try {
      setScans(await fetchScans());
    } catch (err: any) {
      setErrorMsg(err?.message || "Failed to load scan reports");
    } finally {
      setLoading(false);
    }
  }

  async function handleLoadSample() {
    setSeedingSample(true);
    setErrorMsg("");
    try {
      const res = await loadSampleWorkspace();
      notify(
        res.scans_created > 0
          ? `Loaded ${res.scans_created} sample assessments & ${res.findings_created} findings`
          : "Sample data already available",
        "success"
      );
      await loadScans();
    } catch (err: any) {
      setErrorMsg(err?.message || "Failed to load sample assessments");
    } finally {
      setSeedingSample(false);
    }
  }

  async function openScanDetail(scanId: number) {
    setDetailLoading(true);
    setFindingSeverityFilter("all");
    setFindingTriageFilter("all");
    setFindingSearch("");
    setLogLevelFilter("ALL");
    setEditingNoteId(null);
    setModalTab("findings");
    setErrorMsg("");
    try {
      setSelectedScan(await fetchScanDetail(scanId));
    } catch (err: any) {
      setErrorMsg(err?.message || "Could not load scan findings");
    } finally {
      setDetailLoading(false);
    }
  }

  function closeModal() {
    setSelectedScan(null);
    setEditingNoteId(null);
    if (searchParams.has("scanId")) {
      searchParams.delete("scanId");
      setSearchParams(searchParams);
    }
  }

  const triggerBlobDownload = (blob: Blob, filename: string) => {
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    window.URL.revokeObjectURL(url);
    document.body.removeChild(a);
  };

  const handleDownloadPdf = async (scanId: number) => {
    try {
      triggerBlobDownload(await downloadPdfReport(scanId), `aegissec_report_${scanId}.pdf`);
      notify(`Exported PDF report #${scanId}`, "success");
    } catch (err: any) {
      setErrorMsg(err?.message || "Could not download PDF report.");
    }
  };

  const handleExportFormat = async (scanId: number, format: "json" | "html") => {
    try {
      const result = await generateExportReport(scanId, format);
      const mime = format === "json" ? "application/json" : "text/html";
      triggerBlobDownload(new Blob([result.content], { type: mime }), `aegissec_report_${scanId}.${format}`);
      notify(`Exported ${format.toUpperCase()} report #${scanId}`, "success");
    } catch (err: any) {
      setErrorMsg(err?.message || `Could not export ${format.toUpperCase()} report.`);
    }
  };

  const handleExportCsv = (scan: ScanDetail) => {
    const headers = [
      "Scan ID",
      "Target",
      "Finding Title",
      "Severity",
      "CVSS",
      "Triage Status",
      "Analyst Note",
      "Priority",
      "OWASP",
      "MITRE ATT&CK",
      "CWE",
      "Evidence",
      "Recommendation",
    ];
    const rows = scan.findings.map((f) => [
      scan.id,
      scan.target_value || "",
      f.title,
      f.severity,
      f.cvss,
      f.triage_status || "open",
      f.triage_note || "",
      f.remediation_priority || "",
      f.owasp || "",
      f.mitre_attack || "",
      f.cwe || "",
      f.evidence || "",
      f.recommendation,
    ]);
    const csvContent = [headers.map(csvEscape).join(","), ...rows.map((r) => r.map(csvEscape).join(","))].join("\n");
    triggerBlobDownload(new Blob([csvContent], { type: "text/csv;charset=utf-8;" }), `aegissec_findings_${scan.id}.csv`);
    notify(`Exported CSV findings for scan #${scan.id}`, "success");
  };

  const handleRunComparison = async () => {
    if (!compareBaselineId || !compareTargetId || compareBaselineId === compareTargetId) return;
    setComparing(true);
    setErrorMsg("");
    try {
      const [baseline, current] = await Promise.all([
        fetchScanDetail(Number(compareBaselineId)),
        fetchScanDetail(Number(compareTargetId)),
      ]);
      const baseTitles = new Set(baseline.findings.map((f) => f.title));
      const currTitles = new Set(current.findings.map((f) => f.title));

      setComparison({
        baseline,
        current,
        newFindings: current.findings.filter((f) => !baseTitles.has(f.title)),
        resolvedFindings: baseline.findings.filter((f) => !currTitles.has(f.title)),
        persistentFindings: current.findings.filter((f) => baseTitles.has(f.title)),
      });
    } catch (err: any) {
      setErrorMsg(err?.message || "Failed to compare selected scans");
    } finally {
      setComparing(false);
    }
  };

  const handleCopyComparisonMarkdown = async () => {
    if (!comparison) return;
    const delta = comparison.current.risk_score - comparison.baseline.risk_score;
    const lines = [
      `# AegisSec Baseline Comparison`,
      `- **Baseline**: #${comparison.baseline.id} (${comparison.baseline.target_value}) — Risk **${comparison.baseline.risk_score}/100**`,
      `- **Current**: #${comparison.current.id} (${comparison.current.target_value}) — Risk **${comparison.current.risk_score}/100**`,
      `- **Delta**: ${delta > 0 ? `+${delta}` : delta}`,
      ``,
      `## Newly Introduced (${comparison.newFindings.length})`,
      ...(comparison.newFindings.length
        ? comparison.newFindings.map((f) => `- [${f.severity.toUpperCase()}] ${f.title} (CVSS ${f.cvss})`)
        : ["- None"]),
      ``,
      `## Resolved (${comparison.resolvedFindings.length})`,
      ...(comparison.resolvedFindings.length
        ? comparison.resolvedFindings.map((f) => `- [${f.severity.toUpperCase()}] ${f.title}`)
        : ["- None"]),
    ];
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      notify("Comparison markdown copied to clipboard", "success");
    } catch {
      notify("Clipboard access unavailable", "error");
    }
  };

  const handleRerun = async (scanId: number) => {
    try {
      await duplicateScan(scanId);
      notify(`Queued re-run of scan #${scanId}`, "success");
      await loadScans();
    } catch (err: any) {
      setErrorMsg(err?.message || "Could not re-run scan.");
    }
  };

  const confirmDeleteScan = async () => {
    if (!pendingDeleteScan) return;
    setDeletingScan(true);
    try {
      await deleteScan(pendingDeleteScan.id);
      if (selectedScan?.id === pendingDeleteScan.id) closeModal();
      notify(`Deleted scan #${pendingDeleteScan.id}`, "info");
      setPendingDeleteScan(null);
      await loadScans();
    } catch (err: any) {
      setErrorMsg(err?.message || "Could not delete scan.");
      setPendingDeleteScan(null);
    } finally {
      setDeletingScan(false);
    }
  };

  const completedScans = useMemo(() => scans.filter((s) => s.status === "completed"), [scans]);

  const reportStats = useMemo(() => {
    const running = scans.filter((s) => s.status === "running" || s.status === "queued").length;
    const failed = scans.filter((s) => s.status === "failed" || s.status === "cancelled").length;
    const avgRisk = completedScans.length
      ? Math.round(completedScans.reduce((acc, s) => acc + (s.risk_score || 0), 0) / completedScans.length)
      : 0;
    return { completed: completedScans.length, running, failed, avgRisk };
  }, [scans, completedScans]);

  const filteredScans = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return scans.filter((scan) => {
      if (statusFilter !== "all" && scan.status !== statusFilter) return false;
      if (!q) return true;
      return (
        scan.name.toLowerCase().includes(q) ||
        (scan.target_value || "").toLowerCase().includes(q) ||
        String(scan.id).includes(q)
      );
    });
  }, [scans, searchQuery, statusFilter]);

  const severityCounts = useMemo(() => {
    const counts: Record<string, number> = { all: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    if (!selectedScan?.findings) return counts;
    counts.all = selectedScan.findings.length;
    for (const f of selectedScan.findings) {
      const k = f.severity.toLowerCase();
      counts[k] = (counts[k] ?? 0) + 1;
    }
    return counts;
  }, [selectedScan]);

  const triagedCount = useMemo(() => {
    if (!selectedScan?.findings) return 0;
    return selectedScan.findings.filter((f) => f.triage_status && f.triage_status !== "open").length;
  }, [selectedScan]);

  const sortedFindings: Finding[] = useMemo(() => {
    if (!selectedScan?.findings) return [];
    const q = findingSearch.trim().toLowerCase();
    return [...selectedScan.findings]
      .filter((f) => findingSeverityFilter === "all" || f.severity.toLowerCase() === findingSeverityFilter)
      .filter((f) => findingTriageFilter === "all" || (f.triage_status || "open") === findingTriageFilter)
      .filter((f) => {
        if (!q) return true;
        return (
          f.title.toLowerCase().includes(q) ||
          f.description.toLowerCase().includes(q) ||
          (f.evidence || "").toLowerCase().includes(q) ||
          (f.cwe || "").toLowerCase().includes(q) ||
          (f.owasp || "").toLowerCase().includes(q)
        );
      })
      .sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 99) - (SEVERITY_ORDER[b.severity] ?? 99));
  }, [selectedScan, findingSeverityFilter, findingTriageFilter, findingSearch]);

  const filteredModalLogs = useMemo(() => {
    const logs = selectedScan?.logs || [];
    if (logLevelFilter === "ALL") return logs;
    return logs.filter((l) => l.level.toUpperCase() === logLevelFilter);
  }, [selectedScan?.logs, logLevelFilter]);

  const detectedStack = useMemo(
    () => (selectedScan ? detectStackFromFindings(selectedScan.findings) : "generic"),
    [selectedScan]
  );

  const postureAndCompliance = useMemo(
    () => (selectedScan ? computePostureAndCompliance(selectedScan.findings) : null),
    [selectedScan]
  );

  const handleTriageChange = async (findingId: number, status: TriageStatus, note?: string) => {
    if (!selectedScan) return;
    setTriagingId(findingId);
    try {
      const updated = await triageFinding(selectedScan.id, findingId, status, note);
      setSelectedScan(updated);
      setScans((prev) => prev.map((s) => (s.id === updated.id ? { ...s, risk_score: updated.risk_score } : s)));
      if (note !== undefined) {
        setEditingNoteId(null);
        notify("Saved analyst triage note", "success");
      } else {
        notify(`Updated finding status to ${status.replace("_", " ")}`, "success");
      }
    } catch (err: any) {
      setErrorMsg(err?.message || "Failed to update finding triage status.");
    } finally {
      setTriagingId(null);
    }
  };

  const handleCopySnippet = async (findingId: number, code: string) => {
    try {
      await navigator.clipboard.writeText(code);
      setCopiedFindingId(findingId);
      notify("Remediation snippet copied", "success");
      setTimeout(() => setCopiedFindingId((curr) => (curr === findingId ? null : curr)), 2000);
    } catch {
      notify("Clipboard API unavailable", "error");
    }
  };

  const handleCopyModalLogs = async () => {
    if (!filteredModalLogs.length) return;
    const text = filteredModalLogs
      .map((l) => `[${new Date(l.created_at).toLocaleTimeString([], { hour12: false })}] [${l.level}] ${l.message}`)
      .join("\n");
    try {
      await navigator.clipboard.writeText(text);
      setCopiedLogs(true);
      notify("Execution telemetry copied", "success");
      setTimeout(() => setCopiedLogs(false), 1800);
    } catch {
      notify("Clipboard API unavailable", "error");
    }
  };

  const riskBadgeClass = (score: number) => {
    if (score >= 70) return "text-red-700 bg-red-50 border-red-200 dark:bg-red-500/10 dark:text-red-400 dark:border-red-500/30";
    if (score >= 40) return "text-amber-700 bg-amber-50 border-amber-200 dark:bg-amber-500/10 dark:text-amber-400 dark:border-amber-500/30";
    return "text-emerald-700 bg-emerald-50 border-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-400 dark:border-emerald-500/30";
  };

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="space-y-2">
          <div className="skeleton h-7 w-44" />
          <div className="skeleton h-4 w-80" />
        </div>
        <div className="surface-card rounded-xl p-5 space-y-3">
          {[1, 2, 3, 4].map((n) => (
            <div key={n} className="skeleton h-10 w-full" />
          ))}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
              Scan Reports
            </h1>
            <span className="rounded-full bg-zinc-100 dark:bg-zinc-800 px-2.5 py-0.5 text-[11px] font-semibold text-zinc-600 dark:text-zinc-300 tabular-nums">
              {scans.length}
            </span>
          </div>
          <p className="text-sm text-zinc-500 mt-0.5">
            Inspect evidence, triage findings with analyst notes, evaluate OWASP readiness, and export reports.
          </p>
        </div>

        <div className="flex flex-col sm:flex-row gap-2.5 items-stretch sm:items-center shrink-0 max-w-full">
          <div className="flex flex-nowrap overflow-x-auto max-w-full shrink-0 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 p-0.5">
            {["all", "completed", "running", "failed", "cancelled"].map((st) => (
              <button
                key={st}
                onClick={() => setStatusFilter(st)}
                className={`whitespace-nowrap rounded-md px-2.5 py-1.5 sm:py-1 text-xs font-medium capitalize transition-colors ${
                  statusFilter === st
                    ? "bg-zinc-900 text-white dark:bg-zinc-100 dark:text-zinc-900"
                    : "text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100"
                }`}
              >
                {st}
              </button>
            ))}
          </div>

          <div className="relative w-full sm:w-auto">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-zinc-400" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search target or #ID..."
              className="input-base pl-8 pr-8 py-2 sm:py-1.5 w-full sm:w-48 text-xs"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => setSearchQuery("")}
                aria-label="Clear search"
                className="absolute right-2.5 top-2 text-zinc-400 hover:text-zinc-600"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Report Summary Strip */}
      <section className="grid gap-4 grid-cols-2 lg:grid-cols-4">
        {[
          { label: "Completed Reports", value: reportStats.completed, icon: CheckCircle2, tone: "text-emerald-600 dark:text-emerald-400" },
          {
            label: "Avg Risk Score",
            value: `${reportStats.avgRisk}/100`,
            icon: Shield,
            tone:
              reportStats.avgRisk >= 70
                ? "text-red-600 dark:text-red-400"
                : reportStats.avgRisk >= 40
                ? "text-amber-600 dark:text-amber-400"
                : "text-emerald-600 dark:text-emerald-400",
          },
          { label: "Active Running", value: reportStats.running, icon: Activity, tone: "text-sky-600 dark:text-sky-400" },
          { label: "Failed / Cancelled", value: reportStats.failed, icon: AlertTriangle, tone: "text-red-600 dark:text-red-400" },
        ].map((card) => (
          <div key={card.label} className="surface-card-hover rounded-xl p-4 flex items-center justify-between">
            <div>
              <p className="text-[11px] font-medium text-zinc-500">{card.label}</p>
              <p className="mt-1 text-xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100 tabular-nums">
                {card.value}
              </p>
            </div>
            <div className="rounded-lg surface-subtle p-2">
              <card.icon className={`h-4 w-4 ${card.tone}`} />
            </div>
          </div>
        ))}
      </section>

      {completedScans.length >= 2 && (
        <div className="surface-card rounded-xl px-4 py-3 flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs font-medium text-zinc-700 dark:text-zinc-300">
            <span className="flex h-6 w-6 items-center justify-center rounded-md bg-sky-500/10 text-sky-600 dark:text-sky-400">
              <GitCompare className="h-3.5 w-3.5" />
            </span>
            <span>Compare Baselines</span>
          </div>
          <div className="flex flex-col sm:flex-row sm:flex-wrap sm:items-center gap-2 min-w-0">
            <select
              value={compareBaselineId}
              onChange={(e) => setCompareBaselineId(e.target.value)}
              className="input-base w-full sm:w-auto max-w-full py-1.5 text-xs"
            >
              <option value="">Baseline scan...</option>
              {completedScans.map((s) => (
                <option key={s.id} value={s.id}>
                  #{s.id} — {s.target_value} ({s.risk_score}/100)
                </option>
              ))}
            </select>
            <span className="text-xs text-zinc-500 hidden sm:inline">vs</span>
            <select
              value={compareTargetId}
              onChange={(e) => setCompareTargetId(e.target.value)}
              className="input-base w-full sm:w-auto max-w-full py-1.5 text-xs"
            >
              <option value="">Newer scan...</option>
              {completedScans.map((s) => (
                <option key={s.id} value={s.id}>
                  #{s.id} — {s.target_value} ({s.risk_score}/100)
                </option>
              ))}
            </select>
            <button
              onClick={handleRunComparison}
              disabled={!compareBaselineId || !compareTargetId || compareBaselineId === compareTargetId || comparing}
              className="btn-accent w-full sm:w-auto py-2 sm:py-1.5 px-3 text-xs"
            >
              {comparing ? "Comparing..." : "Compare"}
            </button>
          </div>
        </div>
      )}

      {errorMsg && (
        <div className="flex items-center justify-between gap-2 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-xs font-medium text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-400">
          <span>{errorMsg}</span>
          <button type="button" onClick={() => setErrorMsg("")} aria-label="Dismiss error">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      <div className="surface-card rounded-xl overflow-hidden">
        {/* Mobile Assessment Card List (< md) */}
        <div className="md:hidden divide-y divide-zinc-200/70 dark:divide-zinc-800/80">
          {filteredScans.length === 0 ? (
            <div className="py-12 px-4 text-center space-y-3">
              <FileWarning className="h-8 w-8 text-zinc-300 dark:text-zinc-700 mx-auto" />
              <div>
                <p className="text-sm font-medium text-zinc-700 dark:text-zinc-300">No reports found</p>
                <p className="text-xs text-zinc-600 dark:text-zinc-400 mt-1">
                  {scans.length === 0
                    ? "Run your first assessment from the Overview dashboard or load sample data."
                    : "Try clearing your search or status filter."}
                </p>
              </div>
              {scans.length === 0 && (
                <button
                  type="button"
                  disabled={seedingSample}
                  onClick={handleLoadSample}
                  className="btn-secondary inline-flex"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${seedingSample ? "animate-spin" : ""}`} />
                  <span>{seedingSample ? "Loading Sample Data..." : "Load Sample Reports"}</span>
                </button>
              )}
            </div>
          ) : (
            filteredScans.map((scan) => (
              <div
                key={scan.id}
                onClick={() => openScanDetail(scan.id)}
                className="p-4 space-y-3 cursor-pointer hover:bg-zinc-50/70 dark:hover:bg-zinc-900/40 transition-colors"
              >
                <div className="flex items-start justify-between gap-2.5">
                  <div className="min-w-0">
                    <div className="font-semibold text-sm text-zinc-900 dark:text-zinc-100 break-words">
                      {scan.name}
                    </div>
                    <div className="font-mono text-xs text-zinc-600 dark:text-zinc-400 break-all mt-0.5">
                      {scan.target_value || "Unknown"}
                    </div>
                    <div className="text-[11px] text-zinc-500 mt-1 tabular-nums">
                      #{scan.id} ·{" "}
                      {new Date(scan.created_at).toLocaleDateString(undefined, {
                        month: "short",
                        day: "numeric",
                        year: "numeric",
                      })}
                    </div>
                  </div>
                  <div className="flex flex-col items-end gap-1.5 shrink-0">
                    <span
                      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium capitalize ${
                        scan.status === "completed"
                          ? "bg-emerald-50 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-400"
                          : scan.status === "failed" || scan.status === "cancelled"
                          ? "bg-red-50 text-red-700 dark:bg-red-500/10 dark:text-red-400"
                          : "bg-sky-50 text-sky-700 dark:bg-sky-500/10 dark:text-sky-400 animate-pulse"
                      }`}
                    >
                      {scan.status}
                      {(scan.status === "running" || scan.status === "queued") && ` ${scan.progress}%`}
                    </span>
                    {scan.status === "completed" && (
                      <span
                        className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold tabular-nums ${riskBadgeClass(
                          scan.risk_score || 0
                        )}`}
                      >
                        {scan.risk_score ?? 0}/100
                      </span>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
                  <button onClick={() => openScanDetail(scan.id)} className="btn-secondary flex-1 min-h-[38px]">
                    <Eye className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                    <span>Inspect</span>
                  </button>
                  {scan.status === "completed" && (
                    <button
                      onClick={() => handleDownloadPdf(scan.id)}
                      title="Download PDF Report"
                      aria-label={`Download PDF report #${scan.id}`}
                      className="btn-secondary min-h-[38px] px-3"
                    >
                      <Download className="h-3.5 w-3.5" />
                      <span className="text-xs">PDF</span>
                    </button>
                  )}
                  <button
                    onClick={() => handleRerun(scan.id)}
                    title="Re-run scan"
                    aria-label={`Re-run scan #${scan.id}`}
                    className="inline-flex h-[38px] w-[38px] shrink-0 items-center justify-center rounded-lg border border-zinc-200 dark:border-zinc-800 text-zinc-500 hover:bg-zinc-100 dark:hover:bg-zinc-800"
                  >
                    <RefreshCw className="h-4 w-4" />
                  </button>
                  <button
                    onClick={() => setPendingDeleteScan(scan)}
                    title="Delete scan"
                    aria-label={`Delete scan #${scan.id}`}
                    className="inline-flex h-[38px] w-[38px] shrink-0 items-center justify-center rounded-lg border border-zinc-200 dark:border-zinc-800 text-zinc-500 hover:bg-red-50 hover:text-red-600 dark:hover:bg-red-500/10 dark:hover:text-red-400"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            ))
          )}
        </div>

        {/* Desktop Table View (>= md) */}
        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-zinc-200/80 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-900/50 text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
                <th className="py-3 pl-5 pr-2">Assessment</th>
                <th className="px-2 py-3 hidden lg:table-cell">Target</th>
                <th className="px-2 py-3">Status</th>
                <th className="px-2 py-3">Risk</th>
                <th className="px-2 py-3 hidden xl:table-cell">Date</th>
                <th className="py-3 pl-2 pr-5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-200/60 dark:divide-zinc-800/80 text-sm">
              {filteredScans.map((scan) => (
                <tr
                  key={scan.id}
                  onClick={() => openScanDetail(scan.id)}
                  className="cursor-pointer hover:bg-zinc-50/90 dark:hover:bg-zinc-900/50 transition-colors"
                >
                  <td className="py-3.5 pl-5 pr-2 max-w-[240px]">
                    <div className="font-medium text-zinc-900 dark:text-zinc-100 truncate">{scan.name}</div>
                    <div className="text-[11px] text-zinc-600 dark:text-zinc-400 tabular-nums truncate">
                      #{scan.id}
                      <span className="lg:hidden"> · {scan.target_value || "Unknown"}</span>
                      <span className="xl:hidden"> · {new Date(scan.created_at).toLocaleDateString()}</span>
                    </div>
                  </td>
                  <td className="px-2 py-3.5 max-w-[300px] hidden lg:table-cell">
                    <span className="font-mono text-xs text-zinc-700 dark:text-zinc-300 truncate block" title={scan.target_value || undefined}>
                      {scan.target_value || "Unknown"}
                    </span>
                  </td>
                  <td className="px-2 py-3.5 whitespace-nowrap">
                    <div className="flex items-center gap-2">
                      <span
                        className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium capitalize ${
                          scan.status === "completed"
                            ? "bg-emerald-50 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-400"
                            : scan.status === "failed" || scan.status === "cancelled"
                            ? "bg-red-50 text-red-700 dark:bg-red-500/10 dark:text-red-400"
                            : "bg-sky-50 text-sky-700 dark:bg-sky-500/10 dark:text-sky-400 animate-pulse"
                        }`}
                      >
                        <span
                          className={`h-1.5 w-1.5 rounded-full ${
                            scan.status === "completed"
                              ? "bg-emerald-500"
                              : scan.status === "failed" || scan.status === "cancelled"
                              ? "bg-red-500"
                              : "bg-sky-500"
                          }`}
                        />
                        {scan.status}
                        {(scan.status === "running" || scan.status === "queued") && (
                          <span className="tabular-nums opacity-80">{scan.progress}%</span>
                        )}
                      </span>
                    </div>
                  </td>
                  <td className="px-2 py-3.5 whitespace-nowrap">
                    {scan.status === "completed" ? (
                      <span
                        className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold tabular-nums ${riskBadgeClass(
                          scan.risk_score || 0
                        )}`}
                      >
                        {scan.risk_score ?? 0}/100
                      </span>
                    ) : (
                      <span className="text-xs text-zinc-600 dark:text-zinc-400">—</span>
                    )}
                  </td>
                  <td className="px-2 py-3.5 text-xs text-zinc-500 whitespace-nowrap hidden xl:table-cell">
                    {new Date(scan.created_at).toLocaleDateString(undefined, {
                      month: "short",
                      day: "numeric",
                      year: "numeric",
                    })}
                  </td>
                  <td className="py-3.5 pl-2 pr-5 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                    <div className="inline-flex items-center gap-1.5">
                      <button onClick={() => openScanDetail(scan.id)} className="btn-secondary">
                        <Eye className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                        <span>Inspect</span>
                      </button>
                      {scan.status === "completed" && (
                        <button
                          onClick={() => handleDownloadPdf(scan.id)}
                          title="Download PDF Report"
                          className="btn-secondary px-2"
                        >
                          <Download className="h-3.5 w-3.5" />
                        </button>
                      )}
                      <button
                        onClick={() => handleRerun(scan.id)}
                        title="Re-run scan"
                        className="rounded-lg p-1.5 text-zinc-400 hover:bg-zinc-100 hover:text-zinc-700 dark:hover:bg-zinc-800 dark:hover:text-zinc-200 transition-colors"
                      >
                        <RefreshCw className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => setPendingDeleteScan(scan)}
                        title="Delete scan"
                        aria-label={`Delete scan #${scan.id}`}
                        className="rounded-lg p-1.5 text-zinc-400 hover:bg-red-50 hover:text-red-600 dark:hover:bg-red-500/10 dark:hover:text-red-400 transition-colors"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {filteredScans.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-16 text-center space-y-3">
                    <FileWarning className="h-8 w-8 text-zinc-300 dark:text-zinc-700 mx-auto mb-2" />
                    <p className="text-sm font-medium text-zinc-700 dark:text-zinc-300">No reports found</p>
                    <p className="text-xs text-zinc-600 dark:text-zinc-400 mt-1">
                      {scans.length === 0
                        ? "Run your first assessment from the Overview dashboard or load sample data."
                        : "Try clearing your search or status filter."}
                    </p>
                    {scans.length === 0 && (
                      <div className="pt-2">
                        <button
                          type="button"
                          disabled={seedingSample}
                          onClick={handleLoadSample}
                          className="btn-secondary inline-flex"
                        >
                          <RefreshCw className={`h-3.5 w-3.5 ${seedingSample ? "animate-spin" : ""}`} />
                          <span>{seedingSample ? "Loading Sample Data..." : "Load Sample Reports"}</span>
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* 3-Tab Executive Report Modal */}
      {(selectedScan || detailLoading) &&
        createPortal(
          <div
            onClick={closeModal}
            className="fixed inset-0 z-50 flex items-center justify-center bg-zinc-950/65 backdrop-blur-sm p-2 sm:p-6"
          >
          <div
            onClick={(e) => e.stopPropagation()}
            className="surface-card animate-page-in relative w-full max-w-4xl max-h-[94dvh] sm:max-h-[92vh] overflow-hidden rounded-2xl shadow-2xl flex flex-col"
          >
            {/* Modal Header */}
            <div className="flex flex-col gap-3 border-b border-zinc-200/80 dark:border-zinc-800 px-5 py-4 bg-zinc-50/80 dark:bg-zinc-900/70">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <h3 className="text-base font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                      {detailLoading ? "Loading report..." : selectedScan?.name}
                    </h3>
                    {selectedScan && (
                      <span
                        className={`rounded-md border px-2 py-0.5 text-xs font-semibold tabular-nums ${riskBadgeClass(
                          selectedScan.risk_score
                        )}`}
                      >
                        Risk {selectedScan.risk_score}/100
                      </span>
                    )}
                  </div>
                  {selectedScan && (
                    <p className="text-xs text-zinc-500 mt-0.5 font-mono truncate">
                      {selectedScan.target_value} · Scan #{selectedScan.id} · {selectedScan.findings.length} finding(s)
                    </p>
                  )}
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  {selectedScan?.status === "completed" && (
                    <div className="hidden md:flex items-center gap-1.5">
                      <button onClick={() => handleDownloadPdf(selectedScan.id)} className="btn-accent py-1.5 px-2.5 text-xs">
                        <Download className="h-3.5 w-3.5" /> PDF
                      </button>
                      <button onClick={() => handleExportCsv(selectedScan)} className="btn-secondary">
                        <FileSpreadsheet className="h-3.5 w-3.5 text-emerald-600" /> CSV
                      </button>
                      <button onClick={() => handleExportFormat(selectedScan.id, "json")} className="btn-secondary">
                        <FileCode2 className="h-3.5 w-3.5 text-sky-600" /> JSON
                      </button>
                      <button onClick={() => handleExportFormat(selectedScan.id, "html")} className="btn-secondary">
                        <FileText className="h-3.5 w-3.5 text-indigo-500" /> HTML
                      </button>
                    </div>
                  )}
                  <button
                    onClick={closeModal}
                    aria-label="Close report modal"
                    className="rounded-lg p-1.5 text-zinc-400 hover:bg-zinc-200/70 hover:text-zinc-700 dark:hover:bg-zinc-800 dark:hover:text-zinc-200"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>
              </div>

              {/* Mobile Export Bar */}
              {selectedScan?.status === "completed" && (
                <div className="flex md:hidden flex-wrap items-center gap-1.5">
                  <button onClick={() => handleDownloadPdf(selectedScan.id)} className="btn-accent py-1 px-2.5 text-xs">
                    <Download className="h-3 w-3" /> PDF
                  </button>
                  <button onClick={() => handleExportCsv(selectedScan)} className="btn-secondary py-1 px-2">
                    <FileSpreadsheet className="h-3 w-3 text-emerald-600" /> CSV
                  </button>
                  <button onClick={() => handleExportFormat(selectedScan.id, "json")} className="btn-secondary py-1 px-2">
                    <FileCode2 className="h-3 w-3 text-sky-600" /> JSON
                  </button>
                  <button onClick={() => handleExportFormat(selectedScan.id, "html")} className="btn-secondary py-1 px-2">
                    <FileText className="h-3 w-3 text-indigo-500" /> HTML
                  </button>
                </div>
              )}
            </div>

            {/* Modal Sub-Navigation Tabs */}
            {selectedScan && !detailLoading && (
              <div className="flex items-center justify-between gap-2 border-b border-zinc-200/80 dark:border-zinc-800 px-4 sm:px-5 bg-white dark:bg-[#101013]">
                <div className="flex gap-4 sm:gap-5 overflow-x-auto whitespace-nowrap">
                  {[
                    { id: "findings", label: `Findings (${selectedScan.findings.length})` },
                    { id: "overview", label: "Posture & Compliance" },
                    { id: "logs", label: `Telemetry (${selectedScan.logs?.length || 0})` },
                  ].map((tab) => (
                    <button
                      key={tab.id}
                      onClick={() => setModalTab(tab.id as "findings" | "overview" | "logs")}
                      className={`border-b-2 py-2.5 text-xs font-semibold whitespace-nowrap transition-colors ${
                        modalTab === tab.id
                          ? "border-sky-600 text-sky-600 dark:border-sky-400 dark:text-sky-400"
                          : "border-transparent text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-200"
                      }`}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>
                {selectedScan.findings.length > 0 && (
                  <span className="hidden sm:inline whitespace-nowrap text-[11px] text-zinc-500 tabular-nums">
                    {triagedCount} of {selectedScan.findings.length} triaged
                  </span>
                )}
              </div>
            )}

            {/* Modal Body */}
            {detailLoading ? (
              <div className="flex h-64 items-center justify-center">
                <div className="h-6 w-6 animate-spin rounded-full border-2 border-sky-500 border-t-transparent" />
              </div>
            ) : (
              selectedScan && (
                <div className="overflow-y-auto p-5 space-y-5">
                  {modalTab === "overview" && postureAndCompliance && (
                    <div className="grid gap-5 md:grid-cols-2">
                      <div className="surface-subtle rounded-xl p-4">
                        <h4 className="text-xs font-semibold uppercase tracking-wider text-zinc-500 mb-3">
                          5-Axis Security Posture
                        </h4>
                        <div className="h-[235px]">
                          <Suspense fallback={<div className="skeleton h-full w-full rounded-lg" />}>
                            <PostureRadarChart data={postureAndCompliance.radar} />
                          </Suspense>
                        </div>
                      </div>

                      <div className="surface-subtle rounded-xl p-4 flex flex-col justify-between">
                        <h4 className="text-xs font-semibold uppercase tracking-wider text-zinc-500 flex items-center gap-1.5 mb-3">
                          <ShieldCheck className="h-4 w-4 text-sky-600 dark:text-sky-400" />
                          OWASP Top 10:2021 Readiness
                        </h4>
                        <div className="space-y-2">
                          {postureAndCompliance.compliance.map((ctrl) => (
                            <div
                              key={ctrl.id}
                              className="surface-card flex items-center justify-between rounded-lg px-3 py-2 text-xs"
                            >
                              <span className="font-medium text-zinc-800 dark:text-zinc-200">{ctrl.name}</span>
                              <span
                                className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                                  ctrl.status === "PASS"
                                    ? "bg-emerald-50 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-400"
                                    : ctrl.status === "FAIL"
                                    ? "bg-red-50 text-red-700 dark:bg-red-500/10 dark:text-red-400"
                                    : "bg-amber-50 text-amber-700 dark:bg-amber-500/10 dark:text-amber-400"
                                }`}
                              >
                                {ctrl.status === "PASS" ? "PASS" : `${ctrl.status} (${ctrl.findingsCount})`}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    </div>
                  )}

                  {modalTab === "findings" && (
                    <div className="space-y-4">
                      {/* Filter Toolbar */}
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
                        <div className="flex flex-wrap gap-1.5">
                          {["all", "critical", "high", "medium", "low", "info"].map((sev) => (
                            <button
                              key={sev}
                              onClick={() => setFindingSeverityFilter(sev)}
                              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-semibold uppercase transition-colors ${
                                findingSeverityFilter === sev
                                  ? "bg-zinc-900 text-white dark:bg-zinc-100 dark:text-zinc-900"
                                  : "bg-zinc-100 text-zinc-600 hover:bg-zinc-200 dark:bg-zinc-800/90 dark:text-zinc-400 dark:hover:bg-zinc-800"
                              }`}
                            >
                              <span>{sev}</span>
                              <span className="opacity-70 tabular-nums">{severityCounts[sev] ?? 0}</span>
                            </button>
                          ))}
                        </div>

                        <div className="flex items-center gap-2">
                          <select
                            value={findingTriageFilter}
                            onChange={(e) => setFindingTriageFilter(e.target.value)}
                            aria-label="Filter by triage status"
                            className="input-base w-auto py-1 px-2 text-xs"
                          >
                            <option value="all">All Triage</option>
                            <option value="open">Open</option>
                            <option value="in_progress">In Progress</option>
                            <option value="accepted_risk">Accepted Risk</option>
                            <option value="resolved">Resolved</option>
                          </select>
                          <div className="relative">
                            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-400" />
                            <input
                              type="text"
                              value={findingSearch}
                              onChange={(e) => setFindingSearch(e.target.value)}
                              placeholder="Filter findings..."
                              className="input-base pl-7 pr-7 py-1 text-xs w-44 sm:w-48"
                            />
                            {findingSearch && (
                              <button
                                type="button"
                                onClick={() => setFindingSearch("")}
                                aria-label="Clear findings filter"
                                className="absolute right-2 top-1.5 text-zinc-400 hover:text-zinc-600"
                              >
                                <X className="h-3.5 w-3.5" />
                              </button>
                            )}
                          </div>
                        </div>
                      </div>

                      {sortedFindings.length === 0 ? (
                        <div className="surface-subtle rounded-xl p-8 text-center text-xs text-zinc-500">
                          No findings match the current filters.
                        </div>
                      ) : (
                        sortedFindings.map((f) => {
                          const snippet = getRemediationSnippet(f, detectedStack);
                          const triage = (f.triage_status || "open") as TriageStatus;
                          const isResolved = triage === "resolved" || triage === "accepted_risk";
                          const stripe = SEVERITY_STRIPE[f.severity.toLowerCase()] || SEVERITY_STRIPE.info;
                          const isEditingNote = editingNoteId === f.id;

                          return (
                            <div
                              key={f.id}
                              className={`surface-card rounded-xl p-4 space-y-3 transition-opacity ${stripe} ${
                                isResolved ? "opacity-65" : ""
                              }`}
                            >
                              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2.5">
                                <div className="min-w-0 w-full sm:flex-1">
                                  <h5
                                    className={`text-sm font-semibold text-zinc-900 dark:text-zinc-100 ${
                                      isResolved ? "line-through" : ""
                                    }`}
                                  >
                                    {f.title}
                                  </h5>
                                  <p className="text-xs text-zinc-600 dark:text-zinc-400 mt-1 leading-relaxed">
                                    {f.description}
                                  </p>
                                </div>

                                <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                                  <select
                                    value={triage}
                                    disabled={triagingId === f.id}
                                    onChange={(e) =>
                                      handleTriageChange(f.id, e.target.value as TriageStatus, f.triage_note ?? undefined)
                                    }
                                    aria-label="Finding triage status"
                                    className="input-base w-auto py-1 px-2 text-[11px] font-medium"
                                  >
                                    <option value="open">Open</option>
                                    <option value="in_progress">In Progress</option>
                                    <option value="accepted_risk">Accepted Risk</option>
                                    <option value="resolved">Resolved</option>
                                  </select>
                                  <span
                                    className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase ${
                                      SEVERITY_BADGES[f.severity.toLowerCase()] || SEVERITY_BADGES.info
                                    }`}
                                  >
                                    {f.severity}
                                  </span>
                                  <span className="rounded-md bg-zinc-100 dark:bg-zinc-800 px-2 py-0.5 text-[11px] font-semibold tabular-nums text-zinc-700 dark:text-zinc-300">
                                    CVSS {f.cvss.toFixed(1)}
                                  </span>
                                </div>
                              </div>

                              {(f.owasp || f.mitre_attack || f.cwe || f.remediation_priority) && (
                                <div className="flex flex-wrap gap-1.5 text-[11px]">
                                  {f.remediation_priority && (
                                    <span className="rounded bg-sky-50 text-sky-700 dark:bg-sky-500/10 dark:text-sky-400 px-2 py-0.5 font-medium">
                                      {f.remediation_priority}
                                    </span>
                                  )}
                                  {f.owasp && (
                                    <span className="rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 px-2 py-0.5">
                                      {f.owasp}
                                    </span>
                                  )}
                                  {f.mitre_attack && (
                                    <span className="rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 px-2 py-0.5">
                                      {f.mitre_attack}
                                    </span>
                                  )}
                                  {f.cwe && (
                                    <span className="rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 px-2 py-0.5">
                                      {f.cwe}
                                    </span>
                                  )}
                                </div>
                              )}

                              {f.evidence && (
                                <div className="rounded-lg border border-zinc-800 bg-[#09090b] px-3 py-2 text-xs font-mono text-sky-300 overflow-x-auto">
                                  {f.evidence}
                                </div>
                              )}

                              <div className="rounded-lg border border-emerald-200/80 bg-emerald-50/70 dark:border-emerald-500/20 dark:bg-emerald-500/10 px-3 py-2 text-xs text-emerald-900 dark:text-emerald-300">
                                <span className="font-semibold">Remediation: </span>
                                {f.recommendation}
                              </div>

                              {/* Analyst Triage Note */}
                              {isEditingNote ? (
                                <div className="flex flex-col sm:flex-row gap-2 rounded-lg surface-subtle p-2.5">
                                  <input
                                    type="text"
                                    value={noteDraft}
                                    onChange={(e) => setNoteDraft(e.target.value)}
                                    placeholder="Add analyst triage note (e.g. Ticket SEC-142 scheduled for release)..."
                                    className="input-base py-1.5 text-xs flex-1"
                                  />
                                  <div className="flex items-center gap-1.5 shrink-0">
                                    <button
                                      type="button"
                                      disabled={triagingId === f.id}
                                      onClick={() => handleTriageChange(f.id, triage, noteDraft.trim())}
                                      className="btn-accent py-1.5 px-2.5 text-xs"
                                    >
                                      Save Note
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => setEditingNoteId(null)}
                                      className="btn-secondary py-1.5 px-2.5"
                                    >
                                      Cancel
                                    </button>
                                  </div>
                                </div>
                              ) : (
                                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                                  {f.triage_note ? (
                                    <div className="rounded-lg surface-subtle px-2.5 py-1.5 text-zinc-700 dark:text-zinc-300 flex-1">
                                      <span className="font-semibold text-sky-600 dark:text-sky-400">Analyst Note: </span>
                                      {f.triage_note}
                                    </div>
                                  ) : (
                                    <span className="text-[11px] text-zinc-600 dark:text-zinc-400">No analyst note attached</span>
                                  )}
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setEditingNoteId(f.id);
                                      setNoteDraft(f.triage_note || "");
                                    }}
                                    className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-600 hover:text-sky-700 dark:text-sky-400"
                                  >
                                    <MessageSquarePlus className="h-3.5 w-3.5" />
                                    {f.triage_note ? "Edit Note" : "Add Note"}
                                  </button>
                                </div>
                              )}

                              {snippet && (
                                <div className="rounded-lg border border-zinc-800 bg-[#09090b] overflow-hidden">
                                  <div className="flex items-center justify-between px-3 py-1.5 bg-zinc-900 border-b border-zinc-800 text-[11px] text-zinc-300">
                                    <span className="flex items-center gap-1.5 font-medium">
                                      <Wrench className="h-3 w-3 text-sky-400" />
                                      Fix Snippet ({snippet.label})
                                    </span>
                                    <button
                                      type="button"
                                      onClick={() => handleCopySnippet(f.id, snippet.code)}
                                      className="inline-flex items-center gap-1 rounded bg-zinc-800 px-2 py-0.5 text-[11px] font-medium text-zinc-200 hover:bg-zinc-700"
                                    >
                                      {copiedFindingId === f.id ? (
                                        <>
                                          <Check className="h-3 w-3 text-emerald-400" /> Copied
                                        </>
                                      ) : (
                                        <>
                                          <Copy className="h-3 w-3" /> Copy
                                        </>
                                      )}
                                    </button>
                                  </div>
                                  <pre className="p-3 text-xs font-mono text-emerald-300 overflow-x-auto whitespace-pre-wrap break-words">{snippet.code}</pre>
                                </div>
                              )}
                            </div>
                          );
                        })
                      )}
                    </div>
                  )}

                  {modalTab === "logs" && (
                    <div className="rounded-xl border border-zinc-800 bg-[#09090b] p-4 text-xs font-mono text-zinc-300 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-zinc-400 pb-2.5 border-b border-zinc-800 text-[11px]">
                        <span className="flex items-center gap-2">
                          <Terminal className="h-3.5 w-3.5 text-sky-400" />
                          <span>Execution Audit Trail</span>
                        </span>
                        <div className="flex items-center gap-1.5">
                          {(["ALL", "INFO", "WARN", "ERROR"] as const).map((lvl) => (
                            <button
                              key={lvl}
                              type="button"
                              onClick={() => setLogLevelFilter(lvl)}
                              className={`rounded px-2 py-0.5 text-[10px] font-semibold transition-colors ${
                                logLevelFilter === lvl
                                  ? "bg-sky-500/20 text-sky-300"
                                  : "text-zinc-500 hover:text-zinc-300"
                              }`}
                            >
                              {lvl}
                            </button>
                          ))}
                          <button
                            type="button"
                            onClick={handleCopyModalLogs}
                            className="inline-flex items-center gap-1 rounded bg-zinc-800 px-2 py-0.5 text-[10px] font-medium text-zinc-200 hover:bg-zinc-700 ml-1"
                          >
                            {copiedLogs ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                            {copiedLogs ? "Copied" : "Copy"}
                          </button>
                        </div>
                      </div>
                      {filteredModalLogs.length > 0 ? (
                        filteredModalLogs.map((log) => (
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
                            <span className="break-all">{log.message}</span>
                          </div>
                        ))
                      ) : (
                        <p className="text-zinc-500 py-4 text-center">No telemetry logs match this filter.</p>
                      )}
                    </div>
                  )}
                </div>
              )
            )}
          </div>
        </div>,
        document.body
      )}

      {/* Baseline Comparison Modal */}
      {comparison &&
        createPortal(
          <div
            onClick={() => setComparison(null)}
            className="fixed inset-0 z-50 flex items-center justify-center bg-zinc-950/65 backdrop-blur-sm p-4"
          >
          <div
            onClick={(e) => e.stopPropagation()}
            className="surface-card animate-page-in relative w-full max-w-3xl max-h-[90vh] overflow-hidden rounded-2xl shadow-2xl flex flex-col"
          >
            <div className="flex items-center justify-between gap-3 border-b border-zinc-200/80 dark:border-zinc-800 px-5 py-4 bg-zinc-50/70 dark:bg-zinc-900/60">
              <div className="min-w-0">
                <h3 className="text-base font-semibold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <GitCompare className="h-4 w-4 text-sky-600 dark:text-sky-400" /> Baseline Comparison
                </h3>
                <p className="text-xs text-zinc-500 mt-0.5 font-mono truncate">
                  #{comparison.baseline.id} ({comparison.baseline.target_value}) → #{comparison.current.id} ({comparison.current.target_value})
                </p>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button type="button" onClick={handleCopyComparisonMarkdown} className="btn-secondary">
                  <Copy className="h-3.5 w-3.5" /> Copy Summary
                </button>
                <button
                  onClick={() => setComparison(null)}
                  aria-label="Close comparison"
                  className="rounded-lg p-1.5 text-zinc-400 hover:bg-zinc-200/70 hover:text-zinc-700 dark:hover:bg-zinc-800"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            <div className="overflow-y-auto p-5 space-y-5">
              {(() => {
                const delta = comparison.current.risk_score - comparison.baseline.risk_score;
                return (
                  <div className="grid grid-cols-3 gap-3 text-center">
                    <div className="surface-subtle rounded-xl p-3.5">
                      <div className="text-[11px] font-medium uppercase text-zinc-500">Baseline</div>
                      <div className="text-xl font-semibold text-zinc-900 dark:text-zinc-100 mt-1 tabular-nums">
                        {comparison.baseline.risk_score}/100
                      </div>
                    </div>
                    <div className="surface-subtle rounded-xl p-3.5">
                      <div className="text-[11px] font-medium uppercase text-zinc-500">Current</div>
                      <div className="text-xl font-semibold text-zinc-900 dark:text-zinc-100 mt-1 tabular-nums">
                        {comparison.current.risk_score}/100
                      </div>
                    </div>
                    <div
                      className={`rounded-xl p-3.5 border ${
                        delta > 0
                          ? "bg-red-50 border-red-200 text-red-700 dark:bg-red-500/10 dark:border-red-500/30 dark:text-red-400"
                          : delta < 0
                          ? "bg-emerald-50 border-emerald-200 text-emerald-700 dark:bg-emerald-500/10 dark:border-emerald-500/30 dark:text-emerald-400"
                          : "surface-subtle text-zinc-600 dark:text-zinc-300"
                      }`}
                    >
                      <div className="text-[11px] font-medium uppercase">Delta</div>
                      <div className="text-xl font-semibold mt-1 tabular-nums">{delta > 0 ? `+${delta}` : delta}</div>
                    </div>
                  </div>
                );
              })()}

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-red-600 dark:text-red-400 mb-2">
                  Newly Introduced ({comparison.newFindings.length})
                </h4>
                {comparison.newFindings.length === 0 ? (
                  <p className="text-xs text-zinc-500">No newly introduced findings.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {comparison.newFindings.map((f) => (
                      <li
                        key={f.id}
                        className="rounded-lg border border-red-200/80 bg-red-50/70 dark:border-red-500/20 dark:bg-red-500/10 px-3 py-2 text-xs font-medium text-red-800 dark:text-red-300"
                      >
                        [{f.severity.toUpperCase()}] {f.title} (CVSS {f.cvss})
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-emerald-600 dark:text-emerald-400 mb-2">
                  Resolved ({comparison.resolvedFindings.length})
                </h4>
                {comparison.resolvedFindings.length === 0 ? (
                  <p className="text-xs text-zinc-500">No findings were resolved between these two scans.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {comparison.resolvedFindings.map((f) => (
                      <li
                        key={f.id}
                        className="rounded-lg border border-emerald-200/80 bg-emerald-50/70 dark:border-emerald-500/20 dark:bg-emerald-500/10 px-3 py-2 text-xs font-medium text-emerald-800 dark:text-emerald-300"
                      >
                        [{f.severity.toUpperCase()}] {f.title}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-zinc-500 mb-2">
                  Unchanged ({comparison.persistentFindings.length})
                </h4>
                <ul className="space-y-1.5">
                  {comparison.persistentFindings.map((f) => (
                    <li key={f.id} className="surface-subtle rounded-lg px-3 py-2 text-xs font-medium text-zinc-700 dark:text-zinc-300">
                      [{f.severity.toUpperCase()}] {f.title}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </div>,
        document.body
      )}

      <ConfirmDialog
        open={pendingDeleteScan !== null}
        title="Delete scan report?"
        description={`Permanently delete scan #${pendingDeleteScan?.id ?? ""} (${pendingDeleteScan?.target_value ?? pendingDeleteScan?.name ?? ""}) and all recorded findings.`}
        confirmLabel="Delete Scan"
        loading={deletingScan}
        onCancel={() => setPendingDeleteScan(null)}
        onConfirm={confirmDeleteScan}
      />
    </div>
  );
}
