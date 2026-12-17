import React, { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { createTarget, deleteTarget, fetchTargets } from "../api/client";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { useToast } from "../context/ToastContext";
import type { TargetItem } from "../types/api";
import {
  Trash2,
  Plus,
  Server,
  Play,
  ArrowUpRight,
  Globe,
  Link2,
  Search,
  X,
  ShieldAlert,
  ShieldCheck,
  Layers,
  Activity,
} from "lucide-react";

function AssetTypeIcon({ type }: { type: string }) {
  const lower = type.toLowerCase();
  if (lower === "url") return <Link2 className="h-4 w-4 text-sky-600 dark:text-sky-400" />;
  if (lower === "domain") return <Globe className="h-4 w-4 text-indigo-600 dark:text-indigo-400" />;
  return <Server className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />;
}

export function Targets() {
  const [targets, setTargets] = useState<TargetItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [newTarget, setNewTarget] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [feedbackError, setFeedbackError] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState<"all" | "domain" | "url" | "ip">("all");
  const [pendingDelete, setPendingDelete] = useState<TargetItem | null>(null);
  const [deleting, setDeleting] = useState(false);

  const navigate = useNavigate();
  const { notify } = useToast();

  useEffect(() => {
    loadTargets();
  }, []);

  async function loadTargets() {
    try {
      setTargets(await fetchTargets());
    } catch (err: any) {
      setFeedbackError(err?.message || "Failed to load targets");
    } finally {
      setLoading(false);
    }
  }

  const handleAddTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTarget.trim()) return;
    setSubmitting(true);
    setFeedbackError("");

    try {
      const created = await createTarget(newTarget.trim());
      notify(`Registered asset ${created.value}`, "success");
      setNewTarget("");
      await loadTargets();
    } catch (err: any) {
      setFeedbackError(err?.message || "Failed to add target.");
    } finally {
      setSubmitting(false);
    }
  };

  const confirmDelete = async () => {
    if (!pendingDelete) return;
    setDeleting(true);
    setFeedbackError("");
    try {
      await deleteTarget(pendingDelete.id);
      notify(`Removed asset ${pendingDelete.value}`, "info");
      setPendingDelete(null);
      await loadTargets();
    } catch (err: any) {
      setFeedbackError(err?.message || "Failed to delete asset.");
      setPendingDelete(null);
    } finally {
      setDeleting(false);
    }
  };

  const summary = useMemo(() => {
    const scanned = targets.filter((t) => (t.scan_count ?? 0) > 0).length;
    const highRisk = targets.filter((t) => (t.latest_risk_score ?? -1) >= 70).length;
    const healthy = targets.filter(
      (t) => t.latest_risk_score !== null && t.latest_risk_score !== undefined && t.latest_risk_score < 40
    ).length;
    return { total: targets.length, scanned, highRisk, healthy };
  }, [targets]);

  const filteredTargets = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return targets.filter((t) => {
      if (typeFilter !== "all" && t.target_type.toLowerCase() !== typeFilter) return false;
      if (!q) return true;
      return t.value.toLowerCase().includes(q) || t.target_type.toLowerCase().includes(q);
    });
  }, [targets, searchQuery, typeFilter]);

  const riskBadgeClass = (score: number) => {
    if (score >= 70) return "text-red-700 bg-red-50 border-red-200 dark:bg-red-500/10 dark:text-red-400 dark:border-red-500/30";
    if (score >= 40) return "text-amber-700 bg-amber-50 border-amber-200 dark:bg-amber-500/10 dark:text-amber-400 dark:border-amber-500/30";
    return "text-emerald-700 bg-emerald-50 border-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-400 dark:border-emerald-500/30";
  };

  const riskBarColor = (score: number) => {
    if (score >= 70) return "bg-red-500";
    if (score >= 40) return "bg-amber-500";
    return "bg-emerald-500";
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
            Assets & Targets
          </h1>
          <p className="text-sm text-zinc-500 mt-0.5">
            Manage authorized domains, IPs, and endpoints, launch instant scans, and track exposure per asset.
          </p>
        </div>
      </div>

      {/* Summary KPI Strip */}
      <section className="grid gap-4 grid-cols-2 lg:grid-cols-4">
        {[
          { label: "Total Assets", value: summary.total, icon: Layers, tone: "text-sky-600 dark:text-sky-400" },
          { label: "Assessed", value: summary.scanned, icon: Activity, tone: "text-indigo-600 dark:text-indigo-400" },
          { label: "High Exposure (70+)", value: summary.highRisk, icon: ShieldAlert, tone: "text-red-600 dark:text-red-400" },
          { label: "Low Exposure (<40)", value: summary.healthy, icon: ShieldCheck, tone: "text-emerald-600 dark:text-emerald-400" },
        ].map((card) => (
          <div key={card.label} className="surface-card-hover rounded-xl p-4 flex items-center justify-between">
            <div>
              <p className="text-[11px] font-medium text-zinc-500">{card.label}</p>
              <p className="mt-1 text-xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100 tabular-nums">
                {loading ? "—" : card.value}
              </p>
            </div>
            <div className="rounded-lg surface-subtle p-2">
              <card.icon className={`h-4 w-4 ${card.tone}`} />
            </div>
          </div>
        ))}
      </section>

      {feedbackError && (
        <div className="flex items-center justify-between gap-2 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-xs font-medium text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-400">
          <span>{feedbackError}</span>
          <button type="button" onClick={() => setFeedbackError("")} aria-label="Dismiss error">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Register New Asset */}
      <div className="surface-card rounded-xl p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">Register Authorized Asset</h2>
            <p className="text-xs text-zinc-500">Supports root domains, HTTPS URLs, and IPv4/IPv6 addresses.</p>
          </div>
          <div className="flex items-center gap-1.5 text-[11px]">
            <span className="text-zinc-600 dark:text-zinc-400">Examples:</span>
            {["example.com", "https://httpbin.org"].map((sample) => (
              <button
                key={sample}
                type="button"
                onClick={() => setNewTarget(sample)}
                className="rounded-md border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-900 px-2 py-0.5 font-mono text-zinc-600 dark:text-zinc-300 hover:border-sky-400 hover:text-sky-600 dark:hover:text-sky-400 transition-colors"
              >
                {sample}
              </button>
            ))}
          </div>
        </div>
        <form onSubmit={handleAddTarget} className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            className="input-base flex-1 font-mono text-xs"
            placeholder="e.g. example.com, https://app.example.com, or 192.168.1.10"
            value={newTarget}
            onChange={(e) => setNewTarget(e.target.value)}
            disabled={submitting}
          />
          <button type="submit" disabled={submitting || !newTarget.trim()} className="btn-accent shrink-0">
            <Plus className="h-4 w-4" />
            <span>{submitting ? "Validating..." : "Add Asset"}</span>
          </button>
        </form>
      </div>

      {/* Asset Inventory */}
      <div className="surface-card rounded-xl overflow-hidden">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-zinc-200/80 dark:border-zinc-800 px-4 sm:px-5 py-3.5 bg-zinc-50/50 dark:bg-zinc-900/40">
          <div className="flex items-center rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 p-0.5 w-full sm:w-fit overflow-x-auto">
            {(["all", "domain", "url", "ip"] as const).map((tp) => (
              <button
                key={tp}
                type="button"
                onClick={() => setTypeFilter(tp)}
                className={`flex-1 sm:flex-initial rounded-md px-2.5 py-1.5 sm:py-1 text-xs font-medium uppercase transition-colors ${
                  typeFilter === tp
                    ? "bg-zinc-900 text-white dark:bg-zinc-100 dark:text-zinc-900"
                    : "text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100"
                }`}
              >
                {tp}
              </button>
            ))}
          </div>

          <div className="relative w-full sm:w-auto">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-zinc-400" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter assets..."
              className="input-base pl-8 pr-8 py-2 sm:py-1.5 w-full sm:w-60 text-xs"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => setSearchQuery("")}
                aria-label="Clear filter"
                className="absolute right-2.5 top-2.5 sm:top-2 text-zinc-400 hover:text-zinc-600"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        </div>

        {/* Mobile Card View (< md) */}
        <div className="md:hidden divide-y divide-zinc-200/70 dark:divide-zinc-800/80">
          {loading ? (
            [1, 2, 3].map((n) => (
              <div key={n} className="p-4 space-y-2.5">
                <div className="skeleton h-4 w-3/4" />
                <div className="skeleton h-8 w-full" />
              </div>
            ))
          ) : filteredTargets.length === 0 ? (
            <div className="py-12 px-4 text-center">
              <Globe className="h-8 w-8 text-zinc-300 dark:text-zinc-700 mx-auto mb-2" />
              <p className="text-sm font-medium text-zinc-700 dark:text-zinc-300">
                {targets.length === 0 ? "No assets registered yet" : "No matching assets"}
              </p>
              <p className="text-xs text-zinc-600 dark:text-zinc-400 mt-1">
                {targets.length === 0
                  ? "Add a domain, endpoint URL, or IP above to begin tracking risk."
                  : "Try adjusting your type filter or search query."}
              </p>
            </div>
          ) : (
            filteredTargets.map((target) => (
              <div key={target.id} className="p-4 space-y-3">
                <div className="flex items-start justify-between gap-2.5">
                  <div className="flex items-start gap-2.5 min-w-0">
                    <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg surface-subtle mt-0.5">
                      <AssetTypeIcon type={target.target_type} />
                    </div>
                    <div className="min-w-0">
                      <p className="font-mono text-xs font-semibold text-zinc-900 dark:text-zinc-100 break-all">
                        {target.value}
                      </p>
                      <div className="flex flex-wrap items-center gap-2 mt-1 text-[11px] text-zinc-600 dark:text-zinc-400">
                        <span className="rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-900 px-1.5 py-0.5 font-semibold uppercase">
                          {target.target_type}
                        </span>
                        <span className="tabular-nums">{target.scan_count ?? 0} scan(s)</span>
                      </div>
                    </div>
                  </div>
                  {target.latest_risk_score !== null && target.latest_risk_score !== undefined ? (
                    <button
                      onClick={() => target.latest_scan_id && navigate(`/reports?scanId=${target.latest_scan_id}`)}
                      className={`shrink-0 inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-semibold tabular-nums ${riskBadgeClass(
                        target.latest_risk_score
                      )}`}
                    >
                      <span>{target.latest_risk_score}/100</span>
                      <ArrowUpRight className="h-3 w-3" />
                    </button>
                  ) : (
                    <span className="shrink-0 rounded-md bg-zinc-100 dark:bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-500 capitalize">
                      {target.latest_scan_status || "Not scanned"}
                    </span>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => navigate("/", { state: { preselectedTarget: target.value } })}
                    className="btn-secondary flex-1 min-h-[38px]"
                  >
                    <Play className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                    <span>Scan</span>
                  </button>
                  {target.latest_scan_id && (
                    <button
                      onClick={() => navigate(`/reports?scanId=${target.latest_scan_id}`)}
                      className="btn-secondary flex-1 min-h-[38px]"
                    >
                      <ArrowUpRight className="h-3.5 w-3.5 text-zinc-500" />
                      <span>Report</span>
                    </button>
                  )}
                  <button
                    onClick={() => setPendingDelete(target)}
                    aria-label={`Delete ${target.value}`}
                    className="inline-flex h-[38px] w-[38px] shrink-0 items-center justify-center rounded-lg border border-zinc-200 dark:border-zinc-800 text-zinc-500 hover:bg-red-50 hover:text-red-600 dark:hover:bg-red-500/10 dark:hover:text-red-400 transition-colors"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            ))
          )}
        </div>

        {/* Laptop / Desktop Table View (>= md) */}
        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-zinc-200/80 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-900/50 text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
                <th className="py-3 pl-5 pr-2">Asset</th>
                <th className="px-2 py-3 hidden sm:table-cell">Type</th>
                <th className="px-2 py-3">Scans</th>
                <th className="px-2 py-3">Latest Risk</th>
                <th className="py-3 pl-2 pr-5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-200/60 dark:divide-zinc-800/80 text-sm">
              {loading ? (
                [1, 2, 3].map((n) => (
                  <tr key={n}>
                    <td colSpan={5} className="px-5 py-4">
                      <div className="skeleton h-5 w-full" />
                    </td>
                  </tr>
                ))
              ) : filteredTargets.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-14 text-center">
                    <Globe className="h-8 w-8 text-zinc-300 dark:text-zinc-700 mx-auto mb-2" />
                    <p className="text-sm font-medium text-zinc-700 dark:text-zinc-300">
                      {targets.length === 0 ? "No assets registered yet" : "No matching assets"}
                    </p>
                    <p className="text-xs text-zinc-600 dark:text-zinc-400 mt-1">
                      {targets.length === 0
                        ? "Add a domain, endpoint URL, or IP above to begin tracking risk."
                        : "Try adjusting your type filter or search query."}
                    </p>
                  </td>
                </tr>
              ) : (
                filteredTargets.map((target) => (
                  <tr key={target.id} className="hover:bg-zinc-50/80 dark:hover:bg-zinc-900/40 transition-colors">
                    <td className="py-3.5 pl-5 pr-2 max-w-[360px]">
                      <div className="flex items-center gap-3 min-w-0">
                        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg surface-subtle">
                          <AssetTypeIcon type={target.target_type} />
                        </div>
                        <div className="min-w-0">
                          <span
                            className="font-mono text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate block"
                            title={target.value}
                          >
                            {target.value}
                          </span>
                          <span className="text-[11px] text-zinc-600 dark:text-zinc-400 sm:hidden uppercase">{target.target_type}</span>
                        </div>
                      </div>
                    </td>
                    <td className="px-2 py-3.5 hidden sm:table-cell">
                      <span className="inline-flex items-center rounded-md border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-900 px-2 py-0.5 text-[11px] font-semibold uppercase text-zinc-600 dark:text-zinc-300">
                        {target.target_type}
                      </span>
                    </td>
                    <td className="px-2 py-3.5 text-xs text-zinc-600 dark:text-zinc-400 tabular-nums whitespace-nowrap">
                      <span className="font-medium text-zinc-800 dark:text-zinc-200">{target.scan_count ?? 0}</span> run(s)
                    </td>
                    <td className="px-2 py-3.5 whitespace-nowrap">
                      {target.latest_risk_score !== null && target.latest_risk_score !== undefined ? (
                        <div className="flex items-center gap-2.5">
                          <button
                            onClick={() => target.latest_scan_id && navigate(`/reports?scanId=${target.latest_scan_id}`)}
                            className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-semibold tabular-nums hover:opacity-85 transition-opacity ${riskBadgeClass(
                              target.latest_risk_score
                            )}`}
                          >
                            <span>{target.latest_risk_score}/100</span>
                            <ArrowUpRight className="h-3 w-3" />
                          </button>
                          <div className="hidden md:block w-16 h-1.5 rounded-full bg-zinc-100 dark:bg-zinc-800 overflow-hidden">
                            <div
                              className={`h-full rounded-full ${riskBarColor(target.latest_risk_score)}`}
                              style={{ width: `${Math.max(8, target.latest_risk_score)}%` }}
                            />
                          </div>
                        </div>
                      ) : (
                        <span className="rounded-md bg-zinc-100 dark:bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-500 capitalize">
                          {target.latest_scan_status ? target.latest_scan_status : "Not scanned"}
                        </span>
                      )}
                    </td>
                    <td className="py-3.5 pl-2 pr-5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        {target.latest_scan_id && (
                          <button
                            onClick={() => navigate(`/reports?scanId=${target.latest_scan_id}`)}
                            className="btn-secondary"
                            title="Open latest scan report"
                          >
                            <ArrowUpRight className="h-3 w-3 text-zinc-500" />
                            <span>Report</span>
                          </button>
                        )}
                        <button
                          onClick={() => navigate("/", { state: { preselectedTarget: target.value } })}
                          className="btn-secondary"
                        >
                          <Play className="h-3 w-3 text-sky-600 dark:text-sky-400" />
                          <span>Scan</span>
                        </button>
                        <button
                          onClick={() => setPendingDelete(target)}
                          title="Delete asset"
                          aria-label={`Delete ${target.value}`}
                          className="rounded-lg p-1.5 text-zinc-400 hover:bg-red-50 hover:text-red-600 dark:hover:bg-red-500/10 dark:hover:text-red-400 transition-colors"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <ConfirmDialog
        open={pendingDelete !== null}
        title="Delete registered asset?"
        description={`Remove "${pendingDelete?.value ?? ""}" from your authorized inventory. Assets with linked scan reports must have their scans deleted first.`}
        confirmLabel="Delete Asset"
        loading={deleting}
        onCancel={() => setPendingDelete(null)}
        onConfirm={confirmDelete}
      />
    </div>
  );
}
