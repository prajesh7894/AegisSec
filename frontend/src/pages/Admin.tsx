import React, { useEffect, useMemo, useState } from "react";
import { useAuth } from "../context/AuthContext";
import { useToast } from "../context/ToastContext";
import { fetchAdminUsers, fetchSystemAuditLogs, updateAdminUser } from "../api/client";
import type { AuditLogItem, UserProfile } from "../types/api";
import { Shield, Users, ScrollText, Search, X, ShieldCheck, UserX } from "lucide-react";

export function Admin() {
  const { user: currentUser } = useAuth();
  const { notify } = useToast();
  const [users, setUsers] = useState<UserProfile[]>([]);
  const [logs, setLogs] = useState<AuditLogItem[]>([]);
  const [logQuery, setLogQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [busyUserId, setBusyUserId] = useState<number | null>(null);
  const [error, setError] = useState("");

  const loadData = async () => {
    setError("");
    try {
      const [usersData, logsData] = await Promise.all([fetchAdminUsers(), fetchSystemAuditLogs()]);
      setUsers(usersData);
      setLogs(logsData);
    } catch (err: any) {
      setError(err?.message || "Failed to load admin governance data.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (currentUser?.role === "admin") loadData();
    else setLoading(false);
  }, [currentUser?.role]);

  const handleToggleRole = async (target: UserProfile) => {
    const nextRole = target.role === "admin" ? "user" : "admin";
    setBusyUserId(target.id);
    setError("");
    try {
      await updateAdminUser(target.id, { role: nextRole });
      notify(`Updated ${target.full_name} to ${nextRole}`, "success");
      await loadData();
    } catch (err: any) {
      setError(err?.message || "Failed to update role.");
    } finally {
      setBusyUserId(null);
    }
  };

  const handleToggleActive = async (target: UserProfile) => {
    setBusyUserId(target.id);
    setError("");
    try {
      await updateAdminUser(target.id, { is_active: !target.is_active });
      notify(`${target.is_active ? "Disabled" : "Enabled"} ${target.full_name}`, "info");
      await loadData();
    } catch (err: any) {
      setError(err?.message || "Failed to update account status.");
    } finally {
      setBusyUserId(null);
    }
  };

  const filteredLogs = useMemo(() => {
    const q = logQuery.trim().toLowerCase();
    if (!q) return logs;
    return logs.filter(
      (l) =>
        l.action.toLowerCase().includes(q) ||
        l.resource.toLowerCase().includes(q) ||
        l.detail.toLowerCase().includes(q)
    );
  }, [logs, logQuery]);

  const summary = useMemo(() => {
    const admins = users.filter((u) => u.role === "admin").length;
    const disabled = users.filter((u) => !u.is_active).length;
    return { total: users.length, admins, disabled, auditCount: logs.length };
  }, [users, logs]);

  if (currentUser?.role !== "admin") {
    return (
      <div className="surface-card rounded-xl p-10 text-center space-y-2">
        <Shield className="h-8 w-8 text-red-500 mx-auto" />
        <h2 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">Administrator Access Required</h2>
        <p className="text-xs text-zinc-500">
          Your current role (<span className="font-semibold capitalize">{currentUser?.role || "user"}</span>) does not permit access to governance controls.
        </p>
      </div>
    );
  }

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="skeleton h-8 w-48" />
        <div className="surface-card rounded-xl p-5 space-y-3">
          {[1, 2, 3].map((n) => (
            <div key={n} className="skeleton h-10 w-full" />
          ))}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
          Admin Governance
        </h1>
        <p className="text-sm text-zinc-500 mt-0.5">
          Manage platform operators, RBAC permissions, and global security audit events.
        </p>
      </div>

      <section className="grid gap-4 grid-cols-2 lg:grid-cols-4">
        {[
          { label: "Total Operators", value: summary.total, icon: Users, tone: "text-sky-600 dark:text-sky-400" },
          { label: "Administrators", value: summary.admins, icon: ShieldCheck, tone: "text-indigo-600 dark:text-indigo-400" },
          { label: "Disabled Accounts", value: summary.disabled, icon: UserX, tone: "text-red-600 dark:text-red-400" },
          { label: "Audit Events", value: summary.auditCount, icon: ScrollText, tone: "text-emerald-600 dark:text-emerald-400" },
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

      {error && (
        <div className="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-xs font-medium text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-400">
          {error}
        </div>
      )}

      <div className="surface-card rounded-xl overflow-hidden">
        <div className="border-b border-zinc-200/80 dark:border-zinc-800 px-5 py-3.5 flex items-center gap-2 bg-zinc-50/50 dark:bg-zinc-900/40">
          <Users className="h-4 w-4 text-sky-600 dark:text-sky-400" />
          <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">Operators ({users.length})</h2>
        </div>

        {/* Mobile Operator Cards (< md) */}
        <div className="md:hidden divide-y divide-zinc-200/60 dark:divide-zinc-800/80">
          {users.map((u) => {
            const isSelf = u.id === currentUser.id;
            const disabled = isSelf || busyUserId === u.id;
            return (
              <div key={u.id} className="p-4 space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-medium text-sm text-zinc-900 dark:text-zinc-100 truncate">{u.full_name}</div>
                    <div className="text-xs font-mono text-zinc-600 dark:text-zinc-400 break-all">{u.email}</div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <span
                      className={`inline-flex rounded-md px-2 py-0.5 text-[11px] font-semibold uppercase ${
                        u.role === "admin"
                          ? "bg-sky-50 text-sky-700 dark:bg-sky-500/10 dark:text-sky-400"
                          : "bg-zinc-100 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300"
                      }`}
                    >
                      {u.role}
                    </span>
                    <span
                      className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium ${
                        u.is_active
                          ? "bg-emerald-50 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-400"
                          : "bg-red-50 text-red-700 dark:bg-red-500/10 dark:text-red-400"
                      }`}
                    >
                      {u.is_active ? "Active" : "Disabled"}
                    </span>
                  </div>
                </div>
                <div className="flex gap-2">
                  <button disabled={disabled} onClick={() => handleToggleRole(u)} className="btn-secondary flex-1 min-h-[38px]">
                    {u.role === "admin" ? "Make User" : "Make Admin"}
                  </button>
                  <button disabled={disabled} onClick={() => handleToggleActive(u)} className="btn-secondary flex-1 min-h-[38px]">
                    {u.is_active ? "Disable" : "Enable"}
                  </button>
                </div>
              </div>
            );
          })}
        </div>

        {/* Desktop Table View (>= md) */}
        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-zinc-200/80 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-900/50 text-[11px] font-semibold uppercase tracking-wider text-zinc-500">
                <th className="py-3 pl-5 pr-3">Operator</th>
                <th className="px-3 py-3">Role</th>
                <th className="px-3 py-3">Status</th>
                <th className="py-3 pl-3 pr-5 text-right">Controls</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-200/60 dark:divide-zinc-800/80 text-sm">
              {users.map((u) => {
                const isSelf = u.id === currentUser.id;
                const disabled = isSelf || busyUserId === u.id;
                return (
                  <tr key={u.id} className="hover:bg-zinc-50/80 dark:hover:bg-zinc-900/40 transition-colors">
                    <td className="py-3.5 pl-5 pr-3">
                      <div className="font-medium text-zinc-900 dark:text-zinc-100">{u.full_name}</div>
                      <div className="text-xs font-mono text-zinc-500">{u.email}</div>
                    </td>
                    <td className="px-3 py-3.5">
                      <span
                        className={`inline-flex rounded-md px-2 py-0.5 text-[11px] font-semibold uppercase ${
                          u.role === "admin"
                            ? "bg-sky-50 text-sky-700 dark:bg-sky-500/10 dark:text-sky-400"
                            : "bg-zinc-100 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300"
                        }`}
                      >
                        {u.role}
                      </span>
                    </td>
                    <td className="px-3 py-3.5">
                      <span
                        className={`inline-flex rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                          u.is_active
                            ? "bg-emerald-50 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-400"
                            : "bg-red-50 text-red-700 dark:bg-red-500/10 dark:text-red-400"
                        }`}
                      >
                        {u.is_active ? "Active" : "Disabled"}
                      </span>
                    </td>
                    <td className="py-3.5 pl-3 pr-5 text-right whitespace-nowrap space-x-1.5">
                      <button disabled={disabled} onClick={() => handleToggleRole(u)} className="btn-secondary">
                        {u.role === "admin" ? "Make User" : "Make Admin"}
                      </button>
                      <button disabled={disabled} onClick={() => handleToggleActive(u)} className="btn-secondary">
                        {u.is_active ? "Disable" : "Enable"}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      <div className="surface-card rounded-xl overflow-hidden">
        <div className="border-b border-zinc-200/80 dark:border-zinc-800 px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-zinc-50/50 dark:bg-zinc-900/40">
          <div className="flex items-center gap-2">
            <ScrollText className="h-4 w-4 text-sky-600 dark:text-sky-400" />
            <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">System Audit Trail</h2>
          </div>
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-2 h-3.5 w-3.5 text-zinc-400" />
            <input
              type="text"
              value={logQuery}
              onChange={(e) => setLogQuery(e.target.value)}
              placeholder="Filter logs..."
              className="input-base pl-8 pr-8 py-1.5 text-xs sm:w-56"
            />
            {logQuery && (
              <button
                type="button"
                onClick={() => setLogQuery("")}
                aria-label="Clear filter"
                className="absolute right-2.5 top-2 text-zinc-400 hover:text-zinc-600"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        </div>
        <div className="max-h-96 overflow-y-auto divide-y divide-zinc-200/60 dark:divide-zinc-800/80">
          {filteredLogs.map((log) => (
            <div key={log.id} className="flex flex-wrap items-center justify-between gap-2 px-5 py-2.5 text-xs hover:bg-zinc-50/60 dark:hover:bg-zinc-900/40 transition-colors">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono font-semibold text-sky-600 dark:text-sky-400">{log.action}</span>
                <span className="rounded bg-zinc-100 dark:bg-zinc-800 px-1.5 py-0.5 text-zinc-600 dark:text-zinc-300">
                  {log.resource}
                </span>
                {log.detail && <span className="font-mono text-zinc-500">{log.detail}</span>}
              </div>
              <span className="text-zinc-600 dark:text-zinc-400 tabular-nums">{new Date(log.created_at).toLocaleString()}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
