import { useState, useEffect, useCallback } from "react";
import { DASHBOARD_CACHE_KEY, fetchDashboardStats } from "../api/client";
import type { DashboardStats } from "../types/api";

function readCachedStats(): DashboardStats | null {
  try {
    const raw = sessionStorage.getItem(DASHBOARD_CACHE_KEY);
    return raw ? (JSON.parse(raw) as DashboardStats) : null;
  } catch {
    return null;
  }
}

export function useDashboard() {
  const initialCache = readCachedStats();
  const [stats, setStats] = useState<DashboardStats | null>(initialCache);
  const [loading, setLoading] = useState(!initialCache);
  const [error, setError] = useState("");

  const refreshStats = useCallback(async () => {
    try {
      const data = await fetchDashboardStats();
      setStats(data);
      setError("");
      try {
        sessionStorage.setItem(DASHBOARD_CACHE_KEY, JSON.stringify(data));
      } catch {
        // Ignore storage errors
      }
    } catch (err: any) {
      setError(err?.message || "Failed to load dashboard");
    }
  }, []);

  useEffect(() => {
    let mounted = true;
    async function init() {
      if (mounted) await refreshStats();
      if (mounted) setLoading(false);
    }
    init();
    return () => {
      mounted = false;
    };
  }, [refreshStats]);

  return { stats, loading, error, refreshStats };
}
