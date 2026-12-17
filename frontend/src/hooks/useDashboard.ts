import { useState, useEffect, useCallback } from "react";
import { fetchDashboardStats } from "../api/client";
import type { DashboardStats } from "../types/api";

export function useDashboard() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const refreshStats = useCallback(async () => {
    try {
      const data = await fetchDashboardStats();
      setStats(data);
      setError("");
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
