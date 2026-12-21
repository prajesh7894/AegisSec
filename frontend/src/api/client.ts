import type {
  AuditLogItem,
  AuthActivityItem,
  DashboardStats,
  ScanDetail,
  ScanProfile,
  ScanSummary,
  TargetItem,
  TokenPair,
  TriageStatus,
  UserProfile,
} from "../types/api";

const configuredUrl = import.meta.env.VITE_API_URL as string | undefined;
const isLocalOrigin =
  typeof window !== "undefined" &&
  (window.location.hostname === "localhost" || window.location.hostname === "127.0.0.1");

const isInvalidEnv =
  !configuredUrl ||
  configuredUrl.includes("YOUR-BACKEND-URL") ||
  configuredUrl.includes("railway.app");

export const API_URL = isLocalOrigin
  ? "http://127.0.0.1:8000/api"
  : isInvalidEnv
  ? "https://aegissec-backend.onrender.com/api"
  : configuredUrl;

const ACCESS_TOKEN_KEY = "aegis_access_token";
const REFRESH_TOKEN_KEY = "aegis_refresh_token";
export const DASHBOARD_CACHE_KEY = "aegis_dashboard_cache_v1";

export function saveTokens(accessToken: string, refreshToken?: string | null): void {
  localStorage.setItem(ACCESS_TOKEN_KEY, accessToken);
  if (refreshToken) {
    localStorage.setItem(REFRESH_TOKEN_KEY, refreshToken);
  }
}

export function clearTokens(): void {
  localStorage.removeItem(ACCESS_TOKEN_KEY);
  localStorage.removeItem(REFRESH_TOKEN_KEY);
  try {
    sessionStorage.removeItem(DASHBOARD_CACHE_KEY);
  } catch {
    // Ignore storage quota / privacy mode errors
  }
}

export async function wakeBackend(timeoutMs = 35000): Promise<boolean> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const base = API_URL.replace(/\/api\/?$/, "");
    const res = await fetch(`${base}/health`, { method: "GET", signal: controller.signal });
    return res.ok;
  } catch {
    return false;
  } finally {
    window.clearTimeout(timer);
  }
}

function getAuthHeaders(): HeadersInit {
  const token = localStorage.getItem(ACCESS_TOKEN_KEY);
  return token ? { Authorization: `Bearer ${token}` } : {};
}

export async function extractErrorMessage(res: Response, fallback: string): Promise<string> {
  try {
    const data = await res.json();
    if (typeof data?.detail === "string") return data.detail;
    if (Array.isArray(data?.detail) && data.detail[0]?.msg) {
      return data.detail[0].msg.replace(/^Value error,\s*/i, "");
    }
  } catch {
    // Response is not JSON
  }
  return fallback;
}

let refreshPromise: Promise<boolean> | null = null;

async function attemptTokenRefresh(): Promise<boolean> {
  const refreshToken = localStorage.getItem(REFRESH_TOKEN_KEY);
  if (!refreshToken) return false;

  if (!refreshPromise) {
    refreshPromise = (async () => {
      try {
        const res = await fetch(`${API_URL}/auth/refresh`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ refresh_token: refreshToken }),
        });
        if (!res.ok) return false;
        const data: TokenPair = await res.json();
        saveTokens(data.access_token, data.refresh_token);
        return true;
      } catch {
        return false;
      } finally {
        refreshPromise = null;
      }
    })();
  }

  return refreshPromise;
}

export async function authFetch(url: string, options: RequestInit = {}): Promise<Response> {
  const execute = () =>
    fetch(url, {
      ...options,
      headers: {
        ...options.headers,
        ...getAuthHeaders(),
      },
    });

  let res = await execute();

  if (res.status === 401) {
    const refreshed = await attemptTokenRefresh();
    if (refreshed) {
      res = await execute();
    }
    if (res.status === 401) {
      clearTokens();
      window.location.href = "/login";
    }
  }

  return res;
}

export async function loginUser(email: string, password: string): Promise<TokenPair> {
  const res = await fetch(`${API_URL}/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Login failed"));
  return res.json();
}

export async function registerUser(email: string, fullName: string, password: string): Promise<UserProfile> {
  const res = await fetch(`${API_URL}/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, full_name: fullName, password }),
  });
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Registration failed"));
  return res.json();
}

export async function logoutUser(): Promise<void> {
  const accessToken = localStorage.getItem(ACCESS_TOKEN_KEY);
  const refreshToken = localStorage.getItem(REFRESH_TOKEN_KEY);
  if (!accessToken) return;
  try {
    await fetch(`${API_URL}/auth/logout`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${accessToken}`,
      },
      body: JSON.stringify({ refresh_token: refreshToken }),
    });
  } catch {
    // Best-effort revocation; local tokens are cleared regardless
  }
}

export async function changePassword(currentPassword: string, newPassword: string): Promise<TokenPair> {
  const res = await authFetch(`${API_URL}/auth/change-password`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
  });
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to update password"));
  const tokens: TokenPair = await res.json();
  saveTokens(tokens.access_token, tokens.refresh_token);
  return tokens;
}

export async function fetchCurrentUser(): Promise<UserProfile> {
  const res = await authFetch(`${API_URL}/auth/me`);
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to load user profile"));
  return res.json();
}

export async function updateProfile(fullName: string): Promise<UserProfile> {
  const res = await authFetch(`${API_URL}/profile`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ full_name: fullName.trim() }),
  });
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to update profile"));
  return res.json();
}

export async function fetchAuthActivity(): Promise<AuthActivityItem[]> {
  const res = await authFetch(`${API_URL}/auth/activity`);
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to load security activity"));
  return res.json();
}

export async function fetchDashboardStats(): Promise<DashboardStats> {
  const res = await authFetch(`${API_URL}/dashboard`);
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to fetch dashboard stats"));
  return res.json();
}

export async function fetchTargets(): Promise<TargetItem[]> {
  const res = await authFetch(`${API_URL}/targets`);
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to load targets"));
  return res.json();
}

export async function createTarget(value: string): Promise<TargetItem> {
  const res = await authFetch(`${API_URL}/targets`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ value: value.trim() }),
  });
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to add target"));
  return res.json();
}

export async function deleteTarget(id: number): Promise<void> {
  const res = await authFetch(`${API_URL}/targets/${id}`, { method: "DELETE" });
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to delete target"));
}

export async function fetchScans(): Promise<ScanSummary[]> {
  const res = await authFetch(`${API_URL}/scans`);
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to fetch scans"));
  return res.json();
}

export async function fetchScanDetail(scanId: number): Promise<ScanDetail> {
  const res = await authFetch(`${API_URL}/scans/${scanId}`);
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to fetch scan details"));
  return res.json();
}

export async function createScan(
  target: string,
  name?: string,
  profile: ScanProfile = "standard"
): Promise<ScanSummary> {
  const trimmed = target.trim();
  const res = await authFetch(`${API_URL}/scans`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      target: trimmed,
      name: name?.trim() || `Scan ${trimmed}`,
      authorization_confirmed: true,
      profile,
    }),
  });
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to start scan"));
  return res.json();
}

export async function fetchAdminUsers(): Promise<UserProfile[]> {
  const res = await authFetch(`${API_URL}/users`);
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to load users"));
  return res.json();
}

export async function updateAdminUser(
  userId: number,
  payload: { role?: "admin" | "user"; is_active?: boolean }
): Promise<UserProfile> {
  const res = await authFetch(`${API_URL}/users/${userId}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to update user"));
  return res.json();
}

export async function fetchSystemAuditLogs(): Promise<AuditLogItem[]> {
  const res = await authFetch(`${API_URL}/logs`);
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to load audit logs"));
  return res.json();
}

export async function cancelScan(scanId: number): Promise<ScanSummary> {
  const res = await authFetch(`${API_URL}/scans/${scanId}/cancel`, { method: "POST" });
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to cancel scan"));
  return res.json();
}

export async function duplicateScan(scanId: number): Promise<ScanSummary> {
  const res = await authFetch(`${API_URL}/scans/${scanId}/duplicate`, { method: "POST" });
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to re-run scan"));
  return res.json();
}

export async function deleteScan(scanId: number): Promise<void> {
  const res = await authFetch(`${API_URL}/scans/${scanId}`, { method: "DELETE" });
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to delete scan"));
}

export async function triageFinding(
  scanId: number,
  findingId: number,
  status: TriageStatus,
  note?: string
): Promise<ScanDetail> {
  const res = await authFetch(`${API_URL}/scans/${scanId}/findings/${findingId}/triage`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status, note }),
  });
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to update finding triage"));
  return res.json();
}

export async function downloadPdfReport(scanId: number): Promise<Blob> {
  const res = await authFetch(`${API_URL}/reports/${scanId}/pdf`);
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to download PDF report"));
  return res.blob();
}

export async function generateExportReport(
  scanId: number,
  format: "json" | "html"
): Promise<{ id: number; format: string; content: string }> {
  const res = await authFetch(`${API_URL}/reports/${scanId}/${format}`, { method: "POST" });
  if (!res.ok) throw new Error(await extractErrorMessage(res, `Failed to generate ${format.toUpperCase()} report`));
  return res.json();
}

export async function loadSampleWorkspace(): Promise<{
  targets_created: number;
  scans_created: number;
  findings_created: number;
}> {
  const res = await authFetch(`${API_URL}/dashboard/load-sample`, { method: "POST" });
  if (!res.ok) throw new Error(await extractErrorMessage(res, "Failed to load sample workspace"));
  return res.json();
}
