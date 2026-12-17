export interface UserProfile {
  id: number;
  email: string;
  full_name: string;
  role: string;
  is_active: boolean;
  created_at?: string;
}

export interface TokenPair {
  access_token: string;
  refresh_token: string;
  token_type: string;
}

export type ScanProfile = "quick" | "standard" | "deep";

export interface AuthActivityItem {
  id: number;
  action: string;
  detail: string;
  created_at: string;
}

export interface AuditLogItem {
  id: number;
  actor_id: number | null;
  action: string;
  resource: string;
  detail: string;
  created_at: string;
}

export interface TargetItem {
  id: number;
  value: string;
  target_type: string;
  created_at: string;
  scan_count?: number;
  latest_scan_id?: number | null;
  latest_risk_score?: number | null;
  latest_scan_status?: string | null;
}

export interface ScanSummary {
  id: number;
  target_id: number;
  name: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled" | string;
  progress: number;
  current_step: string;
  risk_score: number;
  target_value: string | null;
  created_at: string;
  completed_at: string | null;
}

export type TriageStatus = "open" | "in_progress" | "accepted_risk" | "resolved";

export interface Finding {
  id: number;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info" | string;
  cvss: number;
  description: string;
  recommendation: string;
  owasp?: string | null;
  mitre_attack?: string | null;
  cwe?: string | null;
  evidence?: string | null;
  remediation_priority?: string | null;
  triage_status?: TriageStatus | string;
  triage_note?: string | null;
  created_at?: string | null;
}

export interface ScanLog {
  id: number;
  level: string;
  message: string;
  created_at: string;
}

export interface ScanDetail extends ScanSummary {
  findings: Finding[];
  logs: ScanLog[];
}

export interface TrendPoint {
  date: string;
  risk_score: number;
  label?: string;
  target?: string;
  scan_id?: number | null;
}

export interface DashboardStats {
  total_scans: number;
  running_scans: number;
  completed_scans: number;
  failed_scans: number;
  critical_findings: number;
  high_findings: number;
  medium_findings: number;
  low_findings: number;
  info_findings?: number;
  average_risk_score?: number;
  historical_trend: TrendPoint[];
}
