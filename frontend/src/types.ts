export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export interface AuthorizationDecision {
  allowed_active: boolean;
  mode: string;
  reason: string;
  target_normalized: string;
}

export interface ReconProfile {
  target: string;
  target_type: "web_application" | "container_repo" | "container_image" | "container_runtime";
  detected_stack: string[];
  languages: string[];
  frameworks: string[];
  manifests: string[];
  has_dockerfile: boolean;
  dockerfile_paths: string[];
  has_compose: boolean;
  http_status?: number | null;
  server_header?: string | null;
  missing_security_headers: string[];
  tls_enabled: boolean;
  practice_app_signature?: string | null;
  notes: string[];
}

export interface Finding {
  id: string;
  scanner: string;
  scanners: string[];
  rule_id: string;
  title: string;
  severity: Severity;
  category: string;
  description: string;
  location: string;
  cve_or_cwe?: string | null;
  remediation: string;
  evidence: string;
  layer?: "dockerfile" | "image" | "runtime" | null;
  cis_control?: string | null;
}

export interface ScanSummary {
  risk_rating: string;
  risk_score: number;
  total_findings: number;
  severity_counts: Record<Severity, number>;
  scanners_executed: string[];
  executive_summary: string;
  structured_summary?: {
    verdict: string;
    key_points: string[];
    top_fixes: string[];
    details: string;
    key_point_severities?: Severity[];
    engine?: string;
  } | null;
  top_priorities: string[];
  ai_provider: string;
  container_posture?: {
    layers: {
      layer: "dockerfile" | "image" | "runtime";
      label: string;
      total: number;
      severity_counts: Record<Severity, number>;
      status: string;
    }[];
    overall: string;
    total: number;
    checked_layers: number;
  } | null;
}

export interface ScanRecord {
  id: string;
  target: string;
  target_type?: "web_application" | "container_repo" | "container_image" | "container_runtime" | null;
  status: "queued" | "running" | "completed" | "failed";
  created_at: string;
  started_at?: string | null;
  completed_at?: string | null;
  duration_seconds?: number | null;
  authorization?: AuthorizationDecision | null;
  recon?: ReconProfile | null;
  summary: ScanSummary;
  findings: Finding[];
  pdf_path?: string | null;
  error_message?: string | null;
}

export interface ScanEvent {
  id?: number;
  scan_id: string;
  timestamp: string;
  event_type: string;
  title: string;
  detail: string;
  metadata: Record<string, unknown>;
}
