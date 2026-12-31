import { Finding, ScanEvent, ScanRecord, Severity } from "./types";

type Snapshot = {
  findings: Finding[];
  summary: Pick<ScanRecord["summary"], "risk_score" | "risk_rating" | "total_findings" | "severity_counts" | "scanners_executed">;
  completed_scanners: number;
  planned_scanners: string[];
};

export type LiveResults = {
  scan: ScanRecord | null;
  progress: string;
  completed: number;
  total: number;
};

export function deriveLiveResults(scan: ScanRecord | null, events: ScanEvent[]): LiveResults {
  if (!scan) return { scan, progress: "", completed: 0, total: 0 };
  const own = events.filter((e) => e.scan_id === scan.id);
  let snapshot: Snapshot | null = null;
  let snapshotIndex = -1;
  own.forEach((e, i) => {
    if (e.event_type === "results_update" && Array.isArray(e.metadata?.findings)) {
      snapshot = e.metadata as unknown as Snapshot;
      snapshotIndex = i;
    }
  });

  let planned: string[] = [];
  for (const e of own) {
    if (e.event_type === "agent_plan" && Array.isArray(e.metadata?.scanners)) {
      planned = e.metadata.scanners.filter((s): s is string => typeof s === "string");
    }
  }

  let result = scan;
  const current = snapshot as Snapshot | null;
  if (current && scan.status !== "completed") {
    result = {
      ...scan,
      findings: current.findings,
      summary: { ...scan.summary, ...current.summary },
    };
  }

  // Show discovery and authorization information while the scan is still running.
  if (scan.status !== "completed") {
    let recon = scan.recon;
    let authorization = scan.authorization;
    for (const e of own) {
      if (!recon && e.event_type === "recon_result" && e.metadata?.target_type) {
        recon = e.metadata as unknown as NonNullable<ScanRecord["recon"]>;
      }
      if (!authorization && e.event_type === "auth_decision" && e.metadata?.mode) {
        authorization = e.metadata as unknown as NonNullable<ScanRecord["authorization"]>;
      }
    }
    result = { ...result, recon, authorization };
  }

  const completed = current?.completed_scanners ?? 0;
  const total = planned.length || current?.planned_scanners.length || 0;
  const synthesizing = own.some((e, i) => i > snapshotIndex && e.event_type === "phase_change" && e.metadata?.phase === "synthesis");
  const passive = own.some((e) => e.event_type === "auth_decision" && e.metadata?.allowed_active === false);

  let progress = "";
  if (scan.status === "running" || scan.status === "queued") {
    if (passive) progress = "Updating · passive reconnaissance";
    else if (total > 0) progress = "Updating · " + completed + " of " + total + (total === 1 ? " scanner complete" : " scanners complete");
    else progress = "Updating · discovering target";
    if (synthesizing) progress += " · generating summary";
  }
  return { scan: result, progress, completed, total };
}

export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
