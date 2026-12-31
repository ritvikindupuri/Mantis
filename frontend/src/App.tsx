import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  Box,
  ChevronRight,
  Clock,
  Download,
  FileText,
  Globe,
  GitBranch,
  History,
  Lock,
  Search,
  Shield,
  ShieldCheck,
  ShieldOff,
  Trash2,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { MantisLogo } from "./components/MantisLogo";
import { FindingDrawer } from "./components/FindingDrawer";
import ExecutiveSummary from "./components/ExecutiveSummary";
import ContainerSecurity, { LayerId } from "./components/ContainerSecurity";
import { ScanTimeline } from "./components/ScanTimeline";
import { AnimatedNumber, buildScannerData, ChartTooltip, useReducedMotion, useStagedData } from "./components/LiveResults";
import { deriveLiveResults, SEVERITIES } from "./liveResults";
import { Finding, ScanEvent, ScanRecord, Severity } from "./types";

const SEV_COLORS: Record<Severity, string> = {
  CRITICAL: "#DC2626",
  HIGH: "#EA580C",
  MEDIUM: "#D97706",
  LOW: "#2563EB",
  INFO: "#64748B",
};

const SEV_PILL: Record<Severity, string> = {
  CRITICAL: "bg-red-50 text-red-700 border-red-200",
  HIGH: "bg-orange-50 text-orange-700 border-orange-200",
  MEDIUM: "bg-amber-50 text-amber-700 border-amber-200",
  LOW: "bg-blue-50 text-blue-700 border-blue-200",
  INFO: "bg-slate-100 text-slate-600 border-slate-200",
};

function formatTargetLabel(target: string): string {
  if (target.length <= 36) return target;
  const parts = target.split("/").filter(Boolean);
  return parts.length >= 2 ? `${parts[parts.length - 2]}/${parts[parts.length - 1]}` : target.slice(-34);
}

function formatScanDate(value: string): string {
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
}

export default function App() {
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [activeScan, setActiveScan] = useState<ScanRecord | null>(null);
  const [events, setEvents] = useState<ScanEvent[]>([]);
  const [targetInput, setTargetInput] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [launching, setLaunching] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [pendingDelete, setPendingDelete] = useState<ScanRecord | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const deletedIds = useRef(new Set<string>());
  const selectedRef = useRef<string | null>(null);
  selectedRef.current = selectedId;

  // Filters & drawer
  const [sevFilter, setSevFilter] = useState<string>("ALL");
  const [scannerFilter, setScannerFilter] = useState<string>("ALL");
  const [layerFilter, setLayerFilter] = useState<LayerId | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  const sseRef = useRef<EventSource | null>(null);

  async function fetchScans(selectFirstIfNone = false) {
    const res = await fetch("/api/scans");
    if (!res.ok) return;
    const data: ScanRecord[] = ((await res.json()) as ScanRecord[]).filter((s) => !deletedIds.current.has(s.id));
    setScans(data);
    if (selectFirstIfNone && !selectedId && data.length > 0) {
      const paramId = new URLSearchParams(window.location.search).get("scan");
      const match = paramId && data.find((d) => d.id === paramId);
      setSelectedId(match ? match.id : data[0].id);
    }
  }

  async function fetchScanDetail(id: string) {
    const [scanRes, evRes] = await Promise.all([
      fetch(`/api/scans/${id}`),
      fetch(`/api/scans/${id}/events`),
    ]);
    if (scanRes.ok) {
      const detail: ScanRecord = await scanRes.json();
      if (!deletedIds.current.has(id) && selectedRef.current === id) setActiveScan(detail);
    }
    if (evRes.ok) {
      const detailEvents: ScanEvent[] = await evRes.json();
      if (!deletedIds.current.has(id) && selectedRef.current === id) {
        setEvents((prev) => {
          const streamed = prev.filter((e) => e.scan_id === id && e.id != null);
          const merged = [...detailEvents];
          for (const e of streamed) {
            if (!merged.some((x) => x.id === e.id)) merged.push(e);
          }
          return merged.sort((a, b) => (a.id ?? 0) - (b.id ?? 0));
        });
      }
    }
  }

  useEffect(() => {
    fetchScans(true);
    const timer = window.setInterval(() => {
      fetchScans(false).catch(() => {});
    }, 5000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!selectedId) {
      setActiveScan(null);
      setEvents([]);
      return;
    }
    setEvents([]);
    fetchScanDetail(selectedId);

    if (sseRef.current) {
      sseRef.current.close();
      sseRef.current = null;
    }
  }, [selectedId]);

  // Attach SSE stream when active scan is running
  useEffect(() => {
    if (!activeScan || activeScan.status !== "running") return;
    if (sseRef.current) {
      sseRef.current.close();
    }
    const es = new EventSource(`/api/scans/${activeScan.id}/stream`);
    sseRef.current = es;

    const handleEvent = (e: MessageEvent) => {
      try {
        const parsed: ScanEvent = JSON.parse(e.data);
        setEvents((prev) => {
          if (parsed.id && prev.some((x) => x.id === parsed.id)) return prev;
          return [...prev, parsed];
        });
      } catch {
        // ignore parse errors
      }
    };

    const eventTypes = [
      "phase_change",
      "recon_result",
      "auth_decision",
      "agent_thought",
      "agent_plan",
      "container_lifecycle",
      "command_start",
      "command_output",
      "command_complete",
      "results_update",
      "scan_summary",
      "error",
    ];
    eventTypes.forEach((et) => es.addEventListener(et, handleEvent));

    es.addEventListener("done", () => {
      es.close();
      sseRef.current = null;
      fetchScanDetail(activeScan.id);
      fetchScans(false);
    });

    es.onerror = () => {
      es.close();
      sseRef.current = null;
    };

    return () => {
      es.close();
    };
  }, [activeScan?.id, activeScan?.status]);

  async function handleLaunch(e: React.FormEvent) {
    e.preventDefault();
    if (!targetInput.trim()) return;
    setLaunching(true);
    setErrorMsg(null);
    try {
      const res = await fetch("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: targetInput.trim(), authorized }),
      });
      if (!res.ok) {
        throw new Error(`Launch failed (${res.status})`);
      }
      const created: ScanRecord = await res.json();
      setTargetInput("");
      setScans((prev) => [created, ...prev.filter((s) => s.id !== created.id)]);
      selectedRef.current = created.id;
      setSelectedId(created.id);
      setActiveScan(created);
      setEvents([]);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to start scan");
    } finally {
      setLaunching(false);
    }
  }

  function requestDelete(scan: ScanRecord) {
    setDeleteError(null);
    setPendingDelete(scan);
  }

  async function handleDelete() {
    if (!pendingDelete || deleting) return;
    const id = pendingDelete.id;
    setDeleting(true);
    setDeleteError(null);
    try {
      const res = await fetch("/api/scans/" + id, { method: "DELETE" });
      if (!res.ok && res.status !== 404) {
        let message = "Could not delete this scan (" + res.status + "). Try again.";
        try {
          const body = await res.json();
          if (typeof body.detail === "string") message = body.detail;
        } catch {
          // Use the default error message.
        }
        throw new Error(message);
      }
      deletedIds.current.add(id);
      const remaining = scans.filter((s) => s.id !== id && !deletedIds.current.has(s.id));
      setScans((prev) => prev.filter((s) => s.id !== id));
      if (selectedRef.current === id || activeScan?.id === id) {
        sseRef.current?.close();
        sseRef.current = null;
        setSelectedFinding(null);
        setActiveScan(null);
        setEvents([]);
        const next = remaining.length > 0 ? remaining[0].id : null;
        selectedRef.current = next;
        setSelectedId(next);
      }
      const url = new URL(window.location.href);
      if (url.searchParams.get("scan") === id) {
        url.searchParams.delete("scan");
        window.history.replaceState(null, "", url.pathname + url.search + url.hash);
      }
      setPendingDelete(null);
    } catch (err) {
      setDeleteError(err instanceof Error ? err.message : "Could not delete this scan. Try again.");
    } finally {
      setDeleting(false);
    }
  }

  useEffect(() => {
    if (!pendingDelete) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !deleting) setPendingDelete(null);
      if (e.key === "Tab") {
        const buttons = Array.from(document.querySelectorAll<HTMLButtonElement>("[data-delete-dialog] button:not(:disabled)"));
        if (!buttons.length) {
          e.preventDefault();
          return;
        }
        const first = buttons[0];
        const last = buttons[buttons.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && (document.activeElement === last || !buttons.includes(document.activeElement as HTMLButtonElement))) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [pendingDelete, deleting]);

  const liveResults = useMemo(() => deriveLiveResults(activeScan, events), [activeScan, events]);
  const viewScan = liveResults.scan;
  const reducedMotion = useReducedMotion();

  // Keep transitions enabled for a scan watched live, including its final update.
  const [watchedScan, setWatchedScan] = useState<string | null>(null);
  useEffect(() => {
    if (activeScan?.status === "running" || activeScan?.status === "queued") {
      setWatchedScan(activeScan.id);
    } else {
      setWatchedScan((prev) => prev === activeScan?.id ? prev : null);
    }
  }, [activeScan?.id, activeScan?.status]);
  const isLive = activeScan?.status === "running" || activeScan?.status === "queued";
  const animateResults = !reducedMotion && !!activeScan && (isLive || watchedScan === activeScan.id);

  const severityChartData = useMemo(() => {
    const c = viewScan?.summary?.severity_counts;
    if (!c) return [];
    return SEVERITIES.map((sev) => ({
      name: sev,
      count: c[sev] ?? 0,
      fill: SEV_COLORS[sev],
    }));
  }, [viewScan]);

  const scannerChartData = useMemo(
    () => buildScannerData(viewScan?.findings ?? []),
    [viewScan]
  );

  const severityStage = useMemo(
    () => ({ data: severityChartData, total: viewScan?.findings.length ?? 0 }),
    [severityChartData, viewScan]
  );
  const scannerStage = useMemo(
    () => ({ data: scannerChartData, total: viewScan?.findings.length ?? 0 }),
    [scannerChartData, viewScan]
  );
  const delayedSeverity = useStagedData(severityStage, 140, animateResults, activeScan?.id);
  const delayedScanner = useStagedData(scannerStage, 260, animateResults, activeScan?.id);

  const severityChartRef = useRef<HTMLDivElement>(null);
  const scannerChartRef = useRef<HTMLDivElement>(null);

  const availableScanners = useMemo(() => {
    if (!viewScan) return [];
    const set = new Set<string>();
    viewScan.findings.forEach((f) =>
      (f.scanners?.length ? f.scanners : [f.scanner]).forEach((s) => set.add(s))
    );
    return Array.from(set).sort();
  }, [viewScan]);

  const filteredFindings = useMemo(() => {
    if (!viewScan) return [];
    return viewScan.findings.filter((f) => {
      if (sevFilter !== "ALL" && f.severity !== sevFilter) return false;
      const scs = f.scanners?.length ? f.scanners : [f.scanner];
      if (scannerFilter !== "ALL" && !scs.includes(scannerFilter)) return false;
      if (layerFilter && f.layer !== layerFilter) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return (
          f.title.toLowerCase().includes(q) ||
          f.rule_id.toLowerCase().includes(q) ||
          f.location.toLowerCase().includes(q) ||
          f.category.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [viewScan, sevFilter, scannerFilter, searchQuery, layerFilter]);

  const delayedFindings = useStagedData(filteredFindings, 380, animateResults, activeScan?.id);

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Left Sidebar: Brand & Scan History */}
      <aside className="w-72 bg-white border-r border-slate-200 flex flex-col shrink-0 sticky top-0 h-screen">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center gap-3">
          <MantisLogo className="w-9 h-9 shrink-0" />
          <div>
            <div className="text-lg font-bold tracking-tight text-slate-900 leading-none">
              Mantis
            </div>
            <div className="text-[11px] font-medium text-slate-500 mt-0.5">
              DevSecOps Orchestrator
            </div>
          </div>
        </div>

        <div className="px-4 pt-5 pb-3 flex items-center justify-between">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <History className="w-4 h-4 text-slate-500" />
            Scan history
          </h2>
          <span className="text-xs font-medium text-slate-500 bg-slate-100 rounded-full px-2 py-0.5">{scans.length}</span>
        </div>

        <nav aria-label="Scan history" className="flex-1 overflow-y-auto px-3 pb-4 space-y-2">
          {scans.length === 0 ? (
            <div className="px-3 py-8 text-center text-xs text-slate-500">
              No scans yet. Start a scan to see it here.
            </div>
          ) : (
            scans.map((s) => {
              const isSelected = s.id === selectedId;
              const historyCount =
                viewScan && viewScan.id === s.id && s.status !== "completed"
                  ? viewScan.summary.total_findings
                  : s.summary.total_findings;
              return (
                <div
                  key={s.id}
                  className={
                    "rounded-lg border transition-colors " +
                    (isSelected
                      ? "bg-teal-50/80 border-teal-200"
                      : "bg-white hover:bg-slate-50 border-slate-200")
                  }
                >
                  <button
                    type="button"
                    onClick={() => { selectedRef.current = s.id; setSelectedId(s.id); }}
                    aria-current={isSelected ? "true" : undefined}
                    title={s.target}
                    className="block w-full text-left min-w-0 px-3 pt-2.5 pb-1.5 rounded-t-lg focus:outline-none focus-visible:ring-2 focus-visible:ring-teal-500"
                  >
                    <div className="flex items-center gap-1.5">
                      {s.target_type === "web_application" ? (
                        <Globe className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                      ) : s.target_type === "container_image" ? (
                        <Box className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                      ) : s.target_type === "container_runtime" ? (
                        <Activity className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                      ) : (
                        <GitBranch className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                      )}
                      <span className="text-[13px] font-semibold text-slate-800 truncate">
                        {formatTargetLabel(s.target)}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center gap-2 text-[11px] text-slate-500">
                      {s.status === "running" ? (
                        <span className="inline-flex items-center gap-1 text-teal-700 font-medium">
                          <span className="w-1.5 h-1.5 rounded-full bg-teal-500 animate-pulse" />
                          Running
                        </span>
                      ) : (
                        <span
                          className={`font-semibold ${
                            s.summary.risk_rating === "CRITICAL"
                              ? "text-red-600"
                              : s.summary.risk_rating === "HIGH"
                              ? "text-orange-600"
                              : s.summary.risk_rating === "MEDIUM"
                              ? "text-amber-700"
                              : "text-emerald-600"
                          }`}
                        >
                          {s.summary.risk_rating}
                        </span>
                      )}
                      <span>&bull;</span>
                      <span>{historyCount} {historyCount === 1 ? "finding" : "findings"}</span>
                    </div>
                  </button>
                  <div className="flex items-center justify-between gap-2 px-3 pb-2.5">
                    <span className="text-[11px] text-slate-500 truncate">{formatScanDate(s.created_at)}</span>
                    <button
                      type="button"
                      onClick={() => requestDelete(s)}
                      aria-label={"Delete scan " + formatTargetLabel(s.target)}
                      title="Delete scan"
                      className="inline-flex items-center gap-1 px-1.5 py-0.5 -mr-1 rounded text-[11px] font-medium text-slate-600 hover:text-red-700 hover:bg-red-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-red-400 transition-colors shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      Delete
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </nav>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Target Launch Bar */}
        <header className="bg-white border-b border-slate-200 px-6 py-3.5">
          <form onSubmit={handleLaunch} className="flex flex-wrap items-center gap-3">
            <div className="relative flex-1 min-w-[260px]">
              <input
                type="text"
                value={targetInput}
                onChange={(e) => setTargetInput(e.target.value)}
                placeholder="Repository, image (nginx:1.19), container:name, or web URL..."
                className="w-full pl-3.5 pr-4 py-2 text-sm bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-teal-500/30 focus:border-teal-500 focus:bg-white transition-all"
              />
            </div>

            <label className="flex items-center gap-2 text-xs text-slate-600 cursor-pointer select-none px-2 py-1.5 rounded-md hover:bg-slate-50">
              <input
                type="checkbox"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
                className="rounded border-slate-300 text-teal-600 focus:ring-teal-500"
              />
              <Lock className="w-3.5 h-3.5 text-slate-400" />
              <span>I own or am authorized to scan this target</span>
            </label>

            <button
              type="submit"
              disabled={launching || !targetInput.trim()}
              className="px-4 py-2 text-sm font-medium text-white bg-teal-700 hover:bg-teal-800 disabled:opacity-50 rounded-lg transition-colors"
            >
              {launching ? "Starting..." : "Start Assessment"}
            </button>
          </form>
          {errorMsg && <div className="mt-2 text-xs text-red-600">{errorMsg}</div>}
        </header>

        {/* Workspace Body */}
        {!activeScan ? (
          <div className="flex-1 flex items-center justify-center p-12 text-center">
            <div className="max-w-md space-y-3">
              <MantisLogo className="w-14 h-14 mx-auto" />
              <h2 className="text-lg font-semibold text-slate-900">
                Autonomous DevSecOps Assessment
              </h2>
              <p className="text-sm text-slate-500">
                Submit an authorized repository or web application above to fingerprint the stack,
                provision a disposable scanner container, and generate a prioritized security report.
              </p>
            </div>
          </div>
        ) : (
          <main className="flex-1 overflow-y-auto px-6 py-5 space-y-6">
            {/* Scan Header Strip */}
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="min-w-0">
                <div className="flex items-center gap-2.5 flex-wrap">
                  <h1 className="text-xl font-semibold text-slate-900 truncate max-w-2xl">
                    {activeScan.target}
                  </h1>
                  {activeScan.target_type && (
                    <span className="inline-flex items-center gap-1 px-2.5 py-0.5 text-xs font-medium rounded-full bg-slate-100 text-slate-700 border border-slate-200">
                      {activeScan.target_type === "web_application"
                        ? "Web Application (DAST)"
                        : activeScan.target_type === "container_image"
                        ? "Container Image"
                        : activeScan.target_type === "container_runtime"
                        ? "Running Container"
                        : "Container & Repo (SAST/SCA)"}
                    </span>
                  )}
                  {activeScan.authorization && (
                    <span
                      className={`inline-flex items-center gap-1 px-2.5 py-0.5 text-xs font-medium rounded-full border ${
                        activeScan.authorization.allowed_active
                          ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                          : "bg-amber-50 text-amber-700 border-amber-200"
                      }`}
                    >
                      {activeScan.authorization.allowed_active ? (
                        <ShieldCheck className="w-3.5 h-3.5" />
                      ) : (
                        <ShieldOff className="w-3.5 h-3.5" />
                      )}
                      {activeScan.authorization.mode.replace(/_/g, " ")}
                    </span>
                  )}
                </div>
                <div className="mt-1 flex items-center gap-3 text-xs text-slate-500">
                  <span className="font-mono">{activeScan.id}</span>
                  <span>&bull;</span>
                  <span className="inline-flex items-center gap-1">
                    <Clock className="w-3.5 h-3.5" />
                    {activeScan.duration_seconds ? `${activeScan.duration_seconds}s` : "In progress"}
                  </span>
                  {activeScan.summary.ai_provider && (
                    <>
                      <span>&bull;</span>
                      <span>Engine: {activeScan.summary.ai_provider}</span>
                    </>
                  )}
                </div>
              </div>

              <div className="flex items-center gap-2.5">
                {activeScan.status === "completed" && (
                  <a
                    href={`/api/scans/${activeScan.id}/report.pdf`}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg transition-colors"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Download PDF Report
                  </a>
                )}
                <button
                  type="button"
                  onClick={() => requestDelete(activeScan)}
                  className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-red-700 bg-white border border-slate-200 hover:bg-red-50 hover:border-red-200 rounded-lg transition-colors"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  Delete scan
                </button>
              </div>
            </div>

            {/* Sleek Horizontal KPI Strip */}
            <div className="bg-white border border-slate-200 rounded-xl overflow-hidden" data-results-summary>
              {isLive && (
                <div role="status" className="px-4 py-2 border-b border-slate-100 bg-teal-50/50 flex items-center justify-between gap-3 text-[11px] text-teal-800">
                  <span className="inline-flex items-center gap-2">
                    <span className="w-1.5 h-1.5 rounded-full bg-teal-600 animate-pulse motion-reduce:animate-none" />
                    {liveResults.progress}
                  </span>
                  {liveResults.total > 0 && (
                    <div className="w-28 h-1 rounded-full bg-teal-100 overflow-hidden" aria-hidden="true">
                      <div className="h-full bg-teal-600 transition-[width] duration-500 motion-reduce:transition-none"
                        style={{ width: Math.min(100, (liveResults.completed / liveResults.total) * 100) + "%" }} />
                    </div>
                  )}
                </div>
              )}
            <div className="grid grid-cols-2 sm:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x divide-slate-200">
              <div className="px-4 py-3.5">
                <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  Risk Score
                </div>
                <div className="mt-1 flex items-baseline gap-1.5">
                  <span className="text-2xl font-bold text-slate-900" data-metric="risk">
                    <AnimatedNumber key={activeScan.id} value={(viewScan ?? activeScan).summary.risk_score} animate={animateResults} />
                  </span>
                  <span className="text-xs text-slate-400">/ 100</span>
                </div>
              </div>
              {(["CRITICAL", "HIGH", "MEDIUM", "LOW"] as Severity[]).map((sev) => (
                <div key={sev} className="px-4 py-3.5">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                    {sev}
                  </div>
                  <div
                    className="mt-1 text-2xl font-bold"
                    style={{ color: SEV_COLORS[sev] }}
                    data-metric={sev}
                  >
                    <AnimatedNumber key={activeScan.id} value={(viewScan ?? activeScan).summary.severity_counts?.[sev] ?? 0} animate={animateResults} />
                  </div>
                </div>
              ))}
              <div className="px-4 py-3.5">
                <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  Scanners Run
                </div>
                <div className="mt-1 text-2xl font-bold text-slate-900" data-metric="scanners">
                  <AnimatedNumber key={activeScan.id} value={(viewScan ?? activeScan).summary.scanners_executed?.length ?? 0} animate={animateResults} />
                </div>
              </div>
            </div>
  </div>

            <ScanTimeline key={activeScan.id} scan={activeScan} events={events} />

            {/* Charts & Recon Stack Row */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
              <ExecutiveSummary
                key={activeScan.id}
                scan={activeScan}
                stack={(viewScan ?? activeScan).recon?.detected_stack ?? []}
              />

              <div className="lg:col-span-6 bg-white border border-slate-200 rounded-xl p-4">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-3">
                  Severity Distribution
                </h3>
                <div className="h-56" ref={severityChartRef} data-chart="severity">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart key={activeScan.id} data={delayedSeverity.data} layout="vertical" margin={{ left: 6, right: 16 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#F1F5F9" horizontal={false} />
                      <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: "#64748B" }} />
                      <YAxis
                        type="category"
                        dataKey="name"
                        width={68}
                        tick={{ fontSize: 11, fill: "#334155", fontWeight: 600 }}
                      />
                      <Tooltip
                        cursor={{ fill: "#F8FAFC" }}
                        isAnimationActive={false}
                        content={(props) => (
                          <ChartTooltip
                            active={props.active}
                            payload={props.payload as unknown as ReadonlyArray<{ payload?: (typeof delayedSeverity.data)[number] }>}
                            coordinate={props.coordinate as { x?: number; y?: number } | undefined}
                            total={delayedSeverity.total}
                            kind="severity"
                            anchor={severityChartRef}
                          />
                        )}
                      />
                      <Bar dataKey="count" radius={[0, 4, 4, 0]} barSize={16} isAnimationActive={animateResults}
                        animationDuration={650} animationEasing="ease-out" background={false}>
                        {delayedSeverity.data.map((entry, idx) => (
                          <Cell key={idx} fill={entry.fill} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="lg:col-span-6 bg-white border border-slate-200 rounded-xl p-4">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-3">
                  Findings by Scanner
                </h3>
                <div className="h-56" ref={scannerChartRef} data-chart="scanner">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart key={activeScan.id} data={delayedScanner.data} margin={{ left: -12, right: 12, bottom: 16 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#F1F5F9" vertical={false} />
                      <XAxis
                        dataKey="name"
                        tick={{ fontSize: 10.5, fill: "#334155" }}
                        interval={0}
                        angle={-15}
                        textAnchor="end"
                      />
                      <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "#64748B" }} />
                      <Tooltip
                        cursor={{ fill: "#F8FAFC" }}
                        isAnimationActive={false}
                        content={(props) => (
                          <ChartTooltip
                            active={props.active}
                            payload={props.payload as unknown as ReadonlyArray<{ payload?: (typeof delayedScanner.data)[number] }>}
                            coordinate={props.coordinate as { x?: number; y?: number } | undefined}
                            total={delayedScanner.total}
                            kind="scanner"
                            anchor={scannerChartRef}
                          />
                        )}
                      />
                      <Bar dataKey="count" fill="#0F766E" radius={[4, 4, 0, 0]} barSize={24}
                        isAnimationActive={animateResults} animationDuration={650} animationEasing="ease-out" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

            </div>

            {viewScan && (
              <ContainerSecurity
                scan={viewScan}
                findings={viewScan.findings ?? []}
                scanners={viewScan.summary.scanners_executed ?? []}
                selected={layerFilter}
                onSelect={(layer) => {
                  setLayerFilter(layer);
                  if (layer) {
                    window.setTimeout(() => document.querySelector("[data-findings-table]")?.scrollIntoView({ behavior: "smooth", block: "start" }), 50);
                  }
                }}
              />
            )}

            {/* Interactive Findings Table */}
            <div data-findings-table className="bg-white border border-slate-200 rounded-xl overflow-hidden scroll-mt-4">
              <div className="px-4 py-3 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <Shield className="w-4 h-4 text-teal-700" />
                  <h3 className="text-sm font-semibold text-slate-900">
                    Prioritized Findings ({delayedFindings.length})
                  </h3>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter findings..."
                    className="px-2.5 py-1.5 text-xs bg-slate-50 border border-slate-200 rounded-md focus:outline-none focus:border-teal-500"
                  />
                  <select
                    value={sevFilter}
                    onChange={(e) => setSevFilter(e.target.value)}
                    className="px-2.5 py-1.5 text-xs bg-white border border-slate-200 rounded-md"
                  >
                    <option value="ALL">All Severities</option>
                    <option value="CRITICAL">Critical</option>
                    <option value="HIGH">High</option>
                    <option value="MEDIUM">Medium</option>
                    <option value="LOW">Low</option>
                    <option value="INFO">Info</option>
                  </select>
                  <select
                    value={scannerFilter}
                    onChange={(e) => setScannerFilter(e.target.value)}
                    className="px-2.5 py-1.5 text-xs bg-white border border-slate-200 rounded-md"
                  >
                    <option value="ALL">All Scanners</option>
                    {availableScanners.map((sc) => (
                      <option key={sc} value={sc}>
                        {sc}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="bg-slate-50/80 border-b border-slate-200 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                      <th className="py-2.5 px-4 w-28">Severity</th>
                      <th className="py-2.5 px-4">Finding</th>
                      <th className="py-2.5 px-4 w-44">Scanner</th>
                      <th className="py-2.5 px-4 w-64">Location</th>
                      <th className="py-2.5 px-3 w-8"></th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 text-xs">
                    {delayedFindings.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="py-8 text-center text-slate-400">
                          {isLive && (viewScan?.findings.length ?? 0) === 0
                            ? "Waiting for scanner findings…"
                            : "No findings match the current filter."}
                        </td>
                      </tr>
                    ) : (
                      delayedFindings.map((f, index) => (
                        <tr
                          key={activeScan.id + ":" + f.id}
                          data-finding-id={f.id}
                          onClick={() => setSelectedFinding(f)}
                          className={"hover:bg-slate-50/90 cursor-pointer transition-colors " + (animateResults ? "mantis-finding-enter" : "")}
                          style={animateResults ? { animationDelay: Math.min(index, 10) * 30 + "ms" } : undefined}
                        >
                          <td className="py-2.5 px-4">
                            <span
                              className={`inline-flex px-2 py-0.5 text-[11px] font-semibold rounded-full border ${SEV_PILL[f.severity]}`}
                            >
                              {f.severity}
                            </span>
                          </td>
                          <td className="py-2.5 px-4">
                            <div className="font-medium text-slate-900">{f.title}</div>
                            <div className="font-mono text-[11px] text-slate-400 mt-0.5">
                              {f.rule_id} &bull; {f.category}
                            </div>
                          </td>
                          <td className="py-2.5 px-4">
                            <div className="flex flex-wrap gap-1">
                              {(f.scanners?.length ? f.scanners : [f.scanner]).map((sc) => (
                                <span
                                  key={sc}
                                  className="font-mono text-[11px] px-1.5 py-0.5 bg-slate-100 text-slate-700 rounded border border-slate-200"
                                >
                                  {sc}
                                </span>
                              ))}
                            </div>
                          </td>
                          <td className="py-2.5 px-4 font-mono text-[11px] text-slate-600 truncate max-w-[260px]">
                            {f.location}
                          </td>
                          <td className="py-2.5 px-3 text-slate-400">
                            <ChevronRight className="w-4 h-4" />
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </main>
        )}
      </div>

      {/* Click-to-open Finding Detail Drawer */}
      <FindingDrawer finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
      {pendingDelete && (
        <div
          className="fixed inset-0 z-[60] flex items-center justify-center bg-slate-900/25 p-4"
          onClick={() => { if (!deleting) setPendingDelete(null); }}
        >
          <div
            data-delete-dialog
            role="alertdialog"
            aria-modal="true"
            aria-labelledby="delete-scan-title"
            aria-describedby="delete-scan-description"
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md bg-white rounded-xl border border-slate-200 shadow-xl p-6"
          >
            <h2 id="delete-scan-title" className="text-base font-semibold text-slate-900">Delete scan?</h2>
            <p className="mt-3 text-sm font-medium text-slate-800 break-all">{formatTargetLabel(pendingDelete.target)}</p>
            <p id="delete-scan-description" className="mt-1.5 text-sm text-slate-600 leading-relaxed">
              This permanently removes the scan, its findings, and its report. This can't be undone.
            </p>
            {deleteError && <p role="alert" className="mt-3 text-sm text-red-700">{deleteError}</p>}
            <div className="mt-6 flex justify-end gap-2">
              <button type="button" autoFocus disabled={deleting} onClick={() => setPendingDelete(null)}
                className="px-3.5 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg disabled:opacity-50">
                Cancel
              </button>
              <button type="button" disabled={deleting} onClick={handleDelete}
                className="px-3.5 py-2 text-sm font-medium text-white bg-red-600 hover:bg-red-700 rounded-lg disabled:opacity-50">
                {deleting ? "Deleting..." : "Delete scan"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
