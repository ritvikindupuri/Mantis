import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity, AlertTriangle, Box, CheckCircle2, ChevronDown, ChevronRight,
  Cpu, FileText, Lightbulb, Loader2, Search, ShieldCheck, Terminal,
} from "lucide-react";
import { ScanEvent, ScanRecord } from "../types";
import { ContainerFrame, LifecycleItem, LifecycleStep } from "./ContainerLifecycle";

const NAMES: Record<string, string> = {
  trivy: "Trivy",
  grype: "Grype",
  gitleaks: "Gitleaks",
  semgrep: "Semgrep",
  hadolint: "Hadolint",
  dockle: "Dockle",
  "owasp-zap": "OWASP ZAP",
};

// Saved scans created before per-step reasoning was recorded.
const LEGACY_PURPOSES: Record<string, string> = {
  trivy: "Check the repository's dependencies for known vulnerabilities and its configuration files for misconfigurations.",
  grype: "Independently check the repository's packages for known vulnerabilities and compare the results with Trivy.",
  gitleaks: "Check the repository for exposed credentials and other secrets.",
  semgrep: "Analyze the source code for insecure coding patterns.",
  hadolint: "Review the Dockerfile for insecure or nonstandard container build practices.",
  dockle: "Audit the built container image against CIS container security benchmarks.",
  "owasp-zap": "The web application is authorized for scanning. Run an OWASP ZAP baseline scan to check for web security issues.",
};

type CommandStep = {
  kind: "command";
  key: string;
  scanner: string;
  reason?: ScanEvent;
  start?: ScanEvent;
  outputs: ScanEvent[];
  complete?: ScanEvent;
  results: ScanEvent[];
};
type EventGroup = { kind: "group"; key: string; events: ScanEvent[] };
type Item = CommandStep | EventGroup | LifecycleItem;

function scannerOf(e: ScanEvent): string {
  return typeof e.metadata?.scanner === "string" ? e.metadata.scanner : "";
}

function friendly(text: string): string {
  return (text || "")
    .replace(/Phase 3: Ephemeral Container Execution/gi, "Phase 3: Preparing Scanners")
    .replace(/Ephemeral container started/gi, "Scanner container started")
    .replace(/Ephemeral container destroyed/gi, "Scanner container removed");
}

function time(e: ScanEvent): string {
  const d = new Date(e.timestamp);
  return Number.isNaN(d.getTime()) ? e.timestamp.slice(11, 19) : d.toLocaleTimeString([], { hour12: false });
}

function icon(type: string) {
  const c = "w-4 h-4 shrink-0";
  switch (type) {
    case "agent_thought":
    case "agent_plan": return <Cpu className={c + " text-teal-600"} />;
    case "container_lifecycle": return <Box className={c + " text-indigo-600"} />;
    case "auth_decision": return <ShieldCheck className={c + " text-emerald-600"} />;
    case "recon_result": return <Search className={c + " text-sky-600"} />;
    case "scan_summary": return <CheckCircle2 className={c + " text-emerald-600"} />;
    case "error": return <AlertTriangle className={c + " text-red-600"} />;
    default: return <Activity className={c + " text-slate-400"} />;
  }
}

function buildItems(events: ScanEvent[]): Item[] {
  const items: Item[] = [];
  let pending: ScanEvent | undefined;
  let lastCommand: CommandStep | undefined;

  const addEvent = (e: ScanEvent, key: string) => {
    const previous = items[items.length - 1];
    if (previous?.kind === "group") previous.events.push(e);
    else items.push({ kind: "group", key: "group-" + key, events: [e] });
  };

  const lifecycle = new Map<string, LifecycleItem>();
  events.forEach((e, i) => {
    const key = String(e.id ?? i);
    const scanner = scannerOf(e);
    // Result snapshots are rendered in the summary cards, charts, and findings table.
    if (e.event_type === "results_update") return;
    if (e.event_type === "container_lifecycle") {
      const id = typeof e.metadata?.lifecycle_id === "string" ? e.metadata.lifecycle_id : "";
      if (id && e.metadata?.lifecycle_phase === "end") {
        const existing = lifecycle.get(id);
        if (existing) {
          existing.end = e;
          return;
        }
      }
      const item: LifecycleItem = {
        kind: "lifecycle", key: "life-" + (id || key),
        start: id ? e : { ...e, title: friendly(e.title) },
      };
      if (!id) {
        // Older scans recorded a single event for each container operation.
        item.end = { ...e, metadata: { ...e.metadata, status: "completed" } };
      } else {
        lifecycle.set(id, item);
      }
      items.push(item);
      return;
    }
    if (e.metadata?.stage === "before_command") {
      if (pending) addEvent(pending, String(pending.id ?? i));
      pending = e;
      return;
    }
    if (e.event_type === "command_start") {
      const step: CommandStep = {
        kind: "command", key: "cmd-" + key, scanner,
        reason: pending && scannerOf(pending) === scanner ? pending : undefined,
        start: e, outputs: [], results: [],
      };
      if (pending && !step.reason) items.push({
        kind: "group", key: "pending-" + key, events: [pending],
      });
      pending = undefined;
      items.push(step);
      lastCommand = step;
      return;
    }
    if (lastCommand && (!scanner || scanner === lastCommand.scanner)) {
      if (e.event_type === "command_output") {
        lastCommand.outputs.push(e);
        return;
      }
      if (e.event_type === "command_complete") {
        lastCommand.complete = e;
        return;
      }
      if ((e.event_type === "agent_thought" || e.event_type === "error") && scanner) {
        lastCommand.results.push(e);
        return;
      }
    }
    addEvent(e, key);
  });

  if (pending) {
    items.push({
      kind: "command", key: "pending-" + String(pending.id ?? events.length),
      scanner: scannerOf(pending), reason: pending, outputs: [], results: [],
    });
  }
  return items;
}

function EventList({ events }: { events: ScanEvent[] }) {
  return (
    <div className="space-y-3">
      {events.map((e, i) => (
        <div key={e.id ?? i} className="flex items-start gap-2.5">
          <div className="mt-0.5">{icon(e.event_type)}</div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-800">{friendly(e.title)}</span>
              <span className="font-mono text-[10px] text-slate-500 shrink-0">{time(e)}</span>
            </div>
            {e.detail && <p className="text-xs text-slate-600 mt-0.5 leading-relaxed break-words">{friendly(e.detail)}</p>}
          </div>
        </div>
      ))}
    </div>
  );
}

function Group({ group, defaultOpen }: { group: EventGroup; defaultOpen: boolean }) {
  const [override, setOverride] = useState<boolean | null>(null);
  const open = override ?? defaultOpen;
  const meaningful = group.events.filter((e) => e.event_type !== "phase_change");
  const shown = meaningful.length ? meaningful : group.events;
  const hasError = shown.some((e) => e.event_type === "error");
  const summary = shown.find((e) => e.event_type === "scan_summary");

  let title = friendly(shown[0].title);
  if (!summary && shown.length > 1) {
    if (shown.some((e) => e.event_type === "recon_result")) title = "Discovery, authorization & planning";
    else if (shown.every((e) => e.event_type === "container_lifecycle")) {
      title = shown.some((e) => e.metadata?.action === "destroy") ? "Scanner cleanup" : "Scanner preparation";
    }
  }
  if (summary) {
    if (shown.some((e) => e.event_type === "recon_result")) title = "Discovery, reasoning & summary";
    else if (shown.some((e) => e.event_type === "container_lifecycle")) title = "Cleanup & summary";
    else title = "Summary";
  }

  return (
    <div className="px-5 py-3">
      <button
        type="button"
        aria-expanded={open || hasError}
        onClick={() => setOverride(!open)}
        className="w-full flex items-center gap-2 text-left text-xs font-medium text-slate-600 hover:text-slate-900"
      >
        {open || hasError ? <ChevronDown className="w-3.5 h-3.5 shrink-0" /> : <ChevronRight className="w-3.5 h-3.5 shrink-0" />}
        <span className={hasError ? "text-red-700" : ""}>{title}</span>
        <span className="text-slate-400 font-normal">{shown.length} {shown.length === 1 ? "event" : "events"}</span>
      </button>
      {(open || hasError) && <div className="mt-3 pl-5"><EventList events={shown} /></div>}
    </div>
  );
}

function Output({ outputs, complete, running }: { outputs: ScanEvent[]; complete?: ScanEvent; running: boolean }) {
  const [expanded, setExpanded] = useState(false);
  const text = outputs.map((e) => e.detail).join(String.fromCharCode(10));
  const formatted = useMemo(() => {
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed === "object") return JSON.stringify(parsed, null, 2);
    } catch {
      // Scanner previews may be truncated or plain text.
    }
    return text;
  }, [text]);

  if (!text) {
    return (
      <div className="text-xs text-slate-500 py-1">
        {complete ? "No output recorded." : running ? "Waiting for output..." : "No output recorded."}
      </div>
    );
  }

  const lines = formatted.split(String.fromCharCode(10));
  const long = lines.length > 5 || formatted.length > 700;
  let preview = lines.slice(0, 5).join(String.fromCharCode(10));
  if (preview.length > 700) preview = preview.slice(0, 700) + "…";
  const total = outputs.reduce((n, e) => n + (typeof e.metadata?.lines === "number" ? e.metadata.lines : 0), 0);
  const savedLines = text.split(String.fromCharCode(10)).length;
  const truncated = total > savedLines || text.length >= 1500;

  return (
    <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
      <pre className={"px-3 py-2.5 font-mono text-[11.5px] leading-relaxed text-slate-700 whitespace-pre-wrap break-words " + (expanded ? "max-h-80 overflow-y-auto" : "")}>
        {expanded || !long ? formatted : preview}
      </pre>
      {(long || truncated) && (
        <div className="px-3 py-1.5 border-t border-slate-100 flex items-center justify-between gap-3 text-[11px] text-slate-500">
          {long ? (
            <button type="button" aria-expanded={expanded} onClick={() => setExpanded(!expanded)} className="font-medium text-teal-700 hover:text-teal-900">
              {expanded ? "Show less" : "Show more output"}
            </button>
          ) : <span />}
          {truncated && <span>Preview of recorded output{total ? " · " + total.toLocaleString() + " lines total" : ""}</span>}
        </div>
      )}
    </div>
  );
}

function Label({ icon: Icon, children }: { icon: typeof Terminal; children: React.ReactNode }) {
  return (
    <div className="pt-1.5 flex items-center gap-1.5 text-[11px] font-semibold text-slate-500">
      <Icon className="w-3.5 h-3.5" />
      {children}
    </div>
  );
}

export function ScanTimeline({ scan, events }: { scan: ScanRecord; events: ScanEvent[] }) {
  const items = useMemo(() => buildItems(events), [events]);
  const running = scan.status === "running" || scan.status === "queued";
  const steps = items.filter((i) => i.kind === "command" || i.kind === "lifecycle");
  const scroller = useRef<HTMLDivElement>(null);
  const follow = useRef(true);

  useEffect(() => {
    follow.current = true;
    if (scroller.current) scroller.current.scrollTop = 0;
  }, [scan.id]);

  useEffect(() => {
    const el = scroller.current;
    if (!el || !running || !follow.current) return;
    const current = el.querySelectorAll<HTMLElement>("[data-command-step]");
    const last = current[current.length - 1];
    if (last) {
      const top = last.getBoundingClientRect().top - el.getBoundingClientRect().top + el.scrollTop;
      if (top < el.scrollTop || top > el.scrollTop + el.clientHeight - 120) el.scrollTop = top;
    } else {
      el.scrollTop = el.scrollHeight;
    }
  }, [events, running]);

  let number = 0;
  return (
    <section aria-label="Live Commands" className="bg-white border border-slate-200 rounded-xl overflow-hidden">
      <div className="px-5 py-3 bg-slate-100/70 border-b border-slate-200 flex items-center justify-between gap-3">
        <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
          <Terminal className="w-4 h-4 text-teal-700" />
          Live Commands
        </h2>
        <div className="flex items-center gap-3 text-[11px] text-slate-500">
          {running && (
            <span className="inline-flex items-center gap-1.5 text-teal-700 font-medium">
              <span className="w-1.5 h-1.5 rounded-full bg-teal-500 animate-pulse" /> Live
            </span>
          )}
          <span>{steps.length} {steps.length === 1 ? "step" : "steps"}</span>
        </div>
      </div>
      <div
        ref={scroller}
        onScroll={(e) => {
          const el = e.currentTarget;
          follow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 180;
        }}
        className="max-h-[680px] overflow-y-auto divide-y divide-slate-200"
      >
        {items.length === 0 && (
          <div className="px-5 py-10 text-center text-xs text-slate-500">
            {running ? "Waiting for scan activity..." : "No scan activity recorded."}
          </div>
        )}
        {(() => {
          const renderItem = (item: Item): React.ReactNode => {
          if (item.kind === "group") {
            const phaseOnly = item.events.every((e) => e.event_type === "phase_change");
            if (phaseOnly) return null;
            return <Group key={item.key} group={item} defaultOpen={steps.length === 0} />;
          }
          number += 1;
          if (item.kind === "lifecycle") {
            return <LifecycleStep key={item.key} item={item} number={number} running={running} />;
          }
          const exit = item.complete?.metadata?.exit_code;
          const duration = item.complete?.metadata?.duration_s;
          const command = item.start
            ? (typeof item.start.metadata?.command === "string" ? item.start.metadata.command : item.start.detail)
            : "";
          const reason = item.reason?.detail || LEGACY_PURPOSES[item.scanner];
          return (
            <article key={item.key} data-command-step className={"px-5 py-4 " + (running ? "mantis-step-enter" : "")}>
              <div className="mb-3 flex items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <span className="inline-flex items-center justify-center w-5 h-5 rounded-full border border-teal-200 bg-teal-50 text-[11px] font-semibold text-teal-800">
                    {number}
                  </span>
                  <h3 className="text-sm font-semibold text-slate-900">{NAMES[item.scanner] || item.scanner || "Scanner"}</h3>
                  {(() => {
                    const meta = (item.start || item.reason)?.metadata || {};
                    const container = typeof meta.container_name === "string" ? meta.container_name
                      : typeof meta.container_id === "string" ? meta.container_id : "";
                    return container ? (
                      <span className="font-mono text-[11px] text-indigo-700 break-all" title={typeof meta.exec_command === "string" ? meta.exec_command : undefined}>
                        inside {container}
                      </span>
                    ) : null;
                  })()}
                </div>
                <div className="flex items-center gap-3 text-[11px] text-slate-500">
                  {item.complete ? (
                    <span className={exit === 0 ? "text-emerald-700 font-medium" : "text-red-700 font-medium"}>
                      {typeof exit === "number" ? "Exit " + exit : item.complete.title}
                      {typeof duration === "number" ? " · " + duration + "s" : ""}
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1">
                      {running && <Loader2 className="w-3 h-3 animate-spin motion-reduce:animate-none" />}
                      {running ? (item.start ? "Running" : "Starting") : "Incomplete"}
                    </span>
                  )}
                  <span className="font-mono text-[10px]">{time(item.reason || item.start!)}</span>
                </div>
              </div>
              <div className="sm:ml-[30px] space-y-2.5">
                <div className="grid grid-cols-1 sm:grid-cols-[96px_minmax(0,1fr)] gap-1 sm:gap-3">
                  <Label icon={Lightbulb}>{item.reason || !reason ? "Reasoning" : "Purpose"}</Label>
                  <p className="text-[13px] leading-relaxed text-slate-800 pt-0.5">
                    {reason || "No reasoning was recorded for this command."}
                  </p>
                </div>
                {item.start && (
                  <>
                    <div className="grid grid-cols-1 sm:grid-cols-[96px_minmax(0,1fr)] gap-1 sm:gap-3">
                      <Label icon={Terminal}>Command</Label>
                      <pre className="bg-slate-50 border border-slate-200 rounded-lg px-3 py-1.5 font-mono text-xs leading-relaxed text-teal-900 whitespace-pre-wrap break-words">
                        <span aria-hidden="true" className="text-slate-400 select-none">$ </span>{command}
                      </pre>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-[96px_minmax(0,1fr)] gap-1 sm:gap-3">
                      <Label icon={FileText}>Output</Label>
                      <div className="min-w-0">
                        <Output outputs={item.outputs} complete={item.complete} running={running} />
                      </div>
                    </div>
                  </>
                )}
                {item.results.length > 0 && (
                  <div className="grid grid-cols-1 sm:grid-cols-[96px_minmax(0,1fr)] gap-1 sm:gap-3">
                    <Label icon={CheckCircle2}>Result</Label>
                    <div className="space-y-1 pt-0.5">
                      {item.results.map((e, i) => (
                        <p key={e.id ?? i} className={"text-xs leading-relaxed " + (e.event_type === "error" ? "text-red-700" : "text-slate-600")}>
                          {e.detail || e.title}
                        </p>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </article>
          );
        };

          const nodes: React.ReactNode[] = [];
          let frame: { creation: LifecycleItem; children: React.ReactNode[]; teardown?: LifecycleItem } | null = null;
          const closeFrame = () => {
            if (!frame) return;
            nodes.push(
              <ContainerFrame key={"frame-" + frame.creation.key} creation={frame.creation}
                teardown={frame.teardown} scanRunning={running}>
                {frame.children}
              </ContainerFrame>
            );
            frame = null;
          };

          for (const item of items) {
            if (item.kind === "lifecycle" && item.start.metadata?.action === "destroy" && frame) {
              frame.teardown = item;
              closeFrame();
              nodes.push(renderItem(item));
              continue;
            }
            if (frame) {
              if (item.kind === "group" && item.events.every((e) => e.event_type === "phase_change")) continue;
              frame.children.push(renderItem(item));
            } else {
              nodes.push(renderItem(item));
            }
            if (item.kind === "lifecycle" && item.start.metadata?.action === "start" &&
                item.end?.metadata?.status === "completed") {
              frame = { creation: item, children: [] };
            }
          }
          closeFrame();
          return nodes;
        })()}
        {items.length > 0 && steps.length === 0 && (
          <div className="px-5 py-3 bg-slate-50 text-xs text-slate-500">
            {scan.authorization && !scan.authorization.allowed_active
              ? "Passive recon only. No scanner commands were run."
              : running ? "Waiting for scanner commands..." : "No scanner commands were run."}
          </div>
        )}
      </div>
    </section>
  );
}
