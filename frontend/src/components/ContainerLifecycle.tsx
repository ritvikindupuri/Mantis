import React from "react";
import { Box, CheckCircle2, FileText, Lightbulb, Loader2, ShieldOff, Terminal } from "lucide-react";
import { ScanEvent } from "../types";

export type LifecycleItem = {
  kind: "lifecycle";
  key: string;
  start: ScanEvent;
  end?: ScanEvent;
};

function text(v: unknown): string {
  return typeof v === "string" ? v : "";
}

export function LifecycleStep({ item, number, running }: { item: LifecycleItem; number: number; running: boolean }) {
  const { start, end } = item;
  const meta = start.metadata || {};
  const raw = end?.metadata?.commands ?? meta.commands ?? [];
  const commands = Array.isArray(raw) ? raw.filter((c): c is string => typeof c === "string") : [];
  const status = end ? text(end.metadata?.status) || "completed" : running ? "running" : "incomplete";
  const duration = end?.metadata?.duration_s;
  const exit = end?.metadata?.exit_code;
  const skipped = meta.action === "container_skipped";
  const d = new Date(start.timestamp);

  return (
    <article data-command-step data-lifecycle={text(meta.action)}
      className={"px-5 py-4 " + (running ? "mantis-step-enter" : "")}>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <span className="inline-flex items-center justify-center w-5 h-5 rounded-full border border-indigo-200 bg-indigo-50 text-[11px] font-semibold text-indigo-700 shrink-0">
            {number}
          </span>
          {skipped ? <ShieldOff className="w-4 h-4 text-amber-600 shrink-0" /> : <Box className="w-4 h-4 text-indigo-600 shrink-0" />}
          <h3 className="text-sm font-semibold text-slate-900 break-words">{start.title}</h3>
        </div>
        <div className="flex items-center gap-3 text-[11px] text-slate-500">
          <span className={"inline-flex items-center gap-1 font-medium " + (
            status === "failed" ? "text-red-700" :
            status === "completed" ? "text-emerald-700" :
            status === "skipped" ? "text-amber-700" : "text-indigo-700"
          )}>
            {status === "running" && <Loader2 className="w-3 h-3 animate-spin motion-reduce:animate-none" />}
            {status === "completed" && <CheckCircle2 className="w-3 h-3" />}
            {status.charAt(0).toUpperCase() + status.slice(1)}
            {typeof exit === "number" ? " · Exit " + exit : ""}
            {typeof duration === "number" ? " · " + duration + "s" : ""}
          </span>
          <span className="font-mono text-[10px]">
            {Number.isNaN(d.getTime()) ? start.timestamp.slice(11, 19) : d.toLocaleTimeString([], { hour12: false })}
          </span>
        </div>
      </div>
      <div className="sm:ml-[30px] space-y-2.5">
        <div className="grid grid-cols-1 sm:grid-cols-[96px_minmax(0,1fr)] gap-1 sm:gap-3">
          <div className="pt-1.5 flex items-center gap-1.5 text-[11px] font-semibold text-slate-500">
            <Lightbulb className="w-3.5 h-3.5" /> Reasoning
          </div>
          <p className="text-[13px] leading-relaxed text-slate-800 pt-0.5 break-words">{start.detail}</p>
        </div>
        {commands.length > 0 && (
          <div className="grid grid-cols-1 sm:grid-cols-[96px_minmax(0,1fr)] gap-1 sm:gap-3">
            <div className="pt-1.5 text-[11px] font-semibold text-slate-500">
              <div className="flex items-center gap-1.5"><Terminal className="w-3.5 h-3.5" />{commands.length > 1 ? "Commands" : "Command"}</div>
              {meta.equivalent === true && <div className="mt-1 text-[10px] font-normal text-slate-500">CLI equivalent</div>}
            </div>
            <div className="min-w-0 bg-slate-50 border border-slate-200 rounded-lg px-3 py-1.5 space-y-1.5">
              {commands.map((command, i) => (
                <pre key={i} className="font-mono text-xs leading-relaxed text-teal-900 whitespace-pre-wrap break-words">
                  <span aria-hidden="true" className="text-slate-400 select-none">$ </span>{command}
                </pre>
              ))}
            </div>
          </div>
        )}
        <div className="grid grid-cols-1 sm:grid-cols-[96px_minmax(0,1fr)] gap-1 sm:gap-3">
          <div className="pt-1.5 flex items-center gap-1.5 text-[11px] font-semibold text-slate-500">
            <FileText className="w-3.5 h-3.5" /> Output
          </div>
          {end ? (
            <pre className={"rounded-lg border px-3 py-2.5 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap break-words " +
              (status === "failed" ? "border-red-200 bg-red-50 text-red-800" : "border-slate-200 bg-white text-slate-700")}>
              {end.detail}
            </pre>
          ) : (
            <div className="text-xs text-slate-500 py-1">{running ? "Waiting for output..." : "No output recorded."}</div>
          )}
        </div>
      </div>
    </article>
  );
}

type Mount = { source?: string; target?: string; read_only?: boolean };

export function ContainerFrame({ creation, teardown, scanRunning, children }: {
  creation: LifecycleItem;
  teardown?: LifecycleItem;
  scanRunning: boolean;
  children: React.ReactNode;
}) {
  const [stoppedTransition, setStoppedTransition] = React.useState(false);
  const meta = creation.end?.metadata || creation.start.metadata || {};
  const name = text(meta.container_name) || text(creation.start.metadata?.container_name);
  const id = text(meta.container_id);
  const image = text(creation.start.metadata?.image);
  const mounts = Array.isArray(creation.start.metadata?.mounts)
    ? creation.start.metadata.mounts as Mount[] : [];
  const removed = teardown?.end?.metadata?.removed === true;
  const failed = teardown?.end?.metadata?.status === "failed";

  React.useEffect(() => {
    if (!teardown || !scanRunning) {
      setStoppedTransition(false);
      return;
    }
    setStoppedTransition(true);
    const timer = window.setTimeout(() => setStoppedTransition(false), 450);
    return () => window.clearTimeout(timer);
  }, [teardown?.key, scanRunning, !!teardown]);

  const state = stoppedTransition ? "stopped"
    : removed ? "removed"
    : failed ? "removal failed"
    : teardown ? "removing"
    : scanRunning ? "running" : "ended";
  const mountSummary = mounts.length === 0 ? "no mounts"
    : mounts.every((m) => m.read_only) ? "read-only mount"
    : mounts.map((m) => (m.target || "mount") + (m.read_only ? " read-only" : " read-write")).join(", ");
  const active = state === "running";

  return (
    <div className="p-3 sm:p-4 bg-white">
      <section
        aria-label={"Container " + name}
        data-container-frame
        data-state={state}
        className={
          "overflow-clip rounded-xl border transition-colors duration-300 " +
          (active ? "border-indigo-300 bg-indigo-50/40 " : "border-slate-300 bg-slate-50/70 ") +
          (scanRunning ? "mantis-container-open " : "") +
          (removed && scanRunning ? "mantis-container-close" : "")
        }
      >
        <div className={
          "sticky top-0 z-10 px-4 py-2.5 border-b flex flex-wrap items-center justify-between gap-2 " +
          (active ? "border-indigo-200 bg-indigo-50" : "border-slate-200 bg-slate-100")
        }>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 min-w-0 text-xs">
            <Box className={"w-4 h-4 shrink-0 " + (active ? "text-indigo-600" : "text-slate-500")} />
            <span className="font-semibold text-slate-800 break-all">Container <span className="font-mono">{name}</span></span>
            {id && <span className="font-mono text-[11px] text-slate-500">{id}</span>}
            <span className="text-slate-400">·</span>
            <span className="font-mono text-[11px] text-slate-600 break-all">{image}</span>
            <span className="text-slate-400">·</span>
            <span className="text-[11px] text-slate-600">{mountSummary}</span>
          </div>
          <span role="status" className={
            "inline-flex items-center gap-1.5 text-[11px] font-medium " +
            (active ? "text-indigo-700" : failed ? "text-red-700" : "text-slate-600")
          }>
            {active ? (
              <span className="relative flex w-2 h-2">
                <span className="absolute inline-flex h-full w-full rounded-full bg-indigo-400 opacity-60 animate-ping motion-reduce:animate-none" />
                <span className="relative inline-flex w-2 h-2 rounded-full bg-indigo-600" />
              </span>
            ) : removed ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" /> : null}
            {state === "running" ? "Running" : state === "removed" ? "Removed" : state === "stopped" ? "Stopped" :
              state === "removing" ? "Removing" : state === "removal failed" ? "Removal failed" : "Ended"}
          </span>
        </div>
        <div className={"divide-y divide-indigo-100 " + (removed ? "bg-slate-50/60" : "")}>
          {children}
        </div>
        {removed && (
          <div className="px-4 py-2 border-t border-slate-200 bg-slate-100/80 flex items-center gap-1.5 text-[11px] text-slate-600">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
            Container removed. Recorded scanner steps are preserved.
          </div>
        )}
      </section>
    </div>
  );
}
