import React, { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { FileText, X } from "lucide-react";
import { ScanRecord, Severity } from "../types";
import { severityColors } from "./LiveResults";

const RISK_STYLES: Record<string, string> = {
  CRITICAL: "bg-red-50 text-red-700 border-red-200",
  HIGH: "bg-orange-50 text-orange-700 border-orange-200",
  MEDIUM: "bg-amber-50 text-amber-700 border-amber-200",
  LOW: "bg-emerald-50 text-emerald-700 border-emerald-200",
  INFO: "bg-slate-100 text-slate-600 border-slate-200",
};

function shorten(path: string): string {
  if (/^https?:\/\//i.test(path)) {
    try {
      const url = new URL(path);
      return url.host + (url.pathname === "/" ? "" : url.pathname);
    } catch {
      return path;
    }
  }
  return path.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || path;
}

export function cleanSummaryText(text: string, target: string): string {
  let cleaned = text
    .replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, "$1")
    .split(String.fromCharCode(96)).join("")
    .replace(/\*\*(.*?)\*\*/g, "$1")
    .replace(/^#{1,6}\s+/gm, "");
  if (target && !/^https?:\/\//i.test(target) && /[\\/]/.test(target)) {
    cleaned = cleaned.split(target).join(shorten(target));
  }
  cleaned = cleaned.replace(/https?:\/\/[^\s()<>]+/g, (url) => {
    const match = url.match(/[.,;:!?]+$/);
    const suffix = match?.[0] ?? "";
    return shorten(suffix ? url.slice(0, -suffix.length) : url) + suffix;
  });
  cleaned = cleaned.replace(/(^|[\s(])((?:\/[\w.@+-]+){2,}\/?|[A-Za-z]:\\(?:[^\s\\]+\\)+[^\s\\]*)/g,
    (_, prefix: string, path: string) => {
      const suffix = path.match(/[.,;:!?]+$/)?.[0] ?? "";
      return prefix + shorten(suffix ? path.slice(0, -suffix.length) : path) + suffix;
    });
  return cleaned;
}

export default function ExecutiveSummary({ scan, stack }: { scan: ScanRecord; stack: string[] }) {
  const [open, setOpen] = useState(false);
  const closeRef = useRef<HTMLButtonElement>(null);
  const linkRef = useRef<HTMLButtonElement>(null);
  const pending = scan.status === "running" || scan.status === "queued";
  const structured = scan.summary.structured_summary;
  const risk = scan.summary.risk_rating || "INFO";
  const clean = (text: string) => cleanSummaryText(text, scan.target);
  const details = clean(structured?.details || scan.summary.executive_summary || "");

  useEffect(() => {
    if (!open) return;
    closeRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setOpen(false);
        linkRef.current?.focus();
      } else if (e.key === "Tab") {
        e.preventDefault();
        closeRef.current?.focus();
      }
    };
    document.addEventListener("keydown", onKey, true);
    return () => document.removeEventListener("keydown", onKey, true);
  }, [open]);

  const close = () => {
    setOpen(false);
    linkRef.current?.focus();
  };

  return (
    <section data-executive-summary className="lg:col-span-12 lg:order-first bg-white border border-slate-200 rounded-xl p-5 min-w-0">
      <div className="flex items-center justify-between gap-4 mb-5">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 flex items-center gap-1.5">
          <FileText className="w-3.5 h-3.5" /> Executive Summary
        </h3>
        {!pending && scan.status !== "failed" && details && (
          <button ref={linkRef} type="button" onClick={() => setOpen(true)}
            className="text-xs font-medium text-slate-500 hover:text-teal-700 underline decoration-slate-300 underline-offset-4 hover:decoration-teal-600 transition-colors rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600">
            Read full summary
          </button>
        )}
      </div>

      {pending ? (
        <div data-summary-skeleton aria-busy="true">
          <p className="text-xs text-slate-500 mb-4">Generating summary when scanning completes…</p>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6 motion-safe:animate-pulse" aria-hidden="true">
            <div className="space-y-3">
              <div className="h-5 w-20 rounded-full bg-slate-100" />
              <div className="h-5 w-4/5 rounded bg-slate-100" />
              <div className="h-5 w-3/5 rounded bg-slate-100" />
            </div>
            {[0, 1].map((group) => (
              <div key={group} className="space-y-3 md:border-l md:border-slate-100 md:pl-6">
                {["w-11/12", "w-4/5", "w-3/5"].map((width) => (
                  <div key={width} className="flex items-center gap-2.5">
                    <span className="w-1.5 h-1.5 rounded-full bg-slate-200" />
                    <span className={"h-3 rounded bg-slate-100 " + width} />
                  </div>
                ))}
              </div>
            ))}
          </div>
        </div>
      ) : scan.status === "failed" ? (
        <p className="text-sm text-slate-500">No summary is available because the scan failed.</p>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <div className="min-w-0">
            {(structured || details) ? (
              <>
                <span className={"inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium " + (RISK_STYLES[risk] ?? RISK_STYLES.INFO)}>
                  {risk.charAt(0) + risk.slice(1).toLowerCase()} risk
                </span>
                <p data-summary-verdict className="mt-3 text-lg leading-snug font-semibold tracking-tight text-slate-900 break-words">
                  {structured ? clean(structured.verdict) : clean(details.split(/(?<=[.!?])\s+/)[0]).split(/\s+/).slice(0, 12).join(" ")}
                </p>
              </>
            ) : (
              <p className="text-sm text-slate-500">No summary available.</p>
            )}
          </div>

          {structured && (
            <div className="min-w-0 md:border-l md:border-slate-100 md:pl-6">
              <h4 className="text-xs font-semibold text-slate-500 mb-3">Key points</h4>
              <ul className="space-y-2.5">
                {structured.key_points.map((point, i) => {
                  const severity: Severity = structured.key_point_severities?.[i] ?? "INFO";
                  return (
                    <li key={i} className="flex items-start gap-2.5 text-[13px] leading-5 text-slate-700">
                      <span className="mt-[7px] w-1.5 h-1.5 shrink-0 rounded-full" style={{ backgroundColor: severityColors[severity] ?? severityColors.INFO }} aria-hidden="true" />
                      <span className="break-words min-w-0">{clean(point)}</span>
                    </li>
                  );
                })}
              </ul>
            </div>
          )}

          {structured && structured.top_fixes.length > 0 && (
            <div className="min-w-0 md:border-l md:border-slate-100 md:pl-6">
              <h4 className="text-xs font-semibold text-slate-500 mb-3">Top fixes</h4>
              <ol className="space-y-2.5">
                {structured.top_fixes.map((fix, i) => (
                  <li key={i} className="flex items-start gap-2.5 text-[13px] leading-5 text-slate-700">
                    <span className="w-3 shrink-0 text-xs leading-5 font-medium tabular-nums text-slate-400">{i + 1}</span>
                    <span className="break-words min-w-0">{clean(fix)}</span>
                  </li>
                ))}
              </ol>
            </div>
          )}
        </div>
      )}

      {!pending && scan.summary.container_posture && (
        <div data-container-posture className="mt-4 flex flex-wrap items-center gap-2">
          <div className="text-[11px] font-medium text-slate-400 mr-1">Container posture</div>
          {scan.summary.container_posture.layers.map((layer) => (
            <span key={layer.layer} className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-2 py-0.5 text-[11px] text-slate-700">
              <span className="font-medium">{layer.label}</span>
              <span className="tabular-nums text-slate-500">
                {layer.status === "not_checked" ? "not checked" : layer.total}
              </span>
            </span>
          ))}
        </div>
      )}

      {stack.length > 0 && (
        <div className="mt-5 pt-3 border-t border-slate-100 flex flex-wrap items-center gap-2">
          <div className="text-[11px] font-medium text-slate-400 mr-1">Detected Stack</div>
          {stack.map((st) => (
            <span key={st} className="px-2 py-0.5 text-[11px] font-medium bg-slate-100 text-slate-700 rounded-md">
              {clean(st)}
            </span>
          ))}
        </div>
      )}

      {open && !pending && createPortal(
        <div className="fixed inset-0 z-50 flex justify-end bg-slate-900/25" onClick={close}>
          <div role="dialog" aria-modal="true" aria-label="Full executive summary"
            className="w-full max-w-lg bg-white h-full border-l border-slate-200 shadow-2xl flex flex-col"
            onClick={(e) => e.stopPropagation()}>
            <div className="flex items-center justify-between px-6 py-5 border-b border-slate-100">
              <h3 className="text-base font-semibold text-slate-900">Executive Summary</h3>
              <button ref={closeRef} type="button" onClick={close} aria-label="Close full summary"
                className="p-1.5 rounded-md text-slate-400 hover:text-slate-700 hover:bg-slate-100">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="px-6 py-6 space-y-5 overflow-y-auto">
              {structured && <p className="text-lg leading-snug font-semibold text-slate-900">{clean(structured.verdict)}</p>}
              <p className="text-sm leading-7 text-slate-600 whitespace-pre-line break-words">{details}</p>
            </div>
          </div>
        </div>,
        document.body
      )}
    </section>
  );
}
