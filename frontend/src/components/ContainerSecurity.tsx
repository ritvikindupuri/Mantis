import React, { useState } from "react";
import { Box, FileCode, Activity, ChevronRight } from "lucide-react";
import { Finding, ScanRecord, Severity } from "../types";
import { severityColors } from "./LiveResults";

export type LayerId = "dockerfile" | "image" | "runtime";

type Layer = {
  layer: LayerId;
  label: string;
  total: number;
  severity_counts: Record<Severity, number>;
  status: string;
};

const SEVS: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

const STATUS: Record<string, { label: string; cls: string }> = {
  at_risk: { label: "At risk", cls: "bg-red-50 text-red-700 border-red-200" },
  needs_review: { label: "Needs review", cls: "bg-amber-50 text-amber-700 border-amber-200" },
  informational: { label: "Informational", cls: "bg-slate-100 text-slate-600 border-slate-200" },
  clean: { label: "No issues", cls: "bg-emerald-50 text-emerald-700 border-emerald-200" },
  not_checked: { label: "Not checked", cls: "bg-slate-50 text-slate-400 border-slate-200" },
};

const ICONS: Record<LayerId, React.ElementType> = {
  dockerfile: FileCode,
  image: Box,
  runtime: Activity,
};

const DESCRIPTIONS: Record<LayerId, string> = {
  dockerfile: "Build instructions checked by Hadolint and Trivy",
  image: "Packages, secrets, and CIS image benchmarks",
  runtime: "Running container settings checked against CIS Docker Benchmark",
};

function deriveLayers(scan: ScanRecord): Layer[] {
  const posture = scan.summary.container_posture;
  if (posture?.layers?.length) return posture.layers as Layer[];
  return [];
}

export function hasContainerSection(scan: ScanRecord | null): boolean {
  if (!scan) return false;
  if (scan.target_type === "container_image" || scan.target_type === "container_runtime") return true;
  return (scan.findings ?? []).some((f) => !!f.layer) || !!scan.summary.container_posture;
}

export function layersFromFindings(findings: Finding[], targetType: string | null | undefined, scanners: string[]): Layer[] {
  const checked: Record<LayerId, boolean> = {
    dockerfile: scanners.includes("hadolint") || targetType === "container_repo",
    image: targetType === "container_repo" ? scanners.includes("dockle") : scanners.some((s) => ["trivy", "grype", "dockle"].includes(s)),
    runtime: scanners.includes("runtime-check"),
  };
  return (["dockerfile", "image", "runtime"] as LayerId[]).map((layer) => {
    const items = findings.filter((f) => f.layer === layer);
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 } as Record<Severity, number>;
    items.forEach((f) => { counts[f.severity] += 1; });
    let status = "not_checked";
    if (checked[layer]) {
      if (counts.CRITICAL || counts.HIGH) status = "at_risk";
      else if (counts.MEDIUM || counts.LOW) status = "needs_review";
      else if (items.length) status = "informational";
      else status = "clean";
    }
    const label = layer === "dockerfile" ? "Dockerfile" : layer === "image" ? "Image" : "Runtime";
    return { layer, label, total: items.length, severity_counts: counts, status };
  });
}

export default function ContainerSecurity({
  scan,
  findings,
  scanners,
  selected,
  onSelect,
}: {
  scan: ScanRecord;
  findings: Finding[];
  scanners: string[];
  selected: LayerId | null;
  onSelect: (layer: LayerId | null) => void;
}) {
  const [hover, setHover] = useState<LayerId | null>(null);
  const stored = deriveLayers(scan);
  const live = scan.status === "running" || scan.status === "queued" || !stored.length;
  const layers = live ? layersFromFindings(findings, scan.target_type, scanners) : stored;
  const relevant =
    scan.target_type === "container_image" ||
    scan.target_type === "container_runtime" ||
    findings.some((f) => !!f.layer) ||
    !!scan.summary.container_posture;
  if (!relevant) return null;

  return (
    <section data-container-security className="relative">
      <div className="flex items-end justify-between gap-4 mb-3 px-1">
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">Container Security</h3>
        </div>
        {selected && (
          <button type="button" onClick={() => onSelect(null)} className="text-xs font-medium text-teal-700 hover:text-teal-800">
            Show all findings
          </button>
        )}
      </div>

      <div className="relative mx-auto max-w-5xl pt-2 pb-1">
        {/* stacked slabs, back to front */}
        <div className="relative flex flex-col gap-3">
          {layers.map((layer, index) => {
            const Icon = ICONS[layer.layer];
            const status = STATUS[layer.status] ?? STATUS.not_checked;
            const active = selected === layer.layer;
            const disabled = layer.status === "not_checked";
            const inset = index * 18;
            const max = Math.max(1, layer.total);
            return (
              <div key={layer.layer} className="relative" style={{ marginLeft: inset, marginRight: inset }}>
                <button
                  type="button"
                  data-container-layer={layer.layer}
                  disabled={disabled}
                  aria-pressed={active}
                  onClick={() => onSelect(active ? null : layer.layer)}
                  onMouseEnter={() => setHover(layer.layer)}
                  onMouseLeave={() => setHover(null)}
                  onFocus={() => setHover(layer.layer)}
                  onBlur={() => setHover(null)}
                  className={
                    "group relative w-full text-left rounded-2xl border bg-white px-5 py-4 transition-all " +
                    (active
                      ? "border-teal-400 shadow-md ring-2 ring-teal-100 "
                      : "border-slate-200 shadow-sm hover:border-slate-300 hover:shadow-md ") +
                    (disabled ? "opacity-70 cursor-default " : "cursor-pointer ")
                  }
                  style={{ transform: hover === layer.layer && !disabled ? "translateY(-2px)" : undefined }}
                >
                  <div className="flex items-center gap-4">
                    <div className={"flex h-11 w-11 shrink-0 items-center justify-center rounded-xl " + (active ? "bg-teal-50 text-teal-700" : "bg-slate-50 text-slate-600")}>
                      <Icon className="h-5 w-5" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-semibold text-slate-900">{layer.label}</span>
                        <span className={"inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium " + status.cls}>
                          {status.label}
                        </span>
                      </div>
                      <div className="mt-2 flex h-2 w-full overflow-hidden rounded-full bg-slate-100">
                        {SEVS.map((sev) => {
                          const n = layer.severity_counts?.[sev] ?? 0;
                          if (!n) return null;
                          return <span key={sev} style={{ width: (n / max) * 100 + "%", backgroundColor: severityColors[sev] }} />;
                        })}
                      </div>
                    </div>
                    <div className="flex items-baseline gap-1.5 shrink-0">
                      <span className="text-2xl font-semibold tabular-nums text-slate-900">{layer.total}</span>
                      <span className="text-xs text-slate-400">{layer.total === 1 ? "finding" : "findings"}</span>
                    </div>
                    <ChevronRight className={"h-4 w-4 shrink-0 " + (active ? "text-teal-600" : "text-slate-300")} />
                  </div>
                </button>

                {hover === layer.layer && (
                  <div role="tooltip" className="pointer-events-none absolute right-8 -top-3 z-30 -translate-y-full min-w-[220px] rounded-lg border border-slate-200 bg-white px-3.5 py-3 text-xs text-slate-700 shadow-lg">
                    <div className="font-semibold text-slate-900">{layer.label}</div>
                    <div className="mt-0.5 text-[11px] text-slate-500">{DESCRIPTIONS[layer.layer]}</div>
                    <div className="mt-2 space-y-1">
                      {SEVS.map((sev) => (
                        <div key={sev} className="flex items-center justify-between gap-6">
                          <span className="flex items-center gap-1.5">
                            <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: severityColors[sev] }} />
                            {sev.charAt(0) + sev.slice(1).toLowerCase()}
                          </span>
                          <span className="font-medium tabular-nums text-slate-800">{layer.severity_counts?.[sev] ?? 0}</span>
                        </div>
                      ))}
                    </div>
                    {!disabled && <div className="mt-2 border-t border-slate-100 pt-1.5 text-[11px] text-slate-500">Click to filter findings</div>}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}
