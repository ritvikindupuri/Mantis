import React, { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Finding, Severity } from "../types";
import { SEVERITIES } from "../liveResults";

export const severityColors: Record<Severity, string> = {
  CRITICAL: "#DC2626",
  HIGH: "#EA580C",
  MEDIUM: "#D97706",
  LOW: "#2563EB",
  INFO: "#64748B",
};

export function useReducedMotion(): boolean {
  const [reduced, setReduced] = useState(() =>
    typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
  useEffect(() => {
    const media = window.matchMedia("(prefers-reduced-motion: reduce)");
    const update = () => setReduced(media.matches);
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  return reduced;
}

export function AnimatedNumber({ value, animate }: { value: number; animate: boolean }) {
  const [display, setDisplay] = useState(value);
  const current = useRef(value);
  const initialized = useRef(false);

  useEffect(() => {
    if (!initialized.current) {
      initialized.current = true;
    }
    if (!animate) {
      current.current = value;
      setDisplay(value);
      return;
    }
    const from = current.current;
    if (from === value) return;
    const start = performance.now();
    const duration = 650;
    let frame = 0;
    const tick = (now: number) => {
      const p = Math.max(0, Math.min(1, (now - start) / duration));
      const eased = 1 - Math.pow(1 - p, 3);
      const next = p === 1 ? value : Math.round(from + (value - from) * eased);
      current.current = next;
      setDisplay(next);
      if (p < 1) frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [value, animate]);

  return <span className="tabular-nums">{animate ? display : value}</span>;
}

// Stable delayed data, used for charts and the findings table.
export function useStagedData<T>(value: T, delay: number, animate: boolean, id: string | undefined): T {
  const [held, setHeld] = useState({ value, id });
  useEffect(() => {
    if (!animate || held.id !== id) {
      setHeld({ value, id });
      return;
    }
    const timer = window.setTimeout(() => setHeld({ value, id }), delay);
    return () => window.clearTimeout(timer);
    // held is intentionally omitted to avoid resetting the timer after updating.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value, delay, animate, id]);

  if (!animate || held.id !== id) return value;
  return held.value;
}

export type ScannerDatum = {
  name: string;
  count: number;
  breakdown?: Record<Severity, number>;
};
export type SeverityDatum = { name: Severity; count: number; fill: string };

export function buildScannerData(findings: Finding[]): ScannerDatum[] {
  const counts = new Map<string, ScannerDatum>();
  for (const f of findings) {
    const scanners = f.scanners?.length ? f.scanners : [f.scanner || "other"];
    for (const scanner of scanners) {
      let entry = counts.get(scanner);
      if (!entry) {
        entry = { name: scanner, count: 0, breakdown: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 } };
        counts.set(scanner, entry);
      }
      entry.count += 1;
      entry.breakdown![f.severity] += 1;
    }
  }
  return Array.from(counts.values()).sort((a, b) => b.count - a.count);
}

function percentage(count: number, total: number): string {
  if (total === 0) return "0%";
  const p = (count / total) * 100;
  return (Number.isInteger(p) ? p.toFixed(0) : p.toFixed(1)) + "%";
}

export function ChartTooltip({ active, payload, coordinate, total, kind, anchor }: {
  active?: boolean;
  payload?: ReadonlyArray<{ payload?: SeverityDatum | ScannerDatum }>;
  coordinate?: { x?: number; y?: number };
  total: number;
  kind: "severity" | "scanner";
  anchor: React.RefObject<HTMLDivElement>;
}) {
  const [point, setPoint] = useState<{ x: number; y: number } | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ width: 240, height: 220 });

  useEffect(() => {
    const el = anchor.current;
    if (!el) return;
    const move = (e: MouseEvent) => setPoint({ x: e.clientX, y: e.clientY });
    el.addEventListener("mousemove", move);
    return () => el.removeEventListener("mousemove", move);
  }, [anchor]);

  useEffect(() => {
    if (ref.current) {
      const r = ref.current.getBoundingClientRect();
      if (r.width !== size.width || r.height !== size.height) setSize({ width: r.width, height: r.height });
    }
  });

  const data = payload?.[0]?.payload;
  if (!active || !data) return null;

  let x = point?.x;
  let y = point?.y;
  if (x === undefined || y === undefined) {
    const r = anchor.current?.getBoundingClientRect();
    if (!r) return null;
    x = r.left + (coordinate?.x ?? 0);
    y = r.top + (coordinate?.y ?? 0);
  }
  let left = x + 14;
  let top = y + 14;
  if (left + size.width > window.innerWidth - 8) left = Math.max(8, x - size.width - 14);
  if (top + size.height > window.innerHeight - 8) top = Math.max(8, y - size.height - 14);

  const color = kind === "severity" ? severityColors[data.name as Severity] : "#0F766E";
  const breakdown = (data as ScannerDatum).breakdown;

  return createPortal(
    <div
      ref={ref}
      role="tooltip"
      className="pointer-events-none fixed z-[80] min-w-[210px] rounded-lg border border-slate-200 bg-white px-3.5 py-3 text-xs text-slate-700 shadow-lg"
      style={{ left, top }}
    >
      <div className="flex items-center gap-2 font-semibold text-slate-900">
        <span className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: color }} />
        <span className={kind === "scanner" ? "font-mono" : ""}>{data.name}</span>
      </div>
      <div className="mt-1.5 flex items-baseline gap-1.5 whitespace-nowrap">
        <span className="text-lg font-semibold text-slate-900 tabular-nums">{data.count}</span>
        <span>{data.count === 1 ? "finding" : "findings"}</span>
        <span className="text-slate-300">·</span>
        <span className="font-medium tabular-nums">{percentage(data.count, total)}</span>
      </div>
      <div className="mt-0.5 text-[11px] text-slate-500">
        of {total} unique {total === 1 ? "finding" : "findings"}
      </div>
      {kind === "scanner" && breakdown && (
        <div className="mt-2.5 pt-2 border-t border-slate-100 space-y-1">
          {SEVERITIES.map((sev) => (
            <div key={sev} className="flex items-center justify-between gap-5">
              <span className="flex items-center gap-1.5 text-slate-600">
                <span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: severityColors[sev] }} />
                {sev.charAt(0) + sev.slice(1).toLowerCase()}
              </span>
              <span className="font-medium text-slate-800 tabular-nums">{breakdown[sev]}</span>
            </div>
          ))}
        </div>
      )}
    </div>,
    document.body
  );
}
