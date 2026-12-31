import React from "react";
import { X, ShieldAlert, Wrench, FileCode, Layers } from "lucide-react";
import { Finding, Severity } from "../types";

interface Props {
  finding: Finding | null;
  onClose: () => void;
}

const SEV_BADGE: Record<Severity, string> = {
  CRITICAL: "bg-red-50 text-red-700 border-red-200",
  HIGH: "bg-orange-50 text-orange-700 border-orange-200",
  MEDIUM: "bg-amber-50 text-amber-700 border-amber-200",
  LOW: "bg-blue-50 text-blue-700 border-blue-200",
  INFO: "bg-slate-100 text-slate-600 border-slate-200",
};

export const FindingDrawer: React.FC<Props> = ({ finding, onClose }) => {
  if (!finding) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-slate-900/25 backdrop-blur-[1px]">
      <div className="w-full max-w-xl bg-white h-full border-l border-slate-200 shadow-2xl flex flex-col">
        <div className="flex items-start justify-between px-6 py-5 border-b border-slate-200">
          <div className="space-y-1.5 pr-4">
            <div className="flex items-center gap-2 flex-wrap">
              <span
                className={`inline-flex items-center px-2.5 py-0.5 text-xs font-semibold rounded-full border ${SEV_BADGE[finding.severity]}`}
              >
                {finding.severity}
              </span>
              <span className="font-mono text-xs text-slate-500">{finding.rule_id}</span>
              {finding.layer && (
                <span className="text-[11px] font-medium text-slate-600 bg-slate-100 border border-slate-200 px-2 py-0.5 rounded-full capitalize">
                  {finding.layer === "dockerfile" ? "Dockerfile" : finding.layer}
                </span>
              )}
              {finding.cve_or_cwe && finding.cve_or_cwe !== finding.rule_id && (
                <span className="font-mono text-xs text-teal-700 bg-teal-50 px-2 py-0.5 rounded">
                  {finding.cve_or_cwe}
                </span>
              )}
            </div>
            <h3 className="text-base font-semibold text-slate-900 leading-snug">
              {finding.title}
            </h3>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-md text-slate-400 hover:text-slate-700 hover:bg-slate-100 transition-colors"
            aria-label="Close finding details"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-6">
          <div className="grid grid-cols-2 gap-4 text-sm">
            <div>
              <div className="text-xs font-medium uppercase tracking-wider text-slate-400 mb-1 flex items-center gap-1.5">
                <Layers className="w-3.5 h-3.5" /> Scanners
              </div>
              <div className="flex flex-wrap gap-1.5">
                {(finding.scanners?.length ? finding.scanners : [finding.scanner]).map((sc) => (
                  <span
                    key={sc}
                    className="font-mono text-xs px-2 py-0.5 bg-slate-100 text-slate-700 rounded border border-slate-200"
                  >
                    {sc}
                  </span>
                ))}
              </div>
            </div>
            <div>
              <div className="text-xs font-medium uppercase tracking-wider text-slate-400 mb-1 flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5" /> Category
              </div>
              <div className="text-slate-800 font-medium">{finding.category}</div>
            </div>
          </div>

          <div>
            <div className="text-xs font-medium uppercase tracking-wider text-slate-400 mb-1.5 flex items-center gap-1.5">
              <FileCode className="w-3.5 h-3.5" /> Location
            </div>
            <div className="font-mono text-xs bg-slate-50 border border-slate-200 rounded-md px-3 py-2 text-slate-800 break-all">
              {finding.location}
            </div>
          </div>

          <div>
            <div className="text-xs font-medium uppercase tracking-wider text-slate-400 mb-1.5">
              Description
            </div>
            <p className="text-sm text-slate-700 leading-relaxed">{finding.description}</p>
          </div>

          {finding.evidence && (
            <div>
              <div className="text-xs font-medium uppercase tracking-wider text-slate-400 mb-1.5">
                Evidence
              </div>
              <pre className="font-mono text-xs bg-slate-50 text-slate-800 border border-slate-200 rounded-md p-3 overflow-x-auto whitespace-pre-wrap">
                {finding.evidence}
              </pre>
            </div>
          )}

          <div>
            <div className="text-xs font-medium uppercase tracking-wider text-teal-700 mb-1.5 flex items-center gap-1.5">
              <Wrench className="w-3.5 h-3.5" /> Remediation Guidance
            </div>
            <div className="text-sm text-slate-800 bg-teal-50/70 border border-teal-200/80 rounded-lg p-3.5 leading-relaxed">
              {finding.remediation || "Review scanner rule guidance and apply least-privilege or patched version."}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
