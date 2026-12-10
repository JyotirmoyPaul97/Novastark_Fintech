import React from "react";
import { AlertTriangle, CheckCircle2, Info, OctagonAlert, ShieldAlert } from "lucide-react";

interface RiskBannerProps {
  riskLevel: string;
  score: number;
  headline?: string;
  recommendedAction?: string;
  explanation?: string;
  indicators?: string[];
  latencyMs?: number;
  extraMeta?: React.ReactNode;
}

export const RiskResultCard: React.FC<RiskBannerProps> = ({
  riskLevel,
  score,
  headline,
  recommendedAction,
  explanation,
  indicators = [],
  latencyMs,
  extraMeta,
}) => {
  const palette = (() => {
    switch (riskLevel) {
      case "Critical":
        return {
          border: "border-rose-500/60 bg-rose-950/35",
          badge: "bg-rose-500/20 text-rose-300 border-rose-500/50",
          bar: "bg-rose-500",
          Icon: OctagonAlert,
          dot: "🔴",
        };
      case "High Risk":
        return {
          border: "border-orange-500/60 bg-orange-950/30",
          badge: "bg-orange-500/20 text-orange-300 border-orange-500/50",
          bar: "bg-orange-500",
          Icon: ShieldAlert,
          dot: "🟠",
        };
      case "Medium Risk":
        return {
          border: "border-amber-500/50 bg-amber-950/25",
          badge: "bg-amber-500/20 text-amber-300 border-amber-500/50",
          bar: "bg-amber-400",
          Icon: AlertTriangle,
          dot: "🟡",
        };
      default:
        return {
          border: "border-emerald-500/40 bg-emerald-950/20",
          badge: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
          bar: "bg-emerald-400",
          Icon: CheckCircle2,
          dot: "🟢",
        };
    }
  })();

  const Icon = palette.Icon;

  return (
    <div className={`rounded-xl border p-4 shadow-lg ${palette.border}`}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Icon className="h-5 w-5 shrink-0 text-current" />
          <span className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-0.5 text-xs font-semibold ${palette.badge}`}>
            <span>{palette.dot}</span>
            <span>{riskLevel.toUpperCase()}</span>
          </span>
          {latencyMs !== undefined && (
            <span className="text-xs text-slate-400 font-mono">{latencyMs} ms</span>
          )}
        </div>
        <div className="text-right">
          <span className="text-xs uppercase tracking-wider text-slate-400">Fraud Probability</span>
          <div className="text-2xl font-bold font-mono text-white">{score.toFixed(1)}<span className="text-sm text-slate-400">/100</span></div>
        </div>
      </div>

      <div className="mt-3 h-2 w-full overflow-hidden rounded-full bg-slate-900">
        <div className={`h-full transition-all duration-300 ${palette.bar}`} style={{ width: `${Math.min(100, Math.max(2, score))}%` }} />
      </div>

      {headline && <p className="mt-3 text-sm font-medium text-slate-100">{headline}</p>}
      {explanation && <p className="mt-1.5 text-xs text-slate-300 leading-relaxed">{explanation}</p>}

      {indicators.length > 0 && (
        <div className="mt-3">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">Identified Indicators</div>
          <ul className="space-y-1">
            {indicators.map((item, i) => (
              <li key={i} className="flex items-start gap-2 text-xs text-slate-200">
                <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400" />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {extraMeta}

      {recommendedAction && (
        <div className="mt-3 flex items-start gap-2 rounded-lg border border-slate-700/70 bg-slate-900/70 p-2.5 text-xs text-slate-200">
          <Info className="h-4 w-4 shrink-0 text-cyan-400 mt-0.5" />
          <div>
            <span className="font-semibold text-cyan-300">Recommended Action: </span>
            {recommendedAction}
          </div>
        </div>
      )}
    </div>
  );
};
