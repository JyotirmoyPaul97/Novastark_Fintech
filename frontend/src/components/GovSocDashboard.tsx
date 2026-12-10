import React, { useEffect, useState } from "react";
import {
  Activity,
  Cpu,
  Download,
  FileCheck2,
  GitBranch,
  Lock,
  MapPin,
  Network,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { apiRequest, API_BASE, AuthSession } from "../lib/api";

interface GovSocDashboardProps {
  staffSession: AuthSession | null;
  onStaffLogin: (session: AuthSession) => void;
  onStaffLogout: () => void;
}

type SocTab = "overview" | "network" | "investigations" | "models" | "audit";

const SANDBOX_STAFF_PRESETS = [
  { label: "MeitY / I4C Admin", email: "admin@meity-soc.gov.in", pass: "SentinelGov!2026" },
  { label: "I4C Investigator", email: "investigator@i4c.gov.in", pass: "Investigate!2026" },
  { label: "NPCI / RBI Analyst", email: "analyst@npci-fraud.org.in", pass: "Analyst!2026" },
  { label: "US CISA / FinCEN", email: "liaison@cisa-fincen.gov", pass: "UsLiaison!2026" },
];

export const GovSocDashboard: React.FC<GovSocDashboardProps> = ({
  staffSession,
  onStaffLogin,
  onStaffLogout,
}) => {
  const [email, setEmail] = useState("admin@meity-soc.gov.in");
  const [password, setPassword] = useState("SentinelGov!2026");
  const [mfaCode, setMfaCode] = useState("246810");
  const [authError, setAuthError] = useState<string | null>(null);

  const [tab, setTab] = useState<SocTab>("overview");
  const [overview, setOverview] = useState<any>(null);
  const [network, setNetwork] = useState<any>(null);
  const [reports, setReports] = useState<any[]>([]);
  const [governance, setGovernance] = useState<any>(null);
  const [auditData, setAuditData] = useState<any>(null);
  const [searchQ, setSearchQ] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [busy, setBusy] = useState(false);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const [newEdge, setNewEdge] = useState({
    source_label: "msedcl.desk02@ybl",
    source_type: "upi_id",
    target_label: "sbi-kyc-update.xyz",
    target_type: "url",
    relation_type: "lure_redirect",
    evidence_status: "suspected_correlation",
    confidence: 0.72,
  });

  const loadAllSocData = async (token: string) => {
    setBusy(true);
    try {
      const [ov, net, inv, gov] = await Promise.all([
        apiRequest<any>("/admin/dashboard/overview", {}, token),
        apiRequest<any>("/graph/network", {}, token),
        apiRequest<any>(`/reports/investigations?search=${encodeURIComponent(searchQ)}&status_filter=${encodeURIComponent(statusFilter)}`, {}, token),
        apiRequest<any>("/admin/models/governance", {}, token),
      ]);
      setOverview(ov);
      setNetwork(net);
      setReports(inv.reports || []);
      setGovernance(gov);

      if (staffSession?.user.role === "gov_admin" || staffSession?.user.role === "soc_investigator") {
        const aud = await apiRequest<any>("/admin/audit-logs", {}, token);
        setAuditData(aud);
      }
    } catch (e: any) {
      setAuthError(e.message);
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    if (staffSession) {
      loadAllSocData(staffSession.token);
    }
  }, [staffSession]);

  const handleStaffLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    try {
      const res = await apiRequest<any>("/auth/staff/login", {
        method: "POST",
        body: JSON.stringify({ email, password, mfa_code: mfaCode }),
      });
      onStaffLogin({ token: res.access_token, user: res.user });
    } catch (err: any) {
      setAuthError(err.message);
    }
  };

  const handleSimulateStream = async () => {
    if (!staffSession) return;
    setBusy(true);
    try {
      const res = await apiRequest<any>("/simulate/psp-stream?count=5", { method: "POST" }, staffSession.token);
      setActionMsg(`Simulated ${res.processed} authorized PSP sandbox transactions.`);
      await loadAllSocData(staffSession.token);
    } finally {
      setBusy(false);
    }
  };

  const handleReviewReport = async (reportId: string, verificationStatus: string, investigationStatus: string) => {
    if (!staffSession) return;
    await apiRequest(
      `/reports/${reportId}/review`,
      {
        method: "PATCH",
        body: JSON.stringify({
          verification_status: verificationStatus,
          investigation_status: investigationStatus,
          analyst_notes: `Reviewed in SOC Command by ${staffSession.user.full_name}`,
        }),
      },
      staffSession.token
    );
    setActionMsg(`Updated ${reportId} -> ${verificationStatus}`);
    await loadAllSocData(staffSession.token);
  };

  const handleAddGraphEdge = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!staffSession) return;
    const updated = await apiRequest<any>(
      "/graph/link",
      { method: "POST", body: JSON.stringify(newEdge) },
      staffSession.token
    );
    setNetwork(updated);
    setActionMsg("Added relationship edge and recalculated GNN risk propagation.");
  };

  const handleRetrainVerified = async () => {
    if (!staffSession) return;
    setBusy(true);
    try {
      const res = await apiRequest<any>("/admin/models/retrain-verified", { method: "POST" }, staffSession.token);
      setActionMsg(
        `Retrained models. Consumed ${res.approved_candidates_consumed} analyst-verified candidates; ${res.unverified_quarantined_skipped} unverified reports remained quarantined.`
      );
      await loadAllSocData(staffSession.token);
    } catch (e: any) {
      setActionMsg(e.message);
    } finally {
      setBusy(false);
    }
  };

  const handleExportCsv = async () => {
    if (!staffSession) return;
    const res = await fetch(`${API_BASE}/reports/export`, {
      headers: { Authorization: `Bearer ${staffSession.token}` },
    });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "sentinel_upi_reports.csv";
    a.click();
    URL.revokeObjectURL(url);
  };

  if (!staffSession) {
    return (
      <div className="mx-auto max-w-xl rounded-2xl border border-slate-800 bg-panel p-6 shadow-xl">
        <div className="flex items-center gap-3 mb-4">
          <div className="rounded-xl bg-cyan-500/15 border border-cyan-500/30 p-2.5 text-cyan-300">
            <Lock className="h-6 w-6" />
          </div>
          <div>
            <h2 className="text-lg font-semibold text-white">Government & Bank SOC Command Access</h2>
            <p className="text-xs text-slate-400">
              Restricted to authorized officials (MeitY, I4C, NPCI, RBI, State Cyber Cells, US CISA/FinCEN). MFA required.
            </p>
          </div>
        </div>

        <div className="mb-4">
          <div className="text-[11px] uppercase tracking-wider text-slate-400 mb-1.5">Development Sandbox Test Roles (MFA: 246810)</div>
          <div className="flex flex-wrap gap-1.5">
            {SANDBOX_STAFF_PRESETS.map((p) => (
              <button
                key={p.email}
                type="button"
                onClick={() => {
                  setEmail(p.email);
                  setPassword(p.pass);
                  setMfaCode("246810");
                }}
                className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-cyan-300 hover:border-cyan-500"
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>

        <form onSubmit={handleStaffLogin} className="space-y-3">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Official Agency Email</label>
            <input
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Password</label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">MFA Verification Code</label>
              <input
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono text-white"
              />
            </div>
          </div>
          {authError && <div className="text-xs text-rose-400">{authError}</div>}
          <button
            type="submit"
            className="w-full rounded-lg bg-cyan-600 py-2.5 text-sm font-semibold text-white hover:bg-cyan-500"
          >
            Authenticate with MFA & Open SOC
          </button>
        </form>
      </div>
    );
  }

  // Project lat/lng onto simple dual-region geo SVG (India + US Interagency marker)
  const projectIndiaNode = (lat: number, lng: number, country: string) => {
    if (country === "US") return { x: 45, y: 55 };
    // India bounds approx lat 8..35, lng 68..96
    const x = 110 + ((lng - 68) / 28) * 210;
    const y = 230 - ((lat - 8) / 27) * 195;
    return { x: Math.max(95, Math.min(335, x)), y: Math.max(25, Math.min(240, y)) };
  };

  return (
    <div className="space-y-5">
      {/* Staff Identity Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-panel p-4">
        <div className="flex items-center gap-3">
          <ShieldCheck className="h-5 w-5 text-emerald-400" />
          <div>
            <div className="text-sm font-semibold text-white">{staffSession.user.full_name}</div>
            <div className="text-xs text-slate-400">
              Role: <span className="font-mono text-cyan-300">{staffSession.user.role}</span> • Agency:{" "}
              <span className="text-slate-200">{staffSession.user.agency}</span> • MFA Verified
            </div>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleSimulateStream}
            disabled={busy}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-950/40 px-3 py-1.5 text-xs text-cyan-200 hover:bg-cyan-900/40"
          >
            <Play className="h-3.5 w-3.5" /> Simulate PSP Sandbox Batch
          </button>
          <button
            onClick={() => loadAllSocData(staffSession.token)}
            disabled={busy}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} /> Refresh
          </button>
          <button
            onClick={onStaffLogout}
            className="rounded-lg border border-rose-500/40 px-3 py-1.5 text-xs text-rose-300 hover:bg-rose-950/40"
          >
            Lock SOC
          </button>
        </div>
      </div>

      {actionMsg && (
        <div className="rounded-lg border border-cyan-500/40 bg-cyan-950/30 px-4 py-2 text-xs text-cyan-200">
          {actionMsg}
        </div>
      )}

      {/* SOC Sub-Navigation */}
      <div className="flex flex-wrap gap-2">
        {[
          { id: "overview", label: "National Threat Overview", Icon: Activity },
          { id: "network", label: "Fraud Network Graph (GNN)", Icon: Network },
          { id: "investigations", label: "Investigation Queue", Icon: Search },
          { id: "models", label: "AI Models & Drift Gate", Icon: Cpu },
          { id: "audit", label: "Immutable Audit Chain", Icon: FileCheck2 },
        ].map(({ id, label, Icon }) => (
          <button
            key={id}
            onClick={() => setTab(id as SocTab)}
            className={`inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-medium ${
              tab === id
                ? "border-cyan-400/70 bg-cyan-500/15 text-cyan-200"
                : "border-slate-800 bg-panel text-slate-300 hover:text-white"
            }`}
          >
            <Icon className="h-4 w-4" />
            <span>{label}</span>
          </button>
        ))}
      </div>

      {tab === "overview" && overview && (
        <div className="space-y-5">
          {/* KPI Row */}
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            {[
              { label: "Total Fraud Reports", val: overview.kpis.total_fraud_reports, sub: `${overview.kpis.verified_fraud_reports} verified` },
              { label: "Reported Loss (INR)", val: `₹${Number(overview.kpis.financial_loss_reported_inr).toLocaleString()}`, sub: "Excludes rejected reports" },
              { label: "TX / Msg / URL Screened", val: `${overview.kpis.transactions_analyzed} / ${overview.kpis.messages_analyzed} / ${overview.kpis.urls_analyzed}`, sub: "Live DB telemetry" },
              { label: "TX Ensemble F1 / AUC", val: `${overview.kpis.tx_model_f1 ?? "-"} / ${overview.kpis.tx_model_roc_auc ?? "-"}`, sub: "Held-out synthetic split" },
              { label: "Pending Verification", val: overview.kpis.pending_verification, sub: "Quarantined from ML training" },
            ].map((k) => (
              <div key={k.label} className="rounded-xl border border-slate-800 bg-panel p-4">
                <div className="text-[11px] text-slate-400 uppercase tracking-wider">{k.label}</div>
                <div className="mt-1 text-xl font-bold font-mono text-white">{k.val}</div>
                <div className="mt-1 text-[11px] text-slate-400">{k.sub}</div>
              </div>
            ))}
          </div>

          {/* Geo Heatmap + Time Series */}
          <div className="grid gap-5 lg:grid-cols-2">
            <div className="rounded-xl border border-slate-800 bg-panel p-4">
              <div className="flex items-center justify-between mb-3">
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                  <MapPin className="h-4 w-4 text-rose-400" />
                  <span>Geospatial Fraud Heatmap (India Circles & US Liaison)</span>
                </div>
                <span className="text-[11px] text-slate-400">Size = Incident Density</span>
              </div>
              <div className="grid gap-4 sm:grid-cols-5 items-center">
                <svg viewBox="0 0 360 260" className="sm:col-span-3 w-full rounded-lg border border-slate-800 bg-slate-950">
                  <text x="14" y="20" fill="#64748b" fontSize="9">US Liaison Node</text>
                  <rect x="12" y="28" width="70" height="54" rx="8" fill="#0f172a" stroke="#1e293b" />
                  <text x="120" y="20" fill="#64748b" fontSize="9">India Cyber-Financial Grid</text>
                  <path
                    d="M165,30 L215,35 L255,68 L305,92 L292,135 L252,155 L228,215 L195,240 L170,210 L145,165 L120,125 L138,75 Z"
                    fill="#0f1e36"
                    stroke="#334155"
                    strokeWidth="1.5"
                  />
                  {(overview.incidents_by_state || []).map((st: any) => {
                    const pos = projectIndiaNode(st.lat, st.lng, st.country);
                    const r = Math.min(18, 6 + st.incidents * 3);
                    return (
                      <g key={st.state}>
                        <circle cx={pos.x} cy={pos.y} r={r + 5} fill="rgba(244, 63, 94, 0.18)" />
                        <circle cx={pos.x} cy={pos.y} r={r} fill="rgba(244, 63, 94, 0.78)" stroke="#fda4af" strokeWidth="1" />
                        <text x={pos.x + r + 3} y={pos.y + 3} fill="#cbd5e1" fontSize="8">
                          {st.state} ({st.incidents})
                        </text>
                      </g>
                    );
                  })}
                </svg>
                <div className="sm:col-span-2 space-y-1.5 max-h-56 overflow-y-auto text-xs">
                  {(overview.incidents_by_district || []).map((d: any) => (
                    <div key={d.district} className="flex justify-between rounded bg-slate-900/90 px-2.5 py-1.5 border border-slate-800">
                      <span className="text-slate-200 truncate">{d.district}</span>
                      <span className="font-mono text-rose-300 font-semibold">{d.incidents}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-panel p-4">
              <div className="text-sm font-semibold text-white mb-3">Time-Series Incidents & 3-Day Trend Projection</div>
              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={overview.time_series_and_forecast || []}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="date" tick={{ fill: "#94a3b8", fontSize: 10 }} />
                    <YAxis tick={{ fill: "#94a3b8", fontSize: 10 }} />
                    <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: "12px" }} />
                    <Area type="monotone" dataKey="reports" stroke="#38bdf8" fill="#0284c7" fillOpacity={0.28} name="Reports" />
                    <Area type="monotone" dataKey="high_risk_tx" stroke="#f43f5e" fill="#e11d48" fillOpacity={0.25} name="High-Risk TX" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Categories + Emerging Patterns + Suspicious UPIs */}
          <div className="grid gap-5 lg:grid-cols-3">
            <div className="rounded-xl border border-slate-800 bg-panel p-4">
              <div className="text-sm font-semibold text-white mb-3">Fraud Categories Distribution</div>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={overview.fraud_categories || []} layout="vertical">
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis type="number" tick={{ fill: "#94a3b8", fontSize: 10 }} />
                    <YAxis dataKey="category" type="category" width={115} tick={{ fill: "#cbd5e1", fontSize: 10 }} />
                    <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: "12px" }} />
                    <Bar dataKey="count" fill="#22d3ee" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-panel p-4 space-y-2.5">
              <div className="text-sm font-semibold text-white">Emerging Scam Patterns</div>
              {(overview.emerging_scam_patterns || []).map((pat: any, idx: number) => (
                <div key={idx} className="rounded-lg border border-slate-800 bg-slate-900/80 p-3 text-xs">
                  <div className="font-semibold text-amber-300">{pat.pattern}</div>
                  <div className="mt-1 text-slate-400">{pat.growth_signal}</div>
                  <div className="mt-1.5 flex flex-wrap gap-1">
                    {pat.channels.map((c: string) => (
                      <span key={c} className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-cyan-300">{c}</span>
                    ))}
                  </div>
                </div>
              ))}
            </div>

            <div className="rounded-xl border border-slate-800 bg-panel p-4">
              <div className="text-sm font-semibold text-white mb-2.5">Top Suspicious UPI Identifiers</div>
              <div className="space-y-2 max-h-56 overflow-y-auto text-xs">
                {(overview.suspicious_upi_identifiers || []).map((u: any) => (
                  <div key={u.entity_id} className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/80 p-2.5">
                    <div>
                      <div className="font-mono text-rose-300">{u.upi_label}</div>
                      <div className="text-[11px] text-slate-400">
                        {u.report_count} reports • {u.verified_malicious ? "Verified Malicious" : "Suspected"}
                      </div>
                    </div>
                    <span className="font-mono font-bold text-white">{u.propagated_risk}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {tab === "network" && network && (
        <div className="grid gap-5 lg:grid-cols-3">
          <div className="lg:col-span-2 rounded-xl border border-slate-800 bg-panel p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-white">Fraud Ring Network Graph & GNN Risk Propagation</h3>
                <p className="text-xs text-slate-400">
                  Solid lines = <span className="text-rose-300 font-semibold">Verified Evidence</span> • Dashed lines ={" "}
                  <span className="text-amber-300 font-semibold">Suspected Correlation</span>
                </p>
              </div>
              <div className="flex gap-2 text-[11px]">
                <span className="rounded bg-slate-900 border border-slate-700 px-2 py-1">
                  Entities: {network.summary.total_entities}
                </span>
                <span className="rounded bg-slate-900 border border-slate-700 px-2 py-1">
                  Rings: {network.summary.active_fraud_clusters}
                </span>
              </div>
            </div>

            <svg viewBox="0 0 640 360" className="w-full rounded-xl border border-slate-800 bg-slate-950">
              {(() => {
                const nodes = network.nodes || [];
                const coords: Record<string, { x: number; y: number }> = {};
                nodes.forEach((n: any, idx: number) => {
                  const angle = (idx / Math.max(1, nodes.length)) * Math.PI * 2;
                  const rx = 210 + (idx % 2 === 0 ? 35 : -35);
                  const ry = 120 + (idx % 3 === 0 ? 20 : -15);
                  coords[n.id] = { x: 320 + Math.cos(angle) * rx, y: 180 + Math.sin(angle) * ry };
                });

                return (
                  <>
                    {(network.edges || []).map((e: any, i: number) => {
                      const s = coords[e.source];
                      const t = coords[e.target];
                      if (!s || !t) return null;
                      const verified = e.evidence_status === "verified_evidence";
                      return (
                        <line
                          key={i}
                          x1={s.x}
                          y1={s.y}
                          x2={t.x}
                          y2={t.y}
                          stroke={verified ? "#f43f5e" : "#f59e0b"}
                          strokeWidth={verified ? 2.2 : 1.5}
                          strokeDasharray={verified ? undefined : "5 4"}
                          opacity={0.8}
                        />
                      );
                    })}
                    {nodes.map((n: any) => {
                      const p = coords[n.id];
                      const color = n.verified_malicious ? "#f43f5e" : "#38bdf8";
                      return (
                        <g key={n.id}>
                          <circle cx={p.x} cy={p.y} r={14} fill="#0f172a" stroke={color} strokeWidth={2.5} />
                          <text x={p.x} y={p.y + 3} textAnchor="middle" fill="#e2e8f0" fontSize="8" fontFamily="monospace">
                            {Math.round(n.propagated_risk)}
                          </text>
                          <text x={p.x} y={p.y + 24} textAnchor="middle" fill="#cbd5e1" fontSize="8.5">
                            {n.label.slice(0, 22)}
                          </text>
                        </g>
                      );
                    })}
                  </>
                );
              })()}
            </svg>
          </div>

          <div className="space-y-4">
            <div className="rounded-xl border border-slate-800 bg-panel p-4">
              <div className="flex items-center gap-2 text-sm font-semibold text-white mb-2.5">
                <GitBranch className="h-4 w-4 text-cyan-400" />
                <span>Detected Fraud Clusters</span>
              </div>
              <div className="space-y-2 text-xs">
                {(network.clusters || []).map((c: any) => (
                  <div key={c.cluster_id} className="rounded-lg border border-slate-800 bg-slate-900/90 p-2.5">
                    <div className="flex justify-between font-semibold">
                      <span className="text-cyan-300 font-mono">{c.cluster_id}</span>
                      <span className="text-rose-300">Max Risk: {c.max_propagated_risk}</span>
                    </div>
                    <div className="mt-1 text-slate-300">Hub: <span className="font-mono">{c.hub_entity}</span></div>
                    <div className="mt-1 text-[11px] text-slate-400">
                      {c.node_count} nodes • {c.verified_evidence_edges} verified / {c.suspected_correlation_edges} suspected edges
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <form onSubmit={handleAddGraphEdge} className="rounded-xl border border-slate-800 bg-panel p-4 space-y-2.5 text-xs">
              <div className="font-semibold text-white">Link Intelligence Entity</div>
              <input
                value={newEdge.source_label}
                onChange={(e) => setNewEdge({ ...newEdge, source_label: e.target.value })}
                placeholder="Source label"
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
              />
              <input
                value={newEdge.target_label}
                onChange={(e) => setNewEdge({ ...newEdge, target_label: e.target.value })}
                placeholder="Target label"
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
              />
              <select
                value={newEdge.evidence_status}
                onChange={(e) => setNewEdge({ ...newEdge, evidence_status: e.target.value })}
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
              >
                <option value="suspected_correlation">Suspected Correlation</option>
                <option value="verified_evidence">Verified Evidence</option>
              </select>
              <button type="submit" className="w-full rounded bg-cyan-600 py-1.5 font-semibold text-white hover:bg-cyan-500">
                Add Edge & Propagate Risk
              </button>
            </form>
          </div>
        </div>
      )}

      {tab === "investigations" && (
        <div className="rounded-xl border border-slate-800 bg-panel p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-2">
              <input
                value={searchQ}
                onChange={(e) => setSearchQ(e.target.value)}
                placeholder="Search report ID, state, district..."
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
              />
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
              >
                <option value="">All Verification Statuses</option>
                <option value="Pending Verification">Pending Verification</option>
                <option value="Under Investigation">Under Investigation</option>
                <option value="Verified Fraud">Verified Fraud</option>
                <option value="Rejected / False Report">Rejected / False Report</option>
              </select>
              <button
                onClick={() => loadAllSocData(staffSession.token)}
                className="rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500"
              >
                Filter
              </button>
            </div>
            <button
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
            >
              <Download className="h-3.5 w-3.5" /> Export CSV
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Report ID</th>
                  <th className="py-2 pr-3">Entity (Authorized View)</th>
                  <th className="py-2 pr-3">Category & Evidence</th>
                  <th className="py-2 pr-3">Location</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {reports.map((r) => (
                  <tr key={r.report_id}>
                    <td className="py-2.5 pr-3 font-mono text-cyan-300">{r.report_id}</td>
                    <td className="py-2.5 pr-3">
                      <div className="font-mono text-white">{r.entity_value_decrypted}</div>
                      <div className="text-[11px] text-slate-400">{r.entity_type} • Corroborations: {r.corroboration_count}</div>
                    </td>
                    <td className="py-2.5 pr-3 max-w-xs">
                      <div className="text-amber-300">{r.fraud_category}</div>
                      <div className="text-[11px] text-slate-300 truncate">{r.evidence_decrypted}</div>
                    </td>
                    <td className="py-2.5 pr-3 text-slate-300">{r.district}, {r.state} ({r.country})</td>
                    <td className="py-2.5 pr-3">
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-200">
                        {r.verification_status}
                      </span>
                    </td>
                    <td className="py-2.5 space-x-1.5 whitespace-nowrap">
                      <button
                        onClick={() => handleReviewReport(r.report_id, "Verified Fraud", "Escalated to I4C/FinCEN")}
                        className="rounded bg-rose-600/80 px-2 py-1 text-[11px] text-white hover:bg-rose-500"
                      >
                        Verify Fraud
                      </button>
                      <button
                        onClick={() => handleReviewReport(r.report_id, "Rejected / False Report", "Closed")}
                        className="rounded bg-slate-700 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-600"
                      >
                        Reject
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === "models" && governance && (
        <div className="space-y-4">
          <div className="rounded-xl border border-amber-500/40 bg-amber-950/20 p-4 text-xs text-amber-200">
            <strong>Model Retraining & Honesty Governance:</strong> {governance.retraining_policy}.{" "}
            {governance.registry?.dataset_provenance}
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <div className="rounded-xl border border-slate-800 bg-panel p-4 space-y-2 text-xs">
              <div className="text-sm font-semibold text-white">Transaction Hybrid Ensemble Metrics</div>
              {Object.entries(governance.registry?.transaction_ensemble?.metrics || {}).map(([k, v]: [string, any]) => (
                <div key={k} className="flex justify-between border-b border-slate-800/70 py-1">
                  <span className="text-slate-400">{k}</span>
                  <span className="font-mono text-cyan-300">{String(v)}</span>
                </div>
              ))}
            </div>

            <div className="rounded-xl border border-slate-800 bg-panel p-4 space-y-2 text-xs">
              <div className="text-sm font-semibold text-white">Multilingual NLP Ensemble Metrics</div>
              {Object.entries(governance.registry?.multilingual_nlp?.metrics || {}).map(([k, v]: [string, any]) => (
                <div key={k} className="flex justify-between border-b border-slate-800/70 py-1">
                  <span className="text-slate-400">{k}</span>
                  <span className="font-mono text-emerald-300">{String(v)}</span>
                </div>
              ))}
            </div>

            <div className="rounded-xl border border-slate-800 bg-panel p-4 space-y-3 text-xs">
              <div className="text-sm font-semibold text-white">Live Drift & Retraining Gate</div>
              <div className="flex justify-between">
                <span className="text-slate-400">Amount Log PSI</span>
                <span className="font-mono text-white">{governance.psi_amount_log}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Drift Status</span>
                <span className="text-emerald-300">{governance.drift_status}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Quarantined Unverified Reports</span>
                <span className="font-mono text-amber-300">{governance.quarantined_unverified_candidates}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Analyst-Approved Ready</span>
                <span className="font-mono text-cyan-300">{governance.analyst_approved_candidates_ready}</span>
              </div>
              <button
                onClick={handleRetrainVerified}
                disabled={busy}
                className="w-full rounded-lg bg-indigo-600 py-2 text-xs font-semibold text-white hover:bg-indigo-500"
              >
                Retrain Using Analyst-Verified Data Only
              </button>
            </div>
          </div>
        </div>
      )}

      {tab === "audit" && (
        <div className="rounded-xl border border-slate-800 bg-panel p-4 space-y-3">
          {!auditData ? (
            <div className="text-xs text-slate-400">Audit logs are restricted to `gov_admin` and `soc_investigator` roles.</div>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-sm font-semibold text-white">Cryptographic Hash-Chained Audit Ledger</div>
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
                    auditData.chain_integrity?.valid
                      ? "border-emerald-500/50 bg-emerald-950/30 text-emerald-300"
                      : "border-rose-500/50 bg-rose-950/30 text-rose-300"
                  }`}
                >
                  <ShieldAlert className="h-3.5 w-3.5" />
                  Chain Integrity: {auditData.chain_integrity?.valid ? "VALID" : "TAMPERED"} ({auditData.chain_integrity?.checked_entries} entries)
                </span>
              </div>
              <div className="overflow-x-auto max-h-96">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3">ID</th>
                      <th className="py-2 pr-3">Timestamp (UTC)</th>
                      <th className="py-2 pr-3">Actor / Role</th>
                      <th className="py-2 pr-3">Action</th>
                      <th className="py-2 pr-3">Target</th>
                      <th className="py-2">Entry Hash</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80 font-mono text-[11px]">
                    {(auditData.logs || []).map((l: any) => (
                      <tr key={l.id}>
                        <td className="py-2 pr-3 text-slate-400">{l.id}</td>
                        <td className="py-2 pr-3 text-slate-300">{l.timestamp_iso}</td>
                        <td className="py-2 pr-3 text-cyan-300">{l.actor_id} ({l.actor_role})</td>
                        <td className="py-2 pr-3 text-amber-300">{l.action}</td>
                        <td className="py-2 pr-3 text-slate-200">{l.target}</td>
                        <td className="py-2 text-emerald-400">{l.entry_hash}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
};
