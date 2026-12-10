import React, { useEffect, useState } from "react";
import { Bell, Globe, Shield, ShieldCheck, Wifi, WifiOff } from "lucide-react";
import { AssistantPanel } from "./components/AssistantPanel";
import { CitizenPortal } from "./components/CitizenPortal";
import { GovSocDashboard } from "./components/GovSocDashboard";
import { apiRequest, AuthSession, getWebSocketUrl } from "./lib/api";
import { UI_COPY, UI_LANGUAGE_OPTIONS, UiLang } from "./lib/i18n";

export function App() {
  const [mode, setMode] = useState<"citizen" | "gov_soc">("citizen");
  const [lang, setLang] = useState<UiLang>("en");
  const [citizenSession, setCitizenSession] = useState<AuthSession | null>(null);
  const [staffSession, setStaffSession] = useState<AuthSession | null>(null);
  const [pulse, setPulse] = useState<any>(null);
  const [liveAlerts, setLiveAlerts] = useState<any[]>([]);
  const [apiOnline, setApiOnline] = useState<boolean>(true);
  const [apiErrorBanner, setApiErrorBanner] = useState<string | null>(null);

  const t = UI_COPY[lang];

  useEffect(() => {
    const loadInitial = async () => {
      try {
        const [pulseRes, alertsRes] = await Promise.all([
          apiRequest("/public/threat-pulse"),
          apiRequest<{ alerts: any[] }>("/alerts?limit=5"),
        ]);
        setPulse(pulseRes);
        setLiveAlerts(alertsRes.alerts || []);
        setApiOnline(true);
        setApiErrorBanner(null);
      } catch (err: any) {
        setApiOnline(false);
        setApiErrorBanner(err.message);
      }
    };
    loadInitial();

    let ws: WebSocket | null = null;
    try {
      ws = new WebSocket(getWebSocketUrl());
      ws.onmessage = (evt) => {
        try {
          const alert = JSON.parse(evt.data);
          setLiveAlerts((prev) => [alert, ...prev].slice(0, 6));
        } catch {
          // ignore malformed frames
        }
      };
    } catch {
      // ignore if ws blocked
    }
    return () => ws?.close();
  }, []);

  return (
    <div className="min-h-screen bg-obsidian text-slate-100">
      {/* Top Government-Grade Security Header */}
      <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/40 bg-cyan-500/15 text-cyan-300">
              <Shield className="h-6 w-6" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-base font-bold tracking-tight text-white">SENTINEL-UPI</span>
                <span className="rounded border border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-mono text-emerald-300">
                  Public Cyber-Financial Safety Portal
                </span>
                <span
                  className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-mono border ${
                    apiOnline
                      ? "border-cyan-500/40 bg-cyan-500/10 text-cyan-300"
                      : "border-rose-500/50 bg-rose-500/15 text-rose-300"
                  }`}
                >
                  {apiOnline ? <Wifi className="h-3 w-3" /> : <WifiOff className="h-3 w-3" />}
                  {apiOnline ? "AI Engine Online" : "API Offline"}
                </span>
              </div>
              <p className="text-xs text-slate-400">{t.platformTitle}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-panel px-2.5 py-1.5 text-xs">
              <Globe className="h-3.5 w-3.5 text-cyan-400" />
              <select
                value={lang}
                onChange={(e) => setLang(e.target.value as UiLang)}
                className="bg-transparent text-xs text-slate-200 focus:outline-none"
              >
                {UI_LANGUAGE_OPTIONS.map((opt) => (
                  <option key={opt.code} value={opt.code} className="bg-slate-900">
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="inline-flex rounded-lg border border-slate-800 bg-panel p-0.5">
              <button
                onClick={() => setMode("citizen")}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${
                  mode === "citizen" ? "bg-cyan-600 text-white" : "text-slate-300 hover:text-white"
                }`}
              >
                {t.citizenPortal}
              </button>
              <button
                onClick={() => setMode("gov_soc")}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${
                  mode === "gov_soc" ? "bg-indigo-600 text-white" : "text-slate-300 hover:text-white"
                }`}
              >
                {t.govSoc}
              </button>
            </div>
          </div>
        </div>

        {/* Live Threat Pulse & WebSocket Alert Ticker */}
        <div className="border-t border-slate-800/70 bg-slate-900/70">
          <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2 px-4 py-1.5 text-[11px]">
            <div className="flex items-center gap-2 text-slate-300">
              <Bell className="h-3.5 w-3.5 text-amber-400 animate-pulse" />
              <span className="font-semibold text-amber-300">LIVE ALERT STREAM:</span>
              <span className="truncate max-w-xl">
                {liveAlerts[0]
                  ? `[${liveAlerts[0].severity}] ${liveAlerts[0].title}`
                  : "Real-time scam & UPI threat detection active for all users."}
              </span>
            </div>
            {pulse && (
              <div className="flex items-center gap-3 font-mono text-slate-400">
                <span>TX Screened: <strong className="text-white">{pulse.transactions_screened}</strong></span>
                <span>Messages Checked: <strong className="text-cyan-300">{pulse.messages_screened}</strong></span>
                <span>Verified Advisories: <strong className="text-rose-300">{pulse.verified_scam_advisories}</strong></span>
              </div>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-6 space-y-5">
        {apiErrorBanner && (
          <div className="rounded-xl border border-rose-500/50 bg-rose-950/40 px-4 py-3 text-xs text-rose-200">
            <strong>Connection Warning:</strong> {apiErrorBanner}
          </div>
        )}

        {mode === "citizen" && (
          <section className="rounded-2xl border border-slate-800 bg-gradient-to-r from-slate-900 via-panel to-slate-900 p-5">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="max-w-2xl">
                <h1 className="text-xl font-bold text-white sm:text-2xl">
                  Real-Time UPI Fraud, Scam Message & Phishing Protection
                </h1>
                <p className="mt-1.5 text-xs sm:text-sm text-slate-300">
                  Instantly verify suspicious SMS/WhatsApp/Telegram messages in 17+ languages, inspect phishing URLs & QR codes,
                  check UPI IDs, and report financial cybercrime — free for all citizens without mandatory login.
                </p>
              </div>
              <div className="flex flex-wrap gap-2 text-[11px]">
                <span className="rounded-lg border border-cyan-500/30 bg-cyan-950/30 px-3 py-1.5 text-cyan-200">
                  India Helpline: <strong className="font-mono">1930</strong>
                </span>
                <span className="rounded-lg border border-indigo-500/30 bg-indigo-950/30 px-3 py-1.5 text-indigo-200">
                  MeitY • I4C • NPCI • RBI • US CISA/FinCEN Aligned
                </span>
              </div>
            </div>
          </section>
        )}

        {mode === "citizen" ? (
          <CitizenPortal
            lang={lang}
            citizenSession={citizenSession}
            onCitizenLogin={setCitizenSession}
            onCitizenLogout={() => setCitizenSession(null)}
          />
        ) : (
          <GovSocDashboard
            staffSession={staffSession}
            onStaffLogin={setStaffSession}
            onStaffLogout={() => setStaffSession(null)}
          />
        )}
      </main>

      <footer className="border-t border-slate-900 py-5 text-center text-[11px] text-slate-500">
        <div className="inline-flex items-center gap-1.5">
          <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
          <span>
            SentinelUPI v1.0 • Unified Public Cyber Safety Web Platform • DPDP Act / RBI / NPCI / US FinCEN Compliance Architecture
          </span>
        </div>
      </footer>

      <AssistantPanel language={lang} />
    </div>
  );
}

export default App;
