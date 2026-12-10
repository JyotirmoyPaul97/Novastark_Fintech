import React, { useEffect, useState } from "react";
import {
  AlertOctagon,
  Camera,
  FileWarning,
  Globe,
  Link2,
  Lock,
  MessageSquareWarning,
  PhoneCall,
  QrCode,
  Search,
  Send,
  Shield,
  Smartphone,
  Trash2,
  Zap,
} from "lucide-react";
import { apiRequest, AuthSession } from "../lib/api";
import { UI_COPY, UiLang } from "../lib/i18n";
import { RiskResultCard } from "./RiskBadge";

interface CitizenPortalProps {
  lang: UiLang;
  citizenSession: AuthSession | null;
  onCitizenLogin: (session: AuthSession) => void;
  onCitizenLogout: () => void;
}

type CitizenTab = "message" | "url" | "upi_qr" | "tx_sim" | "screenshot" | "report";

const MESSAGE_PRESETS = [
  {
    label: "Hindi KYC Scam",
    channel: "sms",
    text: "तत्काल चेतावनी: आपका SBI खाता आज बंद हो जाएगा। अभी KYC अपडेट करें http://sbi-kyc-update.xyz वरना खाता ब्लॉक होगा।",
  },
  {
    label: "English Power Cut",
    channel: "whatsapp",
    text: "Dear Customer, your electricity power will be disconnected tonight 9:30 PM because last month bill not updated. Call officer 9811223344 immediately.",
  },
  {
    label: "Chinese Phishing",
    channel: "telegram",
    text: "紧急通知：您的银行账户存在异常，将在2小时内冻结！请立即点击 http://cn-bank-verify.xyz 更新身份认证信息。",
  },
  {
    label: "German Lottery",
    channel: "email",
    text: "Glückwunsch! Sie haben 50.000 Euro gewonnen. Zahlen Sie die Bearbeitungsgebühr sofort per Überweisung unter http://de-konto-check.xyz",
  },
  {
    label: "Legit Bank Alert",
    channel: "sms",
    text: "Your UPI txn of Rs 450.00 to FreshMart Groceries via Google Pay is successful. Never share your OTP or UPI PIN with anyone.",
  },
];

export const CitizenPortal: React.FC<CitizenPortalProps> = ({
  lang,
  citizenSession,
  onCitizenLogin,
  onCitizenLogout,
}) => {
  const t = UI_COPY[lang];
  const [activeTab, setActiveTab] = useState<CitizenTab>("message");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  // Mobile OTP Auth state
  const [phone, setPhone] = useState("9876543210");
  const [otpSent, setOtpSent] = useState(false);
  const [otpCode, setOtpCode] = useState("123456");
  const [smsConsent, setSmsConsent] = useState(true);

  // Message Scanner state
  const [msgText, setMsgText] = useState(MESSAGE_PRESETS[0].text);
  const [msgChannel, setMsgChannel] = useState("sms");
  const [msgResult, setMsgResult] = useState<any>(null);

  // URL Scanner state
  const [urlInput, setUrlInput] = useState("http://sbi-kyc-update.xyz/login.apk");
  const [urlResult, setUrlResult] = useState<any>(null);

  // UPI & QR Checker state
  const [upiInput, setUpiInput] = useState("kyc.verify.sbi99@ybl");
  const [upiResult, setUpiResult] = useState<any>(null);
  const [qrInput, setQrInput] = useState("upi://pay?pa=refund.desk77@axl&pn=CustomerRefund&am=14999&tn=CashbackClaim");
  const [qrResult, setQrResult] = useState<any>(null);

  // Transaction Simulator state
  const [txForm, setTxForm] = useState({
    payee_upi: "kyc.verify.sbi99@ybl",
    amount_inr: 19500,
    channel: "collect_request",
    hour_of_day: 2,
    velocity_1h: 6,
    recipient_age_days: 3,
    device_changed: true,
    geo_anomaly: true,
    behavioral_hesitation_score: 0.78,
  });
  const [txResult, setTxResult] = useState<any>(null);

  // Screenshot Forensics state
  const [ssFile, setSsFile] = useState<File | null>(null);
  const [ssCaption, setSsCaption] = useState("UPI Payment of Rs 15,000 Successful");
  const [ssResult, setSsResult] = useState<any>(null);

  // Fraud Report state
  const [reportForm, setReportForm] = useState({
    fraud_category: "bank_kyc_scam",
    entity_type: "upi_id",
    entity_value: "",
    evidence_description: "",
    amount_lost_inr: 0,
    state: "Maharashtra",
    district: "Mumbai",
  });
  const [reportResult, setReportResult] = useState<any>(null);

  // Verified Advisories & History
  const [advisories, setAdvisories] = useState<any[]>([]);
  const [history, setHistory] = useState<any>(null);

  useEffect(() => {
    apiRequest<{ advisories: any[] }>("/reports/public-advisories")
      .then((d) => setAdvisories(d.advisories))
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (citizenSession) {
      apiRequest("/citizen/history", {}, citizenSession.token)
        .then(setHistory)
        .catch(() => {});
    } else {
      setHistory(null);
    }
  }, [citizenSession, msgResult, urlResult, txResult]);

  const handleRequestOtp = async () => {
    setError(null);
    try {
      await apiRequest("/auth/citizen/request-otp", {
        method: "POST",
        body: JSON.stringify({ phone_number: phone, preferred_language: lang, sms_scan_consent: smsConsent }),
      });
      setOtpSent(true);
    } catch (e: any) {
      setError(e.message);
    }
  };

  const handleVerifyOtp = async () => {
    setError(null);
    try {
      const res = await apiRequest<any>("/auth/citizen/verify-otp", {
        method: "POST",
        body: JSON.stringify({
          phone_number: phone,
          otp_code: otpCode,
          preferred_language: lang,
          sms_scan_consent: smsConsent,
        }),
      });
      onCitizenLogin({ token: res.access_token, user: res.user });
    } catch (e: any) {
      setError(e.message);
    }
  };

  const handleEraseHistory = async () => {
    if (!citizenSession) return;
    try {
      await apiRequest("/auth/privacy/erase-my-history", { method: "DELETE" }, citizenSession.token);
      setHistory({ transactions: [], messages: [], urls: [] });
    } catch (e: any) {
      setError(e.message);
    }
  };

  const runMessageScan = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest(
        "/analyze/message",
        {
          method: "POST",
          body: JSON.stringify({
            message_text: msgText,
            source_channel: msgChannel,
            consent_confirmed: smsConsent,
          }),
        },
        citizenSession?.token
      );
      setMsgResult(res);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const runUrlScan = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest(
        "/analyze/url",
        { method: "POST", body: JSON.stringify({ url: urlInput }) },
        citizenSession?.token
      );
      setUrlResult(res);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const runUpiCheck = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest(`/upi/check/${encodeURIComponent(upiInput)}`);
      setUpiResult(res);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const runQrCheck = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest(
        "/analyze/qr",
        { method: "POST", body: JSON.stringify({ qr_payload: qrInput }) },
        citizenSession?.token
      );
      setQrResult(res);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const runTxAnalysis = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest(
        "/analyze/transaction",
        { method: "POST", body: JSON.stringify(txForm) },
        citizenSession?.token
      );
      setTxResult(res);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const runScreenshotScan = async () => {
    if (!ssFile) {
      setError("Please select a PNG or JPEG payment screenshot first.");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const fd = new FormData();
      fd.append("file", ssFile);
      fd.append("extracted_caption", ssCaption);
      const res = await apiRequest("/analyze/screenshot", { method: "POST", body: fd }, citizenSession?.token);
      setSsResult(res);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const submitFraudReport = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest(
        "/reports",
        { method: "POST", body: JSON.stringify(reportForm) },
        citizenSession?.token
      );
      setReportResult(res);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const tabs: { id: CitizenTab; label: string; Icon: any }[] = [
    { id: "message", label: t.scanMessageTab, Icon: MessageSquareWarning },
    { id: "url", label: t.scanUrlTab, Icon: Link2 },
    { id: "upi_qr", label: t.upiQrTab, Icon: QrCode },
    { id: "tx_sim", label: t.txSimTab, Icon: Zap },
    { id: "screenshot", label: t.screenshotTab, Icon: Camera },
    { id: "report", label: t.reportTab, Icon: FileWarning },
  ];

  return (
    <div className="space-y-6">
      {/* Citizen Mobile Identity & Consent Bar */}
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="lg:col-span-2 rounded-xl border border-slate-800 bg-panel p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Smartphone className="h-5 w-5 text-cyan-400" />
              <div>
                <h2 className="text-sm font-semibold text-white">Citizen Mobile Protection Session</h2>
                <p className="text-xs text-slate-400">
                  Permission-based local/API analysis. Private messages are never collected without explicit consent.
                </p>
              </div>
            </div>
            {citizenSession ? (
              <div className="flex items-center gap-2">
                <span className="rounded-full bg-emerald-500/15 border border-emerald-500/40 px-3 py-1 text-xs text-emerald-300">
                  Signed in: {citizenSession.user.phone_masked || citizenSession.user.full_name}
                </span>
                <button
                  onClick={handleEraseHistory}
                  title="DPDP Act Right to Erasure"
                  className="inline-flex items-center gap-1 rounded-lg border border-rose-500/40 bg-rose-950/30 px-2.5 py-1 text-xs text-rose-300 hover:bg-rose-900/40"
                >
                  <Trash2 className="h-3.5 w-3.5" /> Erase History
                </button>
                <button
                  onClick={onCitizenLogout}
                  className="rounded-lg border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800"
                >
                  Sign Out
                </button>
              </div>
            ) : (
              <div className="flex flex-wrap items-center gap-2">
                <input
                  value={phone}
                  onChange={(e) => setPhone(e.target.value)}
                  placeholder="Mobile number"
                  className="w-32 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                />
                {!otpSent ? (
                  <button
                    onClick={handleRequestOtp}
                    className="rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500"
                  >
                    Send OTP (Sandbox)
                  </button>
                ) : (
                  <>
                    <input
                      value={otpCode}
                      onChange={(e) => setOtpCode(e.target.value)}
                      placeholder="OTP: 123456"
                      className="w-24 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                    />
                    <button
                      onClick={handleVerifyOtp}
                      className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
                    >
                      Verify (123456)
                    </button>
                  </>
                )}
              </div>
            )}
          </div>
          <label className="mt-3 flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={smsConsent}
              onChange={(e) => setSmsConsent(e.target.checked)}
              className="rounded border-slate-600 bg-slate-900 text-cyan-500"
            />
            <span>{t.consentLabel}</span>
          </label>
        </div>

        {/* Emergency Cybercrime Card */}
        <div className="rounded-xl border border-rose-500/35 bg-gradient-to-br from-rose-950/40 to-slate-900 p-4">
          <div className="flex items-center gap-2 text-rose-300 font-semibold text-sm">
            <PhoneCall className="h-4 w-4" />
            <span>{t.emergencyTitle}</span>
          </div>
          <div className="mt-2 space-y-1 text-xs text-slate-200">
            <div><strong className="text-white">India Helpline:</strong> Dial <span className="font-mono text-rose-300 font-bold">1930</span> (Golden Hour Freeze)</div>
            <div><strong className="text-white">National Portal:</strong> <span className="font-mono text-cyan-300">cybercrime.gov.in</span></div>
            <div><strong className="text-white">USA Interagency:</strong> <span className="font-mono text-cyan-300">ic3.gov</span> / <span className="font-mono text-cyan-300">reportfraud.ftc.gov</span></div>
          </div>
        </div>
      </div>

      {/* Module Navigation Pills */}
      <div className="flex flex-wrap gap-2">
        {tabs.map(({ id, label, Icon }) => (
          <button
            key={id}
            onClick={() => {
              setActiveTab(id);
              setError(null);
            }}
            className={`inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-medium transition ${
              activeTab === id
                ? "border-cyan-400/70 bg-cyan-500/15 text-cyan-200 shadow-sm"
                : "border-slate-800 bg-panel text-slate-300 hover:border-slate-700 hover:text-white"
            }`}
          >
            <Icon className="h-4 w-4" />
            <span>{label}</span>
          </button>
        ))}
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/50 bg-rose-950/40 px-4 py-2.5 text-xs text-rose-200">
          {error}
        </div>
      )}

      {/* Main Content + Right Sidebar */}
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2 space-y-4">
          {activeTab === "message" && (
            <div className="rounded-xl border border-slate-800 bg-panel p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-base font-semibold text-white">Multilingual AI Scam Message Analyzer</h3>
                  <p className="text-xs text-slate-400">
                    Supports 17+ languages: EN, HI, MR, BN, TA, TE, GU, KN, ML, ZH, JA, KO, DE, ES, FR, IT, RU
                  </p>
                </div>
                <select
                  value={msgChannel}
                  onChange={(e) => setMsgChannel(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
                >
                  <option value="sms">SMS</option>
                  <option value="whatsapp">WhatsApp</option>
                  <option value="email">Email</option>
                  <option value="telegram">Telegram</option>
                </select>
              </div>

              <div className="flex flex-wrap gap-1.5">
                {MESSAGE_PRESETS.map((p) => (
                  <button
                    key={p.label}
                    onClick={() => {
                      setMsgText(p.text);
                      setMsgChannel(p.channel);
                    }}
                    className="rounded-md border border-slate-700 bg-slate-900/90 px-2.5 py-1 text-[11px] text-slate-300 hover:border-cyan-500/60 hover:text-cyan-200"
                  >
                    {p.label}
                  </button>
                ))}
              </div>

              <textarea
                rows={4}
                value={msgText}
                onChange={(e) => setMsgText(e.target.value)}
                placeholder="Paste SMS, WhatsApp, Email, or Telegram message to inspect..."
                className="w-full rounded-xl border border-slate-700 bg-slate-950 p-3 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />

              <button
                onClick={runMessageScan}
                disabled={loading}
                className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-sm font-medium text-white hover:bg-cyan-500 disabled:opacity-50"
              >
                <Shield className="h-4 w-4" />
                <span>{loading ? "Analyzing..." : "Analyze Message"}</span>
              </button>

              {msgResult && (
                <RiskResultCard
                  riskLevel={msgResult.risk_level}
                  score={msgResult.fraud_probability}
                  headline={msgResult.alert_headline}
                  explanation={msgResult.explanation}
                  indicators={msgResult.indicators}
                  recommendedAction={msgResult.recommended_action}
                  latencyMs={msgResult.latency_ms}
                  extraMeta={
                    <div className="mt-3 flex flex-wrap gap-2 text-xs">
                      <span className="rounded-md bg-slate-900 border border-slate-700 px-2 py-1 text-cyan-300">
                        Language: {msgResult.detected_language_name} ({msgResult.detected_language_code})
                      </span>
                      <span className="rounded-md bg-slate-900 border border-slate-700 px-2 py-1 text-amber-300">
                        Category: {msgResult.scam_category}
                      </span>
                      <span className="rounded-md bg-slate-900 border border-slate-700 px-2 py-1 text-slate-300">
                        Confidence: {(msgResult.model_confidence * 100).toFixed(1)}%
                      </span>
                    </div>
                  }
                />
              )}
            </div>
          )}

          {activeTab === "url" && (
            <div className="rounded-xl border border-slate-800 bg-panel p-5 space-y-4">
              <div>
                <h3 className="text-base font-semibold text-white">Scam Link, Phishing Portal & Redirect Inspector</h3>
                <p className="text-xs text-slate-400">
                  Detects brand typosquatting (SBI/HDFC/NPCI/UIDAI/IRS/CISA), Punycode homoglyphs, URL shorteners, and malicious .apk/.exe downloads.
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                {["http://sbi-kyc-update.xyz/login.apk", "https://bit.ly/pm-kisan-claim", "https://www.npci.org.in", "http://irs-tax-refund-claim.xyz/verify"].map((sample) => (
                  <button
                    key={sample}
                    onClick={() => setUrlInput(sample)}
                    className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-mono text-slate-300 hover:border-cyan-500/60"
                  >
                    {sample}
                  </button>
                ))}
              </div>
              <div className="flex gap-2">
                <input
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono text-white"
                  placeholder="https://example.com"
                />
                <button
                  onClick={runUrlScan}
                  disabled={loading}
                  className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-sm font-medium text-white hover:bg-cyan-500"
                >
                  <Globe className="h-4 w-4" />
                  <span>{loading ? "Scanning..." : "Inspect URL"}</span>
                </button>
              </div>
              {urlResult && (
                <RiskResultCard
                  riskLevel={urlResult.risk_level}
                  score={urlResult.fraud_probability}
                  headline={urlResult.alert_headline}
                  explanation={urlResult.explanation}
                  indicators={urlResult.indicators}
                  recommendedAction={urlResult.recommended_action}
                  latencyMs={urlResult.latency_ms}
                  extraMeta={
                    <div className="mt-3 flex flex-wrap gap-2 text-xs">
                      <span className="rounded-md bg-slate-900 border border-slate-700 px-2 py-1 text-slate-300">
                        Domain: <span className="font-mono text-white">{urlResult.domain}</span>
                      </span>
                      {urlResult.spoofed_brand && (
                        <span className="rounded-md bg-rose-950 border border-rose-500/40 px-2 py-1 text-rose-300">
                          Spoofs: {urlResult.spoofed_brand}
                        </span>
                      )}
                      {urlResult.is_official_domain && (
                        <span className="rounded-md bg-emerald-950 border border-emerald-500/40 px-2 py-1 text-emerald-300">
                          Verified Official Domain
                        </span>
                      )}
                    </div>
                  }
                />
              )}
            </div>
          )}

          {activeTab === "upi_qr" && (
            <div className="space-y-4">
              <div className="rounded-xl border border-slate-800 bg-panel p-5 space-y-3">
                <h3 className="text-base font-semibold text-white">UPI ID Reputation & Handle Verification</h3>
                <div className="flex gap-2">
                  <input
                    value={upiInput}
                    onChange={(e) => setUpiInput(e.target.value)}
                    className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono text-white"
                    placeholder="merchant@okicici"
                  />
                  <button
                    onClick={runUpiCheck}
                    disabled={loading}
                    className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-sm font-medium text-white hover:bg-cyan-500"
                  >
                    <Search className="h-4 w-4" />
                    <span>Check UPI ID</span>
                  </button>
                </div>
                {upiResult && (
                  <RiskResultCard
                    riskLevel={upiResult.risk_level}
                    score={upiResult.fraud_probability}
                    headline={upiResult.alert_headline}
                    indicators={upiResult.indicators}
                    recommendedAction={upiResult.recommended_action}
                    extraMeta={
                      <div className="mt-2 flex flex-wrap gap-3 text-xs text-slate-300">
                        <span>Masked VPA: <strong className="font-mono text-white">{upiResult.upi_id_masked}</strong></span>
                        <span>Community Reports: <strong>{upiResult.total_community_reports}</strong></span>
                        <span>Verified Fraud Reports: <strong className="text-rose-300">{upiResult.verified_fraud_reports}</strong></span>
                      </div>
                    }
                  />
                )}
              </div>

              <div className="rounded-xl border border-slate-800 bg-panel p-5 space-y-3">
                <h3 className="text-base font-semibold text-white">UPI QR Code Payload Analyzer</h3>
                <p className="text-xs text-slate-400">Paste a decoded QR string (`upi://pay?...` or payment URL) to detect pre-filled debit traps.</p>
                <div className="flex gap-2">
                  <input
                    value={qrInput}
                    onChange={(e) => setQrInput(e.target.value)}
                    className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-white"
                  />
                  <button
                    onClick={runQrCheck}
                    disabled={loading}
                    className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500"
                  >
                    <QrCode className="h-4 w-4" />
                    <span>Analyze QR</span>
                  </button>
                </div>
                {qrResult && (
                  <RiskResultCard
                    riskLevel={qrResult.risk_level}
                    score={qrResult.fraud_probability}
                    headline={qrResult.alert_headline}
                    explanation={qrResult.explanation}
                    indicators={qrResult.indicators}
                    recommendedAction={qrResult.recommended_action}
                  />
                )}
              </div>
            </div>
          )}

          {activeTab === "tx_sim" && (
            <div className="rounded-xl border border-slate-800 bg-panel p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-base font-semibold text-white">Real-Time UPI Transaction Fraud Engine (Sandbox PSP Mode)</h3>
                  <p className="text-xs text-slate-400">
                    Hybrid ML Ensemble: XGBoost + LightGBM + Random Forest + Isolation Forest + MLP Autoencoder + Rule Pre-screening.
                  </p>
                </div>
                <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-950/30 px-2.5 py-1 text-[11px] text-amber-200">
                  <Lock className="h-3 w-3" /> Authorized PSP Sandbox
                </span>
              </div>

              <div className="grid gap-3 sm:grid-cols-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Payee UPI ID</label>
                  <input
                    value={txForm.payee_upi}
                    onChange={(e) => setTxForm({ ...txForm, payee_upi: e.target.value })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs font-mono text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Amount (INR)</label>
                  <input
                    type="number"
                    value={txForm.amount_inr}
                    onChange={(e) => setTxForm({ ...txForm, amount_inr: Number(e.target.value) })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Channel</label>
                  <select
                    value={txForm.channel}
                    onChange={(e) => setTxForm({ ...txForm, channel: e.target.value })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                  >
                    <option value="p2p">P2P Transfer</option>
                    <option value="collect_request">Collect Request</option>
                    <option value="qr_scan">QR Scan</option>
                    <option value="intent_link">Intent Link</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">1h Velocity</label>
                  <input
                    type="number"
                    value={txForm.velocity_1h}
                    onChange={(e) => setTxForm({ ...txForm, velocity_1h: Number(e.target.value) })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Recipient Age (Days)</label>
                  <input
                    type="number"
                    value={txForm.recipient_age_days}
                    onChange={(e) => setTxForm({ ...txForm, recipient_age_days: Number(e.target.value) })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Hour of Day (0-23)</label>
                  <input
                    type="number"
                    min={0}
                    max={23}
                    value={txForm.hour_of_day}
                    onChange={(e) => setTxForm({ ...txForm, hour_of_day: Number(e.target.value) })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-4 text-xs text-slate-300">
                <label className="flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={txForm.device_changed}
                    onChange={(e) => setTxForm({ ...txForm, device_changed: e.target.checked })}
                  />
                  New / Unrecognized Device
                </label>
                <label className="flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={txForm.geo_anomaly}
                    onChange={(e) => setTxForm({ ...txForm, geo_anomaly: e.target.checked })}
                  />
                  Geographic Anomaly
                </label>
                <button
                  onClick={runTxAnalysis}
                  disabled={loading}
                  className="ml-auto inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
                >
                  <Zap className="h-4 w-4" />
                  <span>{loading ? "Scoring..." : "Score Transaction Risk"}</span>
                </button>
              </div>

              {txResult && (
                <RiskResultCard
                  riskLevel={txResult.risk_level}
                  score={txResult.fraud_probability}
                  headline={txResult.alert_headline}
                  explanation={txResult.explanation}
                  indicators={txResult.indicators}
                  recommendedAction={txResult.recommended_action}
                  latencyMs={txResult.latency_ms}
                  extraMeta={
                    <div className="mt-3 grid gap-2 sm:grid-cols-5 text-[11px]">
                      {Object.entries(txResult.submodel_breakdown || {}).map(([k, v]: [string, any]) => (
                        <div key={k} className="rounded-lg border border-slate-800 bg-slate-900/90 p-2">
                          <div className="text-slate-400 truncate">{k.replace(/_/g, " ")}</div>
                          <div className="text-sm font-mono font-semibold text-cyan-300">{v}%</div>
                        </div>
                      ))}
                    </div>
                  }
                />
              )}
            </div>
          )}

          {activeTab === "screenshot" && (
            <div className="rounded-xl border border-slate-800 bg-panel p-5 space-y-4">
              <div>
                <h3 className="text-base font-semibold text-white">Payment Screenshot Forensics</h3>
                <p className="text-xs text-slate-400">
                  Checks uploaded payment receipts for editing tool metadata signatures, cropping anomalies, and social-engineering text.
                </p>
              </div>
              <input
                type="file"
                accept="image/png,image/jpeg,image/webp"
                onChange={(e) => setSsFile(e.target.files?.[0] || null)}
                className="block w-full text-xs text-slate-300 file:mr-4 file:rounded-lg file:border-0 file:bg-slate-800 file:px-3 file:py-2 file:text-xs file:text-cyan-300 hover:file:bg-slate-700"
              />
              <input
                value={ssCaption}
                onChange={(e) => setSsCaption(e.target.value)}
                placeholder="Optional text visible on screenshot..."
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              />
              <button
                onClick={runScreenshotScan}
                disabled={loading}
                className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
              >
                <Camera className="h-4 w-4" />
                <span>Analyze Screenshot</span>
              </button>
              {ssResult && (
                <RiskResultCard
                  riskLevel={ssResult.risk_level}
                  score={ssResult.fraud_probability}
                  headline={ssResult.alert_headline}
                  indicators={ssResult.indicators}
                  recommendedAction={ssResult.recommended_action}
                />
              )}
            </div>
          )}

          {activeTab === "report" && (
            <form onSubmit={submitFraudReport} className="rounded-xl border border-slate-800 bg-panel p-5 space-y-4">
              <div>
                <h3 className="text-base font-semibold text-white">National Fraud Reporting System</h3>
                <p className="text-xs text-slate-400">
                  Reports are encrypted, checked for duplicates, and verified by SOC analysts before entering threat intelligence or retraining sets.
                </p>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Fraud Category</label>
                  <select
                    value={reportForm.fraud_category}
                    onChange={(e) => setReportForm({ ...reportForm, fraud_category: e.target.value })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                  >
                    <option value="bank_kyc_scam">Fake Bank / KYC Scam</option>
                    <option value="electricity_bill_scam">Electricity Bill Disconnection</option>
                    <option value="upi_collect_phishing">UPI Collect / Refund Phishing</option>
                    <option value="govt_scheme_scam">Fake Govt Scheme</option>
                    <option value="lottery_prize_scam">Lottery / Prize Scam</option>
                    <option value="job_employment_scam">Job / Task Scam</option>
                    <option value="loan_scam">Instant Loan App Scam</option>
                    <option value="investment_crypto_scam">Investment / Crypto Scam</option>
                    <option value="fake_customer_care">Fake Customer Care</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Entity Type</label>
                  <select
                    value={reportForm.entity_type}
                    onChange={(e) => setReportForm({ ...reportForm, entity_type: e.target.value })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                  >
                    <option value="upi_id">Fraudulent UPI ID</option>
                    <option value="phone">Fraudulent Phone Number</option>
                    <option value="bank_account">Suspicious Bank Account</option>
                    <option value="url">Phishing URL</option>
                    <option value="sms">Scam SMS</option>
                    <option value="customer_care">Fake Customer Care Number</option>
                    <option value="qr">Fraudulent QR Payload</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Entity Identifier / Value</label>
                  <input
                    required
                    value={reportForm.entity_value}
                    onChange={(e) => setReportForm({ ...reportForm, entity_value: e.target.value })}
                    placeholder="e.g., fraudster@ybl or http://scam.xyz"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Financial Loss (INR, 0 if prevented)</label>
                  <input
                    type="number"
                    min={0}
                    value={reportForm.amount_lost_inr}
                    onChange={(e) => setReportForm({ ...reportForm, amount_lost_inr: Number(e.target.value) })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">State / Region</label>
                  <input
                    value={reportForm.state}
                    onChange={(e) => setReportForm({ ...reportForm, state: e.target.value })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">District / City</label>
                  <input
                    value={reportForm.district}
                    onChange={(e) => setReportForm({ ...reportForm, district: e.target.value })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                  />
                </div>
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Incident Evidence Description</label>
                <textarea
                  required
                  rows={3}
                  value={reportForm.evidence_description}
                  onChange={(e) => setReportForm({ ...reportForm, evidence_description: e.target.value })}
                  placeholder="Describe how the scammer contacted you (never include your UPI PIN, OTP, or password)..."
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs text-white"
                />
              </div>
              <button
                type="submit"
                disabled={loading}
                className="inline-flex items-center gap-2 rounded-lg bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-500"
              >
                <Send className="h-4 w-4" />
                <span>Submit Encrypted Fraud Report</span>
              </button>

              {reportResult && (
                <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/30 p-3 text-xs text-emerald-200 space-y-1">
                  <div><strong>Report ID:</strong> <span className="font-mono">{reportResult.report_id}</span></div>
                  <div><strong>Status:</strong> {reportResult.verification_status} • {reportResult.investigation_status}</div>
                  {reportResult.duplicate_of_report_id && (
                    <div className="text-amber-300">Corroborated with existing case: {reportResult.duplicate_of_report_id} (count={reportResult.corroboration_count})</div>
                  )}
                  <div className="text-slate-300">{reportResult.privacy_notice}</div>
                </div>
              )}
            </form>
          )}
        </div>

        {/* Right Sidebar: Verified Public Advisories + Personal Security History */}
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-panel p-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-white mb-3">
              <AlertOctagon className="h-4 w-4 text-amber-400" />
              <span>Verified Threat Advisories</span>
            </div>
            <p className="text-[11px] text-slate-400 mb-3">
              Only analyst-verified patterns with masked identifiers are displayed publicly.
            </p>
            <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
              {advisories.map((adv) => (
                <div key={adv.report_id} className="rounded-lg border border-slate-800 bg-slate-900/80 p-2.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-rose-300">{adv.entity_masked}</span>
                    <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] text-rose-300">
                      {adv.corroboration_count} reports
                    </span>
                  </div>
                  <div className="mt-1 text-[11px] text-slate-400">
                    {adv.fraud_category.replace(/_/g, " ")} • {adv.state} ({adv.country})
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-panel p-4">
            <h4 className="text-sm font-semibold text-white mb-2">Personal Security History</h4>
            {!citizenSession ? (
              <p className="text-xs text-slate-400">Sign in with your mobile OTP (sandbox: 123456) to view and manage your personal scan history.</p>
            ) : (
              <div className="space-y-2 text-xs max-h-60 overflow-y-auto">
                {(history?.messages || []).slice(0, 4).map((m: any) => (
                  <div key={m.analysis_id} className="rounded-lg border border-slate-800 bg-slate-900/70 p-2">
                    <div className="flex justify-between">
                      <span className="text-cyan-300">{m.language}</span>
                      <span className="font-mono">{m.fraud_probability}%</span>
                    </div>
                    <div className="text-[11px] text-slate-400 truncate">{m.preview}</div>
                  </div>
                ))}
                {(history?.transactions || []).slice(0, 4).map((tx: any) => (
                  <div key={tx.analysis_id} className="rounded-lg border border-slate-800 bg-slate-900/70 p-2">
                    <div className="flex justify-between">
                      <span className="font-mono text-slate-200">{tx.payee_upi_masked}</span>
                      <span className="text-amber-300">{tx.risk_level}</span>
                    </div>
                    <div className="text-[11px] text-slate-400">INR {tx.amount_inr}</div>
                  </div>
                ))}
                {(!history || (history.messages?.length === 0 && history.transactions?.length === 0)) && (
                  <p className="text-xs text-slate-500">No scans recorded for this session yet.</p>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
