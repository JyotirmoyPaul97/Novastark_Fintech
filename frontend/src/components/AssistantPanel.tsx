import React, { useState } from "react";
import { Bot, Send, ShieldCheck, X } from "lucide-react";
import { apiRequest } from "../lib/api";

interface ChatTurn {
  sender: "user" | "assistant";
  text: string;
  redacted?: string[];
}

export const AssistantPanel: React.FC<{ language: string }> = ({ language }) => {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [messages, setMessages] = useState<ChatTurn[]>([
    {
      sender: "assistant",
      text: "Hello! I am the SentinelUPI AI Cybersecurity Assistant. Paste a suspicious SMS, link, or UPI scenario to analyze it. Policy: I will NEVER ask for your UPI PIN, ATM PIN, OTP, CVV, or password.",
    },
  ]);

  const sendMessage = async () => {
    if (!input.trim() || loading) return;
    const userText = input.trim();
    setMessages((prev) => [...prev, { sender: "user", text: userText }]);
    setInput("");
    setLoading(true);
    try {
      const res = await apiRequest<any>("/assistant/chat", {
        method: "POST",
        body: JSON.stringify({ message: userText, language }),
      });
      setMessages((prev) => [
        ...prev,
        {
          sender: "assistant",
          text: res.reply,
          redacted: res.credentials_detected_and_redacted,
        },
      ]);
    } catch (e: any) {
      setMessages((prev) => [...prev, { sender: "assistant", text: `Error: ${e.message}` }]);
    } finally {
      setLoading(false);
    }
  };

  if (!open) {
    return (
      <button
        onClick={() => setOpen(true)}
        className="fixed bottom-5 right-5 z-40 inline-flex items-center gap-2 rounded-full border border-cyan-400/50 bg-cyan-600 px-4 py-3 text-xs font-semibold text-white shadow-xl hover:bg-cyan-500"
      >
        <Bot className="h-4 w-4" />
        <span>AI Cyber Assistant</span>
      </button>
    );
  }

  return (
    <div className="fixed bottom-5 right-5 z-50 flex h-[480px] w-[360px] max-w-[92vw] flex-col rounded-2xl border border-slate-700 bg-slate-950 shadow-2xl">
      <div className="flex items-center justify-between border-b border-slate-800 bg-panel px-4 py-3 rounded-t-2xl">
        <div className="flex items-center gap-2">
          <Bot className="h-4 w-4 text-cyan-400" />
          <div>
            <div className="text-xs font-semibold text-white">AI Cybersecurity Assistant</div>
            <div className="flex items-center gap-1 text-[10px] text-emerald-400">
              <ShieldCheck className="h-3 w-3" /> Zero-Credential Guardrail Active
            </div>
          </div>
        </div>
        <button onClick={() => setOpen(false)} className="text-slate-400 hover:text-white">
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-3 space-y-2.5 text-xs">
        {messages.map((m, idx) => (
          <div
            key={idx}
            className={`rounded-xl p-2.5 whitespace-pre-wrap leading-relaxed ${
              m.sender === "user"
                ? "ml-8 bg-cyan-600/25 border border-cyan-500/30 text-slate-100"
                : "mr-6 bg-slate-900 border border-slate-800 text-slate-200"
            }`}
          >
            {m.text}
          </div>
        ))}
        {loading && <div className="text-[11px] text-slate-400">Analyzing threat context...</div>}
      </div>

      <div className="border-t border-slate-800 p-2.5 flex gap-2">
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && sendMessage()}
          placeholder="Ask about a message, link, or 1930 steps..."
          className="flex-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
        />
        <button
          onClick={sendMessage}
          disabled={loading}
          className="rounded-lg bg-cyan-600 px-3 py-1.5 text-white hover:bg-cyan-500"
        >
          <Send className="h-3.5 w-3.5" />
        </button>
      </div>
    </div>
  );
};
