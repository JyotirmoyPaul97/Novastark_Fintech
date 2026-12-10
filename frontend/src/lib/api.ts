export const API_BASE = import.meta.env.VITE_API_BASE || "/api/v1";

export interface AuthSession {
  token: string;
  user: {
    user_uid: string;
    full_name: string;
    role: string;
    agency?: string;
    email?: string;
    phone_masked?: string;
    sms_scan_consent?: boolean;
  };
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
  token?: string | null
): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (!(options.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  } catch {
    throw new Error("Unable to reach the SentinelUPI security API. Please verify the server is running.");
  }

  if (!res.ok) {
    let message = `Service error (${res.status})`;
    try {
      const text = await res.text();
      if (text) {
        try {
          const err = JSON.parse(text);
          message = err.detail || JSON.stringify(err);
        } catch {
          message = res.status === 500
            ? "Backend API server unavailable or returned an unexpected error. Start unified server via start_app.ps1."
            : text.slice(0, 180);
        }
      }
    } catch {
      // ignore read errors
    }
    throw new Error(message);
  }
  return res.json() as Promise<T>;
}

export function getWebSocketUrl(): string {
  const custom = import.meta.env.VITE_WS_URL;
  if (custom) return custom;
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}/ws/alerts`;
}
