const API_URL: string = import.meta.env.VITE_API_URL ?? "http://localhost:8000";
const TOKEN_KEY = "token";

export interface User {
  id: number;
  name: string;
  email: string;
  role: "student" | "professor" | "admin";
  department: string | null;
}

export interface PendingAction {
  id: number;
  tool: string;
  args: Record<string, unknown>;
  reason: string | null;
  status: "pending" | "approved" | "rejected" | "failed";
  requested_by: string | null;
  created_at: string;
}

export interface AuditRow {
  id: number;
  created_at: string;
  user: string | null;
  role: string | null;
  tool: string | null;
  decision: string | null;
  risk_score: number | null;
  prompt: string | null;
  detail: string | null;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export const tokenStore = {
  get: () => localStorage.getItem(TOKEN_KEY),
  set: (t: string) => localStorage.setItem(TOKEN_KEY, t),
  clear: () => localStorage.removeItem(TOKEN_KEY),
};

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  const token = tokenStore.get();
  if (token) headers.Authorization = `Bearer ${token}`;

  let res: Response;
  try {
    res = await fetch(`${API_URL}${path}`, { ...options, headers });
  } catch {
    throw new ApiError(0, "Cannot reach the server. Is the backend running?");
  }
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      if (typeof body.detail === "string") detail = body.detail;
    } catch {
      /* ignore non-JSON error bodies */
    }
    throw new ApiError(res.status, detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  login: (email: string, password: string) =>
    request<{ token: string; user: User }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),
  me: () => request<User>("/api/me"),
  chat: (message: string) =>
    request<{ reply: string }>("/api/chat", {
      method: "POST",
      body: JSON.stringify({ message }),
    }),
      // ---- admin only (the backend answers 403 to everyone else) ----
  approvals: () => request<PendingAction[]>("/api/admin/approvals"),
  decide: (id: number, action: "approve" | "reject") =>
    request<{ ok: boolean; result: string }>(`/api/admin/approvals/${id}/${action}`, { method: "POST" }),
  audit: () => request<AuditRow[]>("/api/admin/audit?limit=60"),


};
