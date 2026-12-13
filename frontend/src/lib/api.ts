// Parts 1 to 3 are built. Profiles, Setup and Review talk to the backend directly. Results and Deploy stay off until their parts ship.
export const PART1_CONNECTED = true;
export const BACKEND_CONNECTED = false; // Results and Deploy only. Flip as each backend part ships.
export const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";

export class ApiError extends Error {
  code: string;
  retryAfter: number | null;
  constructor(code: string, message: string, retryAfter: number | null = null) { super(message); this.code = code; this.retryAfter = retryAfter; }
}

export const SERVER_ERROR_TEXT = "Something went wrong on the server. Try again. If it keeps happening, look at the backend window for the reason.";

async function failure(res: Response): Promise<ApiError> {
  if (res.status === 429) {
    const n = Math.ceil(Number(res.headers.get("Retry-After")));
    const wait = Number.isFinite(n) && n > 0 ? n : null;
    return new ApiError("rate_limited", wait
      ? `Too many requests in a short time. Wait ${wait} second${wait === 1 ? "" : "s"}, then try again.`
      : "Too many requests in a short time. Wait a moment, then try again.", wait);
  }
  if (res.status >= 500) return new ApiError("server_error", SERVER_ERROR_TEXT);
  try {
    const body = await res.json();
    const d = body?.detail;
    if (d && typeof d === "object" && !Array.isArray(d) && d.message) return new ApiError(d.code ?? "error", d.message);
    if (Array.isArray(d)) return new ApiError("invalid", "The request was not accepted. Check the file and the targets, then try again.");
  } catch { /* not JSON */ }
  return new ApiError("error", `The server answered ${res.status}. Try again.`);
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try { res = await fetch(`${API_BASE}${path}`, init); }
  catch { throw new ApiError("offline", "Cannot reach the backend. Is it running on port 8000?"); }
  if (!res.ok) throw await failure(res);
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

// Saves a file the backend sends (a zip, for example) and shows a normal error message when the backend refuses.
export async function downloadFile(path: string, fallbackName: string): Promise<void> {
  let res: Response;
  try { res = await fetch(`${API_BASE}${path}`); }
  catch { throw new ApiError("offline", "Cannot reach the backend. Is it running on port 8000?"); }
  if (!res.ok) throw await failure(res);
  const blob = await res.blob();
  const name = /filename="?([^";]+)"?/i.exec(res.headers.get("Content-Disposition") ?? "")?.[1] ?? fallbackName;
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export interface JobStage { key: string; label: string; status: "pending" | "running" | "done" | "failed" | "not_built" }
export interface Job { id: string; report_id: string; status: "queued" | "running" | "done" | "failed"; stages: JobStage[]; error: string | null; updated_at: string }

export function createReport(form: FormData) { return api<{ report_id: string; job_id: string }>("/reports", { method: "POST", body: form }); }
export function getJob(id: string) { return api<Job>(`/jobs/${encodeURIComponent(id)}`); }
