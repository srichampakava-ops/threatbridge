// Review page: types and calls to the backend (Part 2 endpoints).
import type { Severity } from "./types";

export const REVIEW_API = process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000";

export type EvidenceState = "stated" | "inferred" | "contradicted";
export type Role = "attacker" | "victim" | "lateral_movement" | "c2" | "dns_resolver" | "gateway" | "unknown";
export const ROLES: Role[] = ["attacker", "victim", "lateral_movement", "c2", "dns_resolver", "gateway", "unknown"];
export const KINDS = ["ip", "domain", "url", "md5", "sha1", "sha256", "email", "cve", "registry"] as const;

export interface ReviewFinding {
  id: string;
  technique_id: string;
  technique_name: string;
  tactics: string[];
  behavior: string;
  quote: string;
  quote_start: number | null;
  quote_end: number | null;
  page: number | null;
  severity: Severity;
  severity_reason: string;
  severity_is_estimate: boolean;
  confidence: number;
  evidence_state: EvidenceState;
  counter_quote: string | null;
  ioc_labels: string[];
  origin: "ai" | "user";
  dropped: boolean;
  edited_by_user: boolean;
  version: number;
  why_nothing_generated: string | null;
}

export interface ReviewIoc {
  id: string;
  label: string;
  kind: string;
  value_original: string;
  value_normalized: string;
  start: number;
  end: number;
  page: number | null;
  role: Role;
  role_source: string;
  edited_by_user: boolean;
  internal: boolean;
  count: number;
}

export interface RejectedFinding { id: string; technique_id: string; quote: string; reason: string }

export interface FindingsResponse {
  findings: ReviewFinding[];
  rejected: RejectedFinding[];
  iocs: ReviewIoc[];
  confirmed: boolean;
  attack_version: string;
  extractor: string;
}

export interface Correlation {
  risk_score: number;
  risk_formula: string;
  risk_parts: { weighted_findings: number; confirmed_link_bonus: number };
  attack_chain: { order: string[]; links: { from: string; to: string; via: string[]; confirmed: boolean }[] };
  timeline: { ordered_by: string; items: { finding_id: string; technique_id: string; technique_name: string; page: number | null; position: number }[] };
  priority_action: string;
  contradictions: string[];
}

export interface ReportText { text: string; pages: unknown[] }

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${REVIEW_API}${path}`, init);
  } catch {
    throw new Error(`Cannot reach the backend at ${REVIEW_API}. Is uvicorn running?`);
  }
  if (!res.ok) {
    let message = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      const d = body?.detail;
      if (typeof d === "string") message = d;
      else if (d?.message) message = d.message;
    } catch {}
    throw new Error(message);
  }
  return (await res.json()) as T;
}

const json = (method: string, body?: unknown): RequestInit => ({
  method,
  headers: { "Content-Type": "application/json" },
  body: body === undefined ? undefined : JSON.stringify(body),
});

export const getFindings = (id: string) => call<FindingsResponse>(`/reports/${id}/findings`);
export const getCorrelation = (id: string) => call<Correlation>(`/reports/${id}/correlation`);
export const getText = (id: string) => call<ReportText>(`/reports/${id}/text`);
export const patchFinding = (id: string, body: { severity?: Severity; behavior?: string; technique_id?: string }) =>
  call<ReviewFinding>(`/findings/${id}`, json("PATCH", body));
export const dropFinding = (id: string) => call<ReviewFinding>(`/findings/${id}/drop`, { method: "POST" });
export const restoreFinding = (id: string) => call<ReviewFinding>(`/findings/${id}/restore`, { method: "POST" });
export const addFinding = (
  reportId: string,
  body: { start: number; end: number; technique_id: string; severity: Severity; behavior?: string; ioc_labels: string[] },
) => call<ReviewFinding>(`/reports/${reportId}/findings`, json("POST", body));
export const patchIoc = (id: string, body: { role?: Role; value_normalized?: string }) =>
  call<ReviewIoc>(`/iocs/${id}`, json("PATCH", body));
export const addIoc = (reportId: string, start: number, end: number, kind: string, role: Role) =>
  call<ReviewIoc>(`/reports/${reportId}/iocs?start=${start}&end=${end}&kind=${kind}&role=${role}`, { method: "POST" });
export const confirmFindings = (id: string) => call<{ confirmed: boolean }>(`/reports/${id}/confirm-findings`, { method: "POST" });
