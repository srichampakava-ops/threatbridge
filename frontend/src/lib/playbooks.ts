// Results, Stage C: playbooks (Part 6a backend). Built by code from fixed templates, no AI. Downloads only, never deployed.
import { API_BASE, api } from "./api";

export interface PlaybookStep {
  id: string; name: string; type: string; settings: Record<string, unknown>;
  manual: boolean; optional: boolean; note: string; read_only: boolean;
}
export interface FillIn { name: string; step: string; step_id: string; what: string }
export interface PlaybookField { key: string; label: string; value: string; default: string; used: boolean }
// A block removes itself after expiry_hours; the other actions never release by themselves, so the server leaves it out for them.
export interface PlaybookValues { expiry_hours?: number; approval_timeout_minutes: number; blocks_per_hour: number }
export interface ActionCandidate { action: string; label: string; impact: "low" | "medium" | "high"; why: string }
export interface PlaybookHistory { version: number; saved_at: string; note: string; name: string }
export interface PlaybookItem {
  id: string; finding_id: string; technique_id: string; technique_name: string; severity: string | null; quote: string;
  status: "ready" | "skipped"; status_note: string; name: string;
  action: string; action_reason: string | null; blocker: string; channel: string;
  action_label: string | null; impact: "low" | "medium" | "high" | null; approval_locked: boolean; action_why: string | null;
  tool: string | null; candidates: ActionCandidate[]; rate_noun: string; never_releases_itself: boolean;
  steps: PlaybookStep[]; explanation: string[]; explanation_parts: { summary: string; sections: { label: string; text: string }[]; note: string }; fill_in: FillIn[];
  fields: PlaybookField[]; field_note: string; values: PlaybookValues; defaults_tag: string;
  rule_ids: string[]; rule_id_ready: boolean; file_kind: "workflow" | "manual_build"; file_ext: string;
  version: number; history: PlaybookHistory[]; edited_by_user: boolean; outdated: boolean; label: string;
}
export interface PlaybookListing {
  report_id: string; siem: string; soar: string; soar_name: string; built_for_soar: boolean; generated: boolean;
  items: PlaybookItem[]; any_outdated: boolean; ready_count: number; field_note: string; label: string;
}
// Only these can be changed; the server answers 422 to anything else.
export interface PlaybookPatch {
  name?: string; fields?: Record<string, string>; action?: string;
  expiry_hours?: number; approval_timeout_minutes?: number; blocks_per_hour?: number;
}

const enc = encodeURIComponent;
const json = (method: string, body: unknown): RequestInit => ({ method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

export const getPlaybooks = (reportId: string) => api<PlaybookListing>(`/reports/${enc(reportId)}/playbooks`);
export const generatePlaybooks = (reportId: string) => api<PlaybookListing>(`/reports/${enc(reportId)}/playbooks/generate`, { method: "POST" });
export const patchPlaybook = (id: string, patch: PlaybookPatch) => api<PlaybookItem>(`/playbooks/${enc(id)}`, json("PATCH", patch));
export const playbookOneUrl = (id: string) => `${API_BASE}/playbooks/${enc(id)}/download`;
// The exact file the download button gives, as text, so the page can show it. JSON is indented for reading.
export async function getPlaybookFile(item: Pick<PlaybookItem, "id" | "name" | "file_kind" | "file_ext">): Promise<{ text: string; filename: string }> {
  const id = item.id;
  const res = await fetch(playbookOneUrl(id));
  if (!res.ok) {
    let msg = "Could not load the file.";
    try { msg = (await res.json())?.detail?.message ?? msg; } catch { /* not JSON */ }
    throw new Error(msg);
  }
  // The browser cannot read the Content-Disposition header across origins, so name it the way the backend does.
  const filename = (item.name.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 60) || "playbook") + "." + (item.file_ext || (item.file_kind === "workflow" ? "json" : "md"));
  let text = await res.text();
  // Only JSON is reformatted; Python and Markdown are shown as they are.
  if (filename.endsWith(".json")) { try { text = JSON.stringify(JSON.parse(text), null, 2); } catch { /* show as is */ } }
  return { text, filename };
}
export const playbookZipUrl = (reportId: string) => `${API_BASE}/reports/${enc(reportId)}/playbooks/download.zip`;

// Plain-word label for each step type the backend builds (templates.py).
export const STEP_TYPE_WORD: Record<string, string> = {
  trigger: "Starts when", safety: "Safety check", enrich: "Look up", search: "Search", approval: "Approval",
  action: "Action", verify: "Check", undo: "Undo", record: "Record", notify: "Notify", fallback: "If it fails",
};
export const ACTION_WORD: Record<string, string> = {
  none: "Investigate and notify only", ip_block: "Block an IP address", domain_block: "Block a domain",
  email_quarantine: "Quarantine an email", file_quarantine: "Quarantine a file", process_kill: "End a process",
  account_disable: "Disable a user account", host_isolation: "Isolate a host",
};
export const IMPACT_WORD: Record<string, string> = { low: "Low impact", medium: "Medium impact", high: "High impact" };

// The "what blocks bad IP addresses" question on the Setup page. Anything else typed is sent as typed.
export const BLOCKER_CHOICES: { id: string; label: string }[] = [
  { id: "firewall", label: "Firewall" },
  { id: "proxy_dns", label: "Proxy or DNS filter" },
  { id: "cloud_waf", label: "Cloud web firewall" },
  { id: "linux_firewall", label: "Linux host firewall" },
  { id: "not_sure", label: "Not sure" },
];
export const isKnownBlocker = (v: string) => BLOCKER_CHOICES.some((b) => b.id === v);
