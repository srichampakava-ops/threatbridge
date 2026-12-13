// Results, Stage A: YARA drafts (Part 5c backend). One optional rule per medium or high finding.
import { API_BASE, api } from "./api";

export interface YaraItem {
  id: string; finding_id: string; technique_id: string; technique_name: string; severity: string | null; quote: string;
  title: string; status: "ready" | "not_applicable" | "failed" | "skipped"; status_note: string;
  rule_name: string | null; yara: string | null; strings: string[]; hashes: string[]; match: "any" | "all" | "two" | null;
  flags: string[]; notes: string[]; checked: boolean; explanation: string | null;
  version: number; outdated: boolean; label: string;
}
export interface YaraListing {
  report_id: string; generated: boolean; items: YaraItem[]; any_outdated: boolean; ready_count: number;
  yara_all: string | null; artifact_file: string; label: string;
}

const enc = encodeURIComponent;
export const getYara = (reportId: string) => api<YaraListing>(`/reports/${enc(reportId)}/yara`);
export const generateYara = (reportId: string) => api<YaraListing>(`/reports/${enc(reportId)}/yara/generate`, { method: "POST" });
export const yaraAllUrl = (reportId: string) => `${API_BASE}/reports/${enc(reportId)}/yara/download`;
export const yaraZipUrl = (reportId: string) => `${API_BASE}/reports/${enc(reportId)}/yara/download.zip`;
export const yaraOneUrl = (itemId: string) => `${API_BASE}/yara/${enc(itemId)}/download`;

export const YARA_FLAGS: Record<string, string> = { broad_value: "short strings", low_fidelity: "low fidelity" };
export const YARA_STATUS: Record<string, { text: string; tone: string }> = {
  ready: { text: "rule built", tone: "ok" },
  not_applicable: { text: "no YARA rule applicable", tone: "neutral" },
  failed: { text: "failed", tone: "high" },
  skipped: { text: "skipped", tone: "neutral" },
};
