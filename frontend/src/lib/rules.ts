// Results, Stage A: Sigma drafts (Part 4a endpoints).
import { api } from "./api";
import type { Severity } from "./types";

export type RuleStatus = "ready" | "no_telemetry" | "skipped" | "failed";
export interface RuleValue { path: string; label: string; text: string; origin: "report" | "ioc" | "generic" | "user" }
export interface RuleNumbers { threshold: number; window_minutes: number; repeat_limit_per_hour: number; basis: "report" | "default" | "user" }
export interface RuleVersion { version: number; saved_at: string; edited_by_user: boolean; note: string }
export interface DraftRule {
  id: string; finding_id: string; technique_id: string; technique_name: string; severity: Severity | null; quote: string;
  title: string; status: RuleStatus; status_note: string; logsource: string | null; logsource_label: string | null;
  flags: string[]; fidelity: "report" | "partly_generic" | "generic" | null;
  values: RuleValue[]; numbers: RuleNumbers | null; sigma: string; notes: string[];
  explanation: { summary: string; why: string; do_before_use: string[]; details: { label: string; text: string }[]; note: string } | null;
  scope: string; scope_is_own: boolean; report_scope: string;
  version: number; edited_by_user: boolean; outdated: boolean; history: RuleVersion[]; model: string; prompt_version: string; label: string;
}
export interface RuleListing {
  report_id: string; siem: string; generated: boolean; rules: DraftRule[]; confirmed: boolean; any_outdated: boolean;
  ready_count: number; can_confirm: boolean; label: string;
}
export interface RulePatch { values?: Record<string, string>; threshold?: number; window_minutes?: number; repeat_limit_per_hour?: number; scope?: string }

const json = (method: string, body?: unknown): RequestInit => ({
  method, headers: body === undefined ? undefined : { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body),
});
const enc = encodeURIComponent;
export const getRules = (reportId: string) => api<RuleListing>(`/reports/${enc(reportId)}/rules`);
export const generateRules = (reportId: string) => api<RuleListing>(`/reports/${enc(reportId)}/generate`, json("POST"));
export const patchRule = (ruleId: string, body: RulePatch) => api<DraftRule>(`/rules/${enc(ruleId)}`, json("PATCH", body));
export const confirmSigma = (reportId: string) => api<{ confirmed: boolean; rule_count: number }>(`/reports/${enc(reportId)}/confirm-sigma`, json("POST"));

export const FLAG_LABEL: Record<string, { text: string; tone: string }> = {
  custom_logsource: { text: "Custom log source", tone: "medium" },
  partly_generic: { text: "Partly generic", tone: "medium" },
  generic: { text: "Generic", tone: "high" },
  low_fidelity: { text: "Low fidelity", tone: "high" },
  not_sure: { text: "Log may not be collected", tone: "medium" },
  broad_value: { text: "Broad value", tone: "medium" },
};
export const ORIGIN_LABEL: Record<string, string> = { report: "from the report", ioc: "report indicator", generic: "generic", user: "edited by you" };
