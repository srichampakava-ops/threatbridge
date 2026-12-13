// Profiles and report setup: types and calls to the backend (Part 3 endpoints).
import { api } from "./api";

export type Answer = "yes" | "no" | "not_sure";
export const ANSWER_LABEL: Record<string, string> = { yes: "Yes", no: "No", not_sure: "Not sure" };

export interface ProfileGroup { id: string; name: string; scope: string }
export interface ProfileAnswer { key: string; question: string; answer: string }
export interface ProfileFull {
  id: string; name: string; internal_ranges: string; protected_hosts: string;
  groups: ProfileGroup[]; answers: ProfileAnswer[];
}
export interface ProfileItem { id: string; name: string; groups?: ProfileGroup[] }
export interface ProfileBody { name: string; internal_ranges: string; protected_hosts: string }

// The backend reads one list of values; line breaks and semicolons become commas.
export const tidyList = (s: string) => s.split(/[\n;,]+/).map((x) => x.trim()).filter(Boolean).join(", ");

const send = (method: string, body?: unknown): RequestInit => ({
  method,
  headers: body === undefined ? undefined : { "Content-Type": "application/json" },
  body: body === undefined ? undefined : JSON.stringify(body),
});
const enc = encodeURIComponent;

export async function listProfiles(): Promise<ProfileItem[]> {
  const r = await api<ProfileItem[] | { profiles?: ProfileItem[] }>("/profiles");
  return Array.isArray(r) ? r : r?.profiles ?? [];
}
export const getProfile = (id: string) => api<ProfileFull>(`/profiles/${enc(id)}`);
export const createProfile = (b: ProfileBody) => api<ProfileFull>("/profiles", send("POST", b));
export const updateProfile = (id: string, b: ProfileBody) => api<ProfileFull>(`/profiles/${enc(id)}`, send("PUT", b));
export const deleteProfile = (id: string) => api<void>(`/profiles/${enc(id)}`, send("DELETE"));
export const addGroup = (id: string, g: { name: string; scope: string }) => api<unknown>(`/profiles/${enc(id)}/groups`, send("POST", g));
export const updateGroup = (id: string, gid: string, g: { name: string; scope: string }) => api<unknown>(`/profiles/${enc(id)}/groups/${enc(gid)}`, send("PUT", g));
export const deleteGroup = (id: string, gid: string) => api<void>(`/profiles/${enc(id)}/groups/${enc(gid)}`, send("DELETE"));
// Answer keys contain a slash (network/vpn), so each part is encoded on its own.
const keyPath = (key: string) => key.split("/").map(enc).join("/");
export const forgetAnswer = (id: string, key: string) => api<void>(`/profiles/${enc(id)}/answers/${keyPath(key)}`, send("DELETE"));

// Setup for one report.
export interface SetupQuestion {
  key: string; text: string; enable_hint: string; finding_ids: string[]; techniques: string[];
  answer: string | null; answer_source: "profile" | "report" | null;
}
// One question per action the kept HIGH findings can use (Setup asks only what the findings need).
export interface ActionAsk {
  action: string; label: string; impact: "low" | "medium" | "high"; question: string; techniques: string[]; why: string;
  choices: { key: string; label: string }[]; tool: string | null; locked_approval: boolean; reversible: boolean;
}
export interface PlaybookSetup {
  channel?: string | null; channel_target?: string | null; action_tool?: string | null; case_tool?: string | null; actions?: ActionAsk[];
}
export interface SetupResponse {
  report_id: string; siem: string; profile_id: string | null; groups: ProfileGroup[];
  questions: SetupQuestion[]; scope: string; where_to_look_label: string; where_to_look: string;
  internal_ranges: string; internal_ranges_is_default: boolean;
  needs_playbook: boolean; playbook: PlaybookSetup | null; channels: string[];
  nothing_to_generate: boolean; ready: boolean; missing: string[]; warnings: string[];
}
export interface SetupSave {
  profile_id: string | null;
  answers: Record<string, string>;
  scope?: string; where_to_look?: string; internal_ranges?: string;
  playbook?: { channel?: string; channel_target?: string; action_tool?: string; case_tool?: string; action_tools?: Record<string, string> };
}
export const getSetup = (reportId: string) => api<SetupResponse>(`/reports/${enc(reportId)}/setup`);
export const saveSetup = (reportId: string, body: SetupSave) => api<SetupResponse>(`/reports/${enc(reportId)}/setup`, send("PUT", body));
