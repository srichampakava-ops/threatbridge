// Results, Stage B: SIEM rules (Part 4b step 1 endpoints, Wazuh only).
import { API_BASE, api, downloadFile } from "./api";

export interface SiemRuleLine { id: number; level: number; role: string; frequency?: number | null; timeframe?: number | null; ignore?: number | null }
export interface SiemItem {
  id: string; sigma_rule_id: string; finding_id: string; technique_id: string; title: string;
  status: "ready" | "failed"; status_note: string; label: "fully" | "partly" | "failed";
  notes: string[]; outdated: boolean; version: number; quote: string;
  xml: string | null; rules: SiemRuleLine[]; tag: string;
  // Splunk and Elastic items (converted by code): the rule text and what kind it is.
  artifact?: string | null; artifact_kind?: "splunk_conf" | "kibana_rule" | "kql_query" | "aql_query" | null; name?: string | null;
}
export interface SiemListing {
  report_id: string; siem: string; sigma_confirmed: boolean; converted: boolean;
  rule_id_start: number | null; next_free_id: number | null; id_range: [number, number] | null; id_ok: boolean; id_problem: string | null;
  items: SiemItem[]; xml_all: string | null; any_outdated: boolean; label: string;
  artifact_all?: string | null; artifact_file?: string;
}

const json = (method: string, body?: unknown): RequestInit => ({
  method, headers: body === undefined ? undefined : { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body),
});
const enc = encodeURIComponent;
export const getSiemRules = (reportId: string) => api<SiemListing>(`/reports/${enc(reportId)}/siem-rules`);
export const convertSiem = (reportId: string, start?: number) =>
  api<SiemListing>(`/reports/${enc(reportId)}/convert`, json("POST", start === undefined ? undefined : { wazuh_rule_id_start: start }));
export const putSiemStart = (reportId: string, start: number) =>
  api<SiemListing>(`/reports/${enc(reportId)}/siem-settings`, json("PUT", { wazuh_rule_id_start: start }));

export const BUILT_SIEMS = ["wazuh", "splunk", "elastic", "sentinel", "qradar"];
export const ARTIFACT_WORDS: Record<string, { show: string; hide: string; all: string; what: string }> = {
  wazuh: { show: "Show Wazuh XML", hide: "Hide Wazuh XML", all: "Download Wazuh XML", what: "rules" },
  splunk: { show: "Show Splunk search", hide: "Hide Splunk search", all: "Download Splunk searches", what: "searches" },
  elastic: { show: "Show Kibana rule", hide: "Hide Kibana rule", all: "Download Elastic rules", what: "rules" },
  sentinel: { show: "Show Sentinel query", hide: "Hide Sentinel query", all: "Download Sentinel rules", what: "rules" },
  qradar: { show: "Show QRadar search", hide: "Hide QRadar search", all: "Download QRadar searches", what: "searches" },
};

export const CONVERSION_TAG: Record<string, { text: string; tone: string }> = {
  fully: { text: "fully converted", tone: "ok" },
  partly: { text: "partly converted", tone: "medium" },
  failed: { text: "failed", tone: "high" },
};

// Downloads are plain links: the backend sends the file with a download header.
export const downloadAllUrl = (reportId: string) => `${API_BASE}/reports/${enc(reportId)}/siem-rules/download`;
export const downloadZipUrl = (reportId: string) => `${API_BASE}/reports/${enc(reportId)}/siem-rules/download.zip`;
export const downloadOneUrl = (itemId: string) => `${API_BASE}/siem-rules/${enc(itemId)}/download`;

// Deploy to Wazuh (Part 4b step 2). Credentials are sent once and never kept here.
export interface DeployStep { name: string; ok: boolean; note: string }
export interface DeployResult {
  report_id: string; status: "restarted" | "uploaded_validated" | "rolled_back" | "needs_manual" | "failed";
  message: string; steps: DeployStep[]; tls_verified: boolean; file_name: string; restart_requested: boolean;
  rule_ids: number[]; not_deployed: string[]; label: string;
}
export const deployWazuh = (reportId: string, body: { url: string; username: string; password: string; restart: boolean; confirm: boolean }) =>
  api<DeployResult>(`/reports/${enc(reportId)}/deploy/wazuh`, json("POST", body));

// The permanent record of every deploy attempt (no password or key is ever stored).
export interface DeploymentRecord {
  id: string; report_id: string; target_kind: string; target_host: string;
  status: "restarted" | "uploaded_validated" | "rolled_back" | "needs_manual" | "failed" | "blocked" | "created" | "validated_only";
  message: string; steps: DeployStep[]; rule_ids: (number | string)[]; file_name: string; restart_requested: boolean; tls_verified: boolean; at: string;
}
export const getDeployments = (reportId: string) => api<{ report_id: string; items: DeploymentRecord[]; label: string }>(`/reports/${enc(reportId)}/deployments`);
export const downloadEverything = (reportId: string) => downloadFile(`/reports/${enc(reportId)}/bundle.zip`, "threatbridge_everything.zip");

// Splunk, Elastic, Sentinel and QRadar share one answer shape. Secrets go in the body once and are never kept.
export interface OtherDeployResult {
  report_id: string; target_kind: string; status: "created" | "validated_only" | "needs_manual" | "failed";
  message: string; steps: DeployStep[]; tls_verified: boolean; file_name: string; names: string[]; label: string;
}
export const deployOther = (reportId: string, siemId: string, body: Record<string, string | boolean>) =>
  api<OtherDeployResult>(`/reports/${enc(reportId)}/deploy/${siemId}`, json("POST", body));

export const DEPLOY_STATUS: Record<string, { text: string; tone: string; what: string }> = {
  restarted: { text: "restarted", tone: "ok", what: "Uploaded, validated, and Wazuh was restarted. The rules are live." },
  uploaded_validated: { text: "uploaded and validated", tone: "accent", what: "Uploaded and Wazuh's check passed. Wazuh was not restarted, so the rules start after a restart." },
  rolled_back: { text: "rolled back", tone: "medium", what: "Wazuh's check failed, so the change was undone. Nothing is live." },
  needs_manual: { text: "needs manual step", tone: "medium", what: "Something must be finished by hand. The message says exactly what." },
  failed: { text: "failed", tone: "high", what: "Nothing was changed in your tool. The reason is shown." },
  created: { text: "created", tone: "ok", what: "The rules were created in your tool, switched off. Review each one, then turn it on." },
  validated_only: { text: "checked only", tone: "accent", what: "Your tool accepted the search text. Nothing was created (QRadar cannot make a rule from a file)." },
  blocked: { text: "blocked", tone: "high", what: "The address was refused for safety, so nothing was sent." },
};
