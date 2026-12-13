export type Severity = "high" | "medium" | "low";
export type DocumentType = "report" | "attack_description";
export type SiemId = "wazuh" | "splunk" | "elastic" | "sentinel" | "qradar";
export type SoarId = "shuffle" | "n8n" | "splunk_soar" | "sentinel_playbooks" | "tines";
export type DeployStatus = "created" | "validated_only" | "export_only" | "needs_manual" | "failed";
export type ConversionLabel = "fully converted" | "partly converted" | "failed";
export type ItemStatus = "ready" | "no telemetry" | "skipped" | "failed";

export interface Flow {
  documentType: DocumentType;
  siem: SiemId;
  soar: SoarId;
  fileName: string | null;
  hasDescription: boolean;
  reportId?: string;
  jobId?: string;
}
