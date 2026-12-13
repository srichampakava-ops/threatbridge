import type { SiemId, SoarId } from "./types";

// Support levels follow the plan (section 4 and 14). Confirm per adapter when each part ships.
export const SIEMS: { id: SiemId; name: string; support: "full" | "export only"; where: string }[] = [
  { id: "wazuh", name: "Wazuh", support: "full", where: "Agent group" },
  { id: "splunk", name: "Splunk", support: "full", where: "Index" },
  { id: "elastic", name: "Elastic Security", support: "full", where: "Data view" },
  { id: "sentinel", name: "Microsoft Sentinel", support: "full", where: "Workspace and table" },
  { id: "qradar", name: "IBM QRadar", support: "export only", where: "Log source group (QRadar equivalent still to be confirmed)" },
];

export const SOARS: { id: SoarId; name: string; export: string }[] = [
  { id: "shuffle", name: "Shuffle", export: "First exporter" },
  { id: "n8n", name: "n8n", export: "Manual build" },
  { id: "splunk_soar", name: "Splunk SOAR", export: "Manual build" },
  { id: "sentinel_playbooks", name: "Sentinel Playbooks (Logic Apps)", export: "Manual build" },
  { id: "tines", name: "Tines", export: "Manual build" },
];

export const CHANNELS = ["Slack", "Teams", "Telegram", "Email", "Webhook"] as const;
