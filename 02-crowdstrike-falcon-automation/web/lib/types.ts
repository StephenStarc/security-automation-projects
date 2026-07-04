// Shared types for the Falcon -> Triage -> Jira pipeline.
// These mirror the "one common schema" the Python tool normalizes both
// Falcon EDR detections and Spotlight vulnerabilities into.

export type Severity = "Critical" | "High" | "Medium" | "Low" | "Info";
export type Kind = "detection" | "vulnerability";
export type Source = "falcon_edr" | "falcon_spotlight";
export type OnlyFilter = "both" | "detections" | "vulnerabilities";

/** A normalized finding — the unified schema both Falcon sources map into. */
export interface Finding {
  source: Source;
  kind: Kind;
  asset: string | null;
  ip: string | null;
  platform: string;
  cve: string | null;
  title: string;
  severity: Severity;
  score: number | null;
  mitre_tactic: string | null;
  mitre_technique: string | null;
  mitre_technique_id: string | null;
  process: string | null;
  cmdline: string | null;
  user: string | null;
  description: string;
  remediation: string;
  native_id: string | null;
  // attached during triage()
  fingerprint?: string;
  jira_priority?: string;
}

/** A finding after it has gone through the whole pipeline (for the UI feed). */
export interface ProcessedFinding extends Finding {
  fingerprint: string;
  jira_priority: string;
  ticketKey: string;
  action: "created" | "updated";
  summaryBody: string;
  slackAlerted: boolean;
}

/** A Jira ticket in the (mock) store — de-dup keyed by fingerprint. */
export interface Ticket {
  key: string;
  fingerprint: string;
  summary: string;
  description: string;
  priority: string;
  status: string;
  created: string;
  comments: string[];
  severity: Severity;
  kind: Kind;
  asset: string | null;
}

export interface RunCounts {
  processed: number;
  detections: number;
  vulnerabilities: number;
  created: number;
  updated: number;
  alerted: number;
}

export interface RunResult {
  only: OnlyFilter;
  minSeverity: Severity;
  findings: ProcessedFinding[];
  counts: RunCounts;
  slackAlerts: string[];
  tickets: Ticket[];
  report: string;
  log: string[];
  ranAt: string;
  aiMode: "claude" | "template";
}
