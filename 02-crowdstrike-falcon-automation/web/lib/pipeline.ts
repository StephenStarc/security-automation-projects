// -----------------------------------------------------------------------------
// The Falcon -> Triage pipeline, ported 1:1 from falcon_to_jira.py.
// Server-side only (uses node:crypto for the fingerprint hash).
// -----------------------------------------------------------------------------
import { createHash } from "node:crypto";
import type { Finding, Severity, Kind } from "./types";

export const SEVERITY_RANK: Record<Severity, number> = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
  Info: 0,
};

// Map Falcon severity -> Jira priority. A business decision — in a real
// deployment you'd confirm this mapping with the team, not hard-code it.
export const SEVERITY_TO_JIRA_PRIORITY: Record<Severity, string> = {
  Critical: "Highest",
  High: "High",
  Medium: "Medium",
  Low: "Low",
  Info: "Lowest",
};

// Spotlight reports severity UPPERCASE; EDR uses max_severity_displayname.
const SPOTLIGHT_SEVERITY: Record<string, Severity> = {
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
  NONE: "Info",
  UNKNOWN: "Info",
};

/** Coerce any Falcon severity spelling into our canonical vocabulary. */
export function normSeverity(value?: string | null): Severity {
  if (!value) return "Info";
  const key = value.trim();
  if (key in SEVERITY_RANK) return key as Severity;
  const up = key.toUpperCase();
  if (up in SPOTLIGHT_SEVERITY) return SPOTLIGHT_SEVERITY[up];
  return (key.charAt(0).toUpperCase() + key.slice(1).toLowerCase()) as Severity;
}

const DETECTION_REMEDIATION =
  "Isolate the host, kill the offending process, and review the parent " +
  "process chain for initial access.";

/** Falcon EDR detections (/detects/.../summaries) -> common schema. */
export function normalizeDetections(raw: {
  resources?: Array<Record<string, unknown>>;
}): Finding[] {
  const findings: Finding[] = [];
  for (const r of raw.resources ?? []) {
    const device = (r.device ?? {}) as Record<string, unknown>;
    const host = (device.hostname as string) ?? null;
    const ip = (device.local_ip as string) ?? null;
    const behaviors = (r.behaviors ?? []) as Array<Record<string, unknown>>;
    // A detection can carry multiple behaviors; each is its own finding so the
    // MITRE tactic/technique stays attached to the thing that fired.
    for (const b of behaviors) {
      const tactic = (b.tactic as string) ?? "Unknown";
      const technique = (b.technique as string) ?? "Unknown";
      const techId = (b.technique_id as string) ?? "";
      findings.push({
        source: "falcon_edr",
        kind: "detection",
        asset: host,
        ip,
        platform: (device.platform_name as string) ?? "",
        cve: null,
        title: `${(b.display_name as string) ?? technique} on ${host}`,
        severity: normSeverity(r.max_severity_displayname as string),
        score: (b.severity as number) ?? null,
        mitre_tactic: tactic,
        mitre_technique: techId ? `${technique} (${techId})` : technique,
        mitre_technique_id: techId,
        process: (b.filename as string) ?? "",
        cmdline: (b.cmdline as string) ?? "",
        user: (b.user_name as string) ?? "",
        description: (b.description as string) ?? "",
        remediation: DETECTION_REMEDIATION,
        native_id: (r.detection_id as string) ?? null,
      });
    }
  }
  return findings;
}

/** Falcon Spotlight vulnerabilities (/spotlight/...) -> common schema. */
export function normalizeSpotlight(raw: {
  resources?: Array<Record<string, unknown>>;
}): Finding[] {
  const findings: Finding[] = [];
  for (const r of raw.resources ?? []) {
    const cve = (r.cve ?? {}) as Record<string, unknown>;
    const host = (r.host_info ?? {}) as Record<string, unknown>;
    const apps = (r.apps ?? []) as Array<Record<string, unknown>>;
    const app = (apps[0] ?? {}) as Record<string, unknown>;
    const product = (app.product_name_version as string) ?? "";
    const remediation =
      ((app.remediation as Record<string, unknown>)?.action as string) ?? "";
    findings.push({
      source: "falcon_spotlight",
      kind: "vulnerability",
      asset: (host.hostname as string) ?? null,
      ip: (host.local_ip as string) ?? null,
      platform: (host.platform as string) ?? "",
      cve: (cve.id as string) ?? null,
      title: `${cve.id}: ${product}`,
      severity: normSeverity(cve.severity as string),
      score: (cve.base_score as number) ?? null,
      mitre_tactic: null,
      mitre_technique: null,
      mitre_technique_id: null,
      process: null,
      cmdline: null,
      user: null,
      description: (cve.description as string) ?? "",
      remediation,
      native_id: (r.id as string) ?? null,
    });
  }
  return findings;
}

/**
 * Stable ID for de-dup / idempotency.
 *   detection     -> (asset, technique_id, process)  — same TTP on same host
 *   vulnerability -> (asset, CVE)                     — same CVE on same host
 * Deliberately NOT the vendor's detection_id: that changes every re-fire,
 * which would defeat de-dup. We key on the real-world identity of the problem.
 */
export function fingerprint(f: Finding): string {
  let key: string;
  let prefix: string;
  if (f.kind === "detection") {
    key = `det|${f.asset}|${f.mitre_technique_id}|${f.process}`.toLowerCase();
    prefix = "FALCON-DET-";
  } else {
    key = `vuln|${f.asset}|${f.cve}`.toLowerCase();
    prefix = "FALCON-VULN-";
  }
  return prefix + createHash("sha1").update(key).digest("hex").slice(0, 10);
}

/** Rank, filter by min-severity, attach fingerprint + Jira priority, sort. */
export function triage(findings: Finding[], minSeverity: Severity): Finding[] {
  const floor = SEVERITY_RANK[minSeverity] ?? 0;
  const kept: Finding[] = [];
  for (const f of findings) {
    const rank = SEVERITY_RANK[f.severity] ?? 0;
    if (rank < floor) continue;
    f.fingerprint = fingerprint(f);
    f.jira_priority = SEVERITY_TO_JIRA_PRIORITY[f.severity] ?? "Medium";
    kept.push(f);
  }
  // Highest severity first; detections above vulns at equal severity (an
  // active intrusion outranks a latent CVE).
  kept.sort((a, b) => {
    const ra = SEVERITY_RANK[a.severity] ?? 0;
    const rb = SEVERITY_RANK[b.severity] ?? 0;
    if (rb !== ra) return rb - ra;
    const da: number = a.kind === "detection" ? 1 : 0;
    const db: number = b.kind === "detection" ? 1 : 0;
    return db - da;
  });
  return kept;
}

export type { Finding, Severity, Kind };
