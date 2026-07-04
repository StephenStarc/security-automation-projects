// -----------------------------------------------------------------------------
// Orchestrator — the whole pipeline on one call, mirroring falcon_to_jira.py's
// run(): ingest -> normalize -> triage -> fingerprint/de-dup -> create-or-update
// Jira -> Slack alert for new Critical EDR -> markdown report artifact.
// Server-side only.
// -----------------------------------------------------------------------------
import detectionsRaw from "./mock/falcon_detections.json";
import spotlightRaw from "./mock/falcon_spotlight.json";
import { normalizeDetections, normalizeSpotlight, triage } from "./pipeline";
import { aiSummary, aiMode } from "./summary";
import { jiraStore, nextKey } from "./store";
import type {
  Finding,
  OnlyFilter,
  Severity,
  ProcessedFinding,
  Ticket,
  RunResult,
} from "./types";

type RawFalcon = { resources?: Array<Record<string, unknown>> };

const pad = (n: number) => String(n).padStart(2, "0");
const fmtDate = (d: Date) =>
  `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
const fmtUTC = (d: Date) =>
  `${fmtDate(d)} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`;

const BAR = "=".repeat(64);

export async function runPipeline(
  only: OnlyFilter,
  minSeverity: Severity,
): Promise<RunResult> {
  const now = new Date();
  const log: string[] = [];

  // --- 1. INGEST (mock) -------------------------------------------------
  log.push("[falcon] using MOCK sample_data (set FALCON_CLIENT_ID to go live)");
  let detections: Finding[] = [];
  let vulns: Finding[] = [];
  if (only === "both" || only === "detections") {
    detections = normalizeDetections(detectionsRaw as unknown as RawFalcon);
  }
  if (only === "both" || only === "vulnerabilities") {
    vulns = normalizeSpotlight(spotlightRaw as unknown as RawFalcon);
  }

  // --- 2. TRIAGE (rank, filter, fingerprint, prioritize) ----------------
  const findings = triage([...detections, ...vulns], minSeverity);
  log.push("[jira] using MOCK Jira (set JIRA_BASE_URL to go live)");

  const nDet = findings.filter((f) => f.kind === "detection").length;
  const nVuln = findings.filter((f) => f.kind === "vulnerability").length;

  const processed: ProcessedFinding[] = [];
  const slackAlerts: string[] = [];
  let created = 0;
  let updated = 0;
  let alerted = 0;

  const reportLines: string[] = [
    "# CrowdStrike Falcon Triage Report",
    `_Generated: ${fmtUTC(now)}  |  ${findings.length} findings >= ` +
      `${minSeverity} (${nDet} EDR detections, ${nVuln} Spotlight vulns)_\n`,
  ];

  // --- 3-6. AI DRAFT -> create-or-update Jira -> Slack -> report ---------
  for (const f of findings) {
    const fp = f.fingerprint as string;
    const summary = `[${f.severity}] ${f.title}`;
    const body = await aiSummary(f);

    const existing = jiraStore.get(fp);
    let action: "created" | "updated";
    let ticketKey: string;
    let slackAlerted = false;

    if (existing) {
      // Idempotent: comment, do not duplicate.
      existing.comments.push(`Still present in latest Falcon pull (${fmtDate(now)}).`);
      ticketKey = existing.key;
      action = "updated";
      updated++;
    } else {
      ticketKey = nextKey();
      const ticket: Ticket = {
        key: ticketKey,
        fingerprint: fp,
        summary,
        description: body,
        priority: f.jira_priority as string,
        status: "Open",
        created: now.toISOString(),
        comments: [],
        severity: f.severity,
        kind: f.kind,
        asset: f.asset,
      };
      jiraStore.set(fp, ticket);
      action = "created";
      created++;
      // Page on-call only for genuinely new Critical EDR detections — an
      // active intrusion, not a latent CVE. Avoids alert fatigue.
      if (f.kind === "detection" && f.severity === "Critical") {
        const alert =
          `:rotating_light: CRITICAL EDR detection ${ticketKey} on ` +
          `${f.asset} — ${f.mitre_tactic} / ${f.mitre_technique} ` +
          `(process ${f.process})`;
        slackAlerts.push(alert);
        slackAlerted = true;
        alerted++;
        log.push(`[slack] (mock) would alert #soc-oncall -> ${alert}`);
      }
    }

    const tag =
      f.kind === "detection"
        ? `MITRE ${f.mitre_tactic} / ${f.mitre_technique}`
        : `CVE ${f.cve} (CVSS ${f.score})`;
    reportLines.push(
      `- **${summary}**  (${tag}, priority ${f.jira_priority}) -> ` +
        `${action === "created" ? "CREATED  " + ticketKey : "updated  " + ticketKey}` +
        `\n  - ${body}`,
    );

    processed.push({
      ...f,
      fingerprint: fp,
      jira_priority: f.jira_priority as string,
      ticketKey,
      action,
      summaryBody: body,
      slackAlerted,
    });
  }

  // --- CLI-style summary block (echoed in the UI terminal) --------------
  log.push(BAR);
  log.push(
    `  Findings processed : ${findings.length}  (${nDet} detections, ${nVuln} vulnerabilities)`,
  );
  log.push(`  Tickets created    : ${created}`);
  log.push(`  Tickets updated    : ${updated} (de-duplicated, not re-created)`);
  log.push(`  Slack alerts fired : ${alerted} (new Critical detections)`);
  log.push(BAR);
  for (const p of processed) {
    if (p.action === "created") log.push(`  + ${p.ticketKey}  ${`[${p.severity}] ${p.title}`}`);
  }
  for (const p of processed) {
    if (p.action === "updated")
      log.push(`  ~ ${p.ticketKey}  [${p.severity}] ${p.title}  (already existed)`);
  }

  return {
    only,
    minSeverity,
    findings: processed,
    counts: {
      processed: findings.length,
      detections: nDet,
      vulnerabilities: nVuln,
      created,
      updated,
      alerted,
    },
    slackAlerts,
    tickets: [...jiraStore.values()],
    report: reportLines.join("\n"),
    log,
    ranAt: now.toISOString(),
    aiMode: aiMode(),
  };
}
