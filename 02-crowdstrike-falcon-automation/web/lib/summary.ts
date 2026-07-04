// -----------------------------------------------------------------------------
// AI summary — optional Claude pass with a deterministic template fallback.
//
// Framing (this is the interview talking point): the AI DRAFTS the human-
// readable write-up to save analyst time. A human still validates severity and
// exploitability. AI accelerates the analysis, it does not make the call — and
// with no API key the pipeline still runs on the deterministic template, so it
// never depends on the model being up.
// -----------------------------------------------------------------------------
import type { Finding } from "./types";

/** Deterministic, no-dependency draft. This is the offline demo path. */
export function templateSummary(f: Finding): string {
  if (f.kind === "detection") {
    return (
      `${f.severity} EDR detection on ${f.asset} (${f.ip}). ` +
      `MITRE ATT&CK: ${f.mitre_tactic} / ${f.mitre_technique}. ` +
      `Process '${f.process}' run by '${f.user}'. ${f.description} ` +
      `Recommended action: ${f.remediation}`
    );
  }
  return (
    `${f.severity} vulnerability ${f.cve} (CVSS ${f.score}) on ` +
    `${f.asset} (${f.ip}). ${f.description} ` +
    `Recommended action: ${f.remediation}`
  );
}

export function aiMode(): "claude" | "template" {
  return process.env.ANTHROPIC_API_KEY ? "claude" : "template";
}

/**
 * Draft a short risk summary. If ANTHROPIC_API_KEY is set we ask Claude
 * (latest Sonnet); otherwise we fall back to the template. Any error at all
 * (missing SDK, network, quota) falls back too — the pipeline never crashes.
 */
export async function aiSummary(f: Finding): Promise<string> {
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) return templateSummary(f);
  try {
    // Lazy import via a computed specifier so the offline demo builds and runs
    // with NO @anthropic-ai/sdk installed (mirrors the Python lazy-import).
    // To enable live Claude: `npm i @anthropic-ai/sdk` and set ANTHROPIC_API_KEY.
    const spec = ["@anthropic-ai", "sdk"].join("/");
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const mod: any = await import(/* webpackIgnore: true */ spec).catch(
      () => null,
    );
    if (!mod) return templateSummary(f);
    const Anthropic = mod.default;
    const client = new Anthropic({ apiKey });

    const context =
      f.kind === "detection"
        ? `EDR detection. MITRE ${f.mitre_tactic} / ${f.mitre_technique}. ` +
          `Process: ${f.process}. Cmdline: ${f.cmdline}. Host: ${f.asset}.`
        : `Spotlight vulnerability ${f.cve} (CVSS ${f.score}) on ${f.asset}. ` +
          `${f.description}`;

    const msg = await client.messages.create({
      model: "claude-sonnet-4-6",
      max_tokens: 180,
      messages: [
        {
          role: "user",
          content:
            "You are a SOC analyst writing a Jira ticket. In 2 sentences, " +
            "explain the business risk and the single most important next " +
            "action. Be specific and do not invent facts.\n\n" +
            `Finding: ${context}`,
        },
      ],
    });
    const block = msg.content[0];
    if (block && block.type === "text") return block.text.trim();
    return templateSummary(f);
  } catch (e) {
    const name = e instanceof Error ? e.constructor.name : "Error";
    return `${templateSummary(f)}  (AI fallback: ${name})`;
  }
}
