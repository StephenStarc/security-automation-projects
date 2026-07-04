"use client";

import { useEffect, useRef, useState, type CSSProperties } from "react";
import type {
  RunResult,
  Ticket,
  ProcessedFinding,
  Severity,
  OnlyFilter,
} from "@/lib/types";

// inline styles that carry CSS custom properties (e.g. --c) need a cast
const sv = (v: Record<string, string | number>) => v as CSSProperties;

// -----------------------------------------------------------------------------
// display helpers
// -----------------------------------------------------------------------------
const SEV_META: Record<Severity, { color: string; short: string }> = {
  Critical: { color: "var(--sev-critical)", short: "CRIT" },
  High: { color: "var(--sev-high)", short: "HIGH" },
  Medium: { color: "var(--sev-medium)", short: "MED" },
  Low: { color: "var(--sev-low)", short: "LOW" },
  Info: { color: "var(--sev-info)", short: "INFO" },
};

const SEVERITIES: Severity[] = ["Info", "Low", "Medium", "High", "Critical"];
const SOURCES: { value: OnlyFilter; label: string }[] = [
  { value: "both", label: "Both" },
  { value: "detections", label: "EDR" },
  { value: "vulnerabilities", label: "Spotlight" },
];
const STAGE_NAMES = [
  "Ingest",
  "Normalize",
  "Triage",
  "Fingerprint",
  "Jira",
  "Slack",
  "Report",
];

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function stageMeta(i: number, r: RunResult): string {
  switch (i) {
    case 0:
      return `${r.counts.processed} events`;
    case 1:
      return `1 schema`;
    case 2:
      return `≥ ${r.minSeverity}`;
    case 3:
      return `${r.counts.processed} keyed`;
    case 4:
      return `+${r.counts.created} / ~${r.counts.updated}`;
    case 5:
      return `${r.counts.alerted} paged`;
    default:
      return `.md ready`;
  }
}

// count-up on value change (from 0), respects reduced motion
function CountUp({ value }: { value: number }) {
  const [n, setN] = useState(0);
  const raf = useRef(0);
  useEffect(() => {
    const reduce =
      typeof window !== "undefined" &&
      window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    if (reduce) {
      setN(value);
      return;
    }
    const dur = 520;
    let start = 0;
    const tick = (t: number) => {
      if (!start) start = t;
      const p = Math.min(1, (t - start) / dur);
      const eased = 1 - Math.pow(1 - p, 3);
      setN(Math.round(value * eased));
      if (p < 1) raf.current = requestAnimationFrame(tick);
    };
    raf.current = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf.current);
  }, [value]);
  return <>{n}</>;
}

// -----------------------------------------------------------------------------
export default function Dashboard() {
  const [only, setOnly] = useState<OnlyFilter>("both");
  const [minSeverity, setMinSeverity] = useState<Severity>("Low");
  const [running, setRunning] = useState(false);
  const [activeStage, setActiveStage] = useState(-1);
  const [result, setResult] = useState<RunResult | null>(null);
  const [board, setBoard] = useState<Ticket[]>([]);
  const [runCount, setRunCount] = useState(0);
  const [clock, setClock] = useState("--:--:-- UTC");

  // live UTC clock
  useEffect(() => {
    const fmt = () => {
      const d = new Date();
      const p = (x: number) => String(x).padStart(2, "0");
      setClock(
        `${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} UTC`,
      );
    };
    fmt();
    const t = setInterval(fmt, 1000);
    return () => clearInterval(t);
  }, []);

  // hydrate the Jira board from the server store on load
  useEffect(() => {
    fetch("/api/state")
      .then((r) => r.json())
      .then((d) => setBoard(d.tickets ?? []))
      .catch(() => {});
  }, []);

  async function run() {
    if (running) return;
    setRunning(true);
    setActiveStage(0);
    const pending = fetch("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      // send the current board so de-dup survives a serverless cold start
      body: JSON.stringify({ only, minSeverity, tickets: board }),
    }).then((r) => r.json() as Promise<RunResult>);

    for (let i = 0; i < STAGE_NAMES.length; i++) {
      setActiveStage(i);
      await sleep(150);
    }
    const res = await pending;
    setActiveStage(STAGE_NAMES.length);
    setResult(res);
    setBoard(res.tickets);
    setRunCount((c) => c + 1);
    setRunning(false);
  }

  async function reset() {
    await fetch("/api/reset", { method: "POST" }).catch(() => {});
    setResult(null);
    setBoard([]);
    setRunCount(0);
    setActiveStage(-1);
  }

  function downloadReport() {
    if (!result) return;
    const blob = new Blob([result.report], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "triage_report.md";
    a.click();
    URL.revokeObjectURL(url);
  }

  const c = result?.counts;
  const mitre = result
    ? Array.from(
        new Set(
          result.findings
            .filter((f) => f.kind === "detection")
            .map((f) => `${f.mitre_tactic}||${f.mitre_technique}`),
        ),
      )
    : [];

  return (
    <main className="relative z-10 mx-auto max-w-[1440px] px-5 py-7 md:px-8">
      {/* ── HEADER ─────────────────────────────────────────────── */}
      <header className="flex flex-wrap items-start justify-between gap-5">
        <div className="flex items-center gap-4">
          <div
            className="grid h-12 w-12 place-items-center rounded-xl border font-display text-2xl font-bold"
            style={{
              borderColor: "var(--brand)",
              color: "var(--brand-2)",
              background: "color-mix(in srgb, var(--brand) 12%, transparent)",
              boxShadow: "0 0 26px -6px var(--brand)",
            }}
          >
            ◢
          </div>
          <div>
            <h1
              className="font-display text-2xl font-bold leading-none tracking-wide md:text-[26px]"
              style={{ color: "var(--txt-bright)" }}
            >
              FALCON<span style={{ color: "var(--brand)" }}>//</span>OPS
            </h1>
            <p className="mt-1.5 text-[12.5px]" style={{ color: "var(--txt-dim)" }}>
              CrowdStrike Falcon → triage → de-dup →{" "}
              <span style={{ color: "var(--txt)" }}>Jira</span> +{" "}
              <span style={{ color: "var(--txt)" }}>Slack</span> · SOC automation
              console
            </p>
          </div>
        </div>

        <div className="flex flex-col items-end gap-2">
          <div className="flex flex-wrap items-center justify-end gap-x-4 gap-y-1.5">
            <span className="led mock">
              <b />
              FALCON·MOCK
            </span>
            <span className="led mock">
              <b />
              JIRA·MOCK
            </span>
            <span className="led mock">
              <b />
              SLACK·MOCK
            </span>
          </div>
          <div className="flex items-center gap-3">
            <span
              className="chip"
              title="AI summary mode: set ANTHROPIC_API_KEY to switch from the deterministic template draft to a live Claude draft."
            >
              AI:{" "}
              <span
                style={{
                  color:
                    result?.aiMode === "claude"
                      ? "var(--ok)"
                      : "var(--txt-dim)",
                }}
              >
                {result?.aiMode === "claude" ? "CLAUDE" : "TEMPLATE"}
              </span>
            </span>
            <span className="font-mono text-[12px] tabular" style={{ color: "var(--txt-dim)" }}>
              {clock}
            </span>
          </div>
        </div>
      </header>

      {/* ── CONTROL BAR ────────────────────────────────────────── */}
      <section className="panel bracketed panel-pad mt-6">
        <div className="flex flex-wrap items-end justify-between gap-5">
          <div className="flex flex-wrap items-end gap-6">
            <div>
              <div className="eyebrow mb-2">Source</div>
              <div className="seg">
                {SOURCES.map((s) => (
                  <button
                    key={s.value}
                    className="seg-item"
                    data-active={only === s.value}
                    onClick={() => setOnly(s.value)}
                    disabled={running}
                  >
                    {s.label}
                  </button>
                ))}
              </div>
            </div>
            <div>
              <div className="eyebrow mb-2">Min severity</div>
              <div className="seg">
                {SEVERITIES.map((s) => (
                  <button
                    key={s}
                    className="seg-item"
                    data-active={minSeverity === s}
                    onClick={() => setMinSeverity(s)}
                    disabled={running}
                  >
                    {s}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <button className="btn btn-primary" onClick={run} disabled={running}>
              {running ? "▶ Running…" : "▶ Run pipeline"}
            </button>
            <button
              className="btn"
              onClick={reset}
              disabled={running || (!result && board.length === 0)}
            >
              ⟲ Reset
            </button>
          </div>
        </div>

        {/* CLI echo — the controls map 1:1 to the real script's flags */}
        <div
          className="mono-block mt-4 flex items-center gap-2"
          style={{ color: "var(--txt-dim)" }}
        >
          <span style={{ color: "var(--brand-2)" }}>$</span>
          <span>
            python3 falcon_to_jira.py --only{" "}
            <span style={{ color: "var(--txt-bright)" }}>{only}</span>{" "}
            --min-severity{" "}
            <span style={{ color: "var(--txt-bright)" }}>{minSeverity}</span>
          </span>
        </div>
      </section>

      {/* ── PIPELINE ───────────────────────────────────────────── */}
      <section className="panel panel-pad mt-5">
        <div className="eyebrow mb-3">Pipeline</div>
        <div className="flex items-stretch gap-1.5 overflow-x-auto pb-1">
          {STAGE_NAMES.map((name, i) => {
            const state = i < activeStage ? "done" : i === activeStage ? "active" : "idle";
            return (
              <div key={name} className="flex items-center gap-1.5" style={{ flex: 1 }}>
                <div className="stage" data-state={state}>
                  <div className="s-name">{name}</div>
                  <div className="s-meta">
                    {state === "done" && result ? stageMeta(i, result) : "—"}
                  </div>
                </div>
                {i < STAGE_NAMES.length - 1 && (
                  <div className="stage-conn" data-on={i < activeStage} />
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* ── STATS ──────────────────────────────────────────────── */}
      {c && (
        <section
          key={`stats-${result?.ranAt}`}
          className="mt-5 grid grid-cols-2 gap-4 lg:grid-cols-4"
        >
          <StatCard label="Findings" value={c.processed} sub={`${c.detections} EDR · ${c.vulnerabilities} CVE`} color="var(--txt-bright)" />
          <StatCard label="Tickets created" value={c.created} sub="new this run" color="var(--ok)" />
          <StatCard label="De-duplicated" value={c.updated} sub="commented, not re-created" color="var(--dedup)" />
          <StatCard label="Slack pages" value={c.alerted} sub="new critical EDR" color="var(--sev-critical)" />
        </section>
      )}

      {/* idempotency banner — the money shot on the 2nd run */}
      {c && c.updated > 0 && (
        <div className="banner-dedup rise mt-4 flex items-start gap-3" style={{ animationDelay: "60ms" }}>
          <span style={{ color: "var(--dedup)", fontSize: 18, lineHeight: 1 }}>◆</span>
          <div className="text-[13px] leading-relaxed">
            <b>Idempotent re-run.</b> Matched{" "}
            <b style={{ color: "var(--dedup)" }}>{c.updated}</b> existing tickets
            by fingerprint (host + technique + process / host + CVE) —{" "}
            <b style={{ color: "var(--ok)" }}>0 duplicates created</b>. Each was
            commented instead. Re-running never duplicates.
          </div>
        </div>
      )}
      {c && c.updated === 0 && runCount === 1 && (
        <div className="mt-4 text-[12.5px]" style={{ color: "var(--txt-dim)" }}>
          <span style={{ color: "var(--brand-2)" }}>›</span> Tip: press{" "}
          <b style={{ color: "var(--txt)" }}>Run pipeline</b> again — the second
          run comments on these tickets instead of creating duplicates
          (idempotency).
        </div>
      )}

      {/* ── MAIN GRID ──────────────────────────────────────────── */}
      <div className="mt-5 grid gap-5 lg:grid-cols-[1.55fr_1fr]">
        {/* triage feed */}
        <section className="panel">
          <div className="panel-head">
            <span className="eyebrow">Triage feed</span>
            <span className="font-mono text-[11px]" style={{ color: "var(--txt-faint)" }}>
              {result ? `${result.findings.length} findings · sorted by severity` : "idle"}
            </span>
          </div>
          <div className="panel-pad flex flex-col gap-3">
            {!result && (
              <div className="grid place-items-center py-16 text-center">
                <div className="font-display text-lg" style={{ color: "var(--txt-dim)" }}>
                  Pipeline idle
                </div>
                <p className="mt-2 max-w-sm text-[13px]" style={{ color: "var(--txt-faint)" }}>
                  Press <b style={{ color: "var(--txt)" }}>Run pipeline</b> to ingest
                  Falcon EDR detections + Spotlight CVEs, triage them, and open Jira
                  tickets.
                </p>
              </div>
            )}
            {result?.findings.map((f, i) => (
              <FindingCard
                key={`${result.ranAt}-${f.ticketKey}-${i}`}
                f={f}
                delay={i * 55}
                aiMode={result.aiMode}
              />
            ))}
          </div>
        </section>

        {/* right rail */}
        <aside className="flex flex-col gap-5">
          {/* MITRE */}
          <section className="panel">
            <div className="panel-head">
              <span className="eyebrow">MITRE ATT&CK</span>
              <span className="font-mono text-[11px]" style={{ color: "var(--txt-faint)" }}>
                {mitre.length} techniques
              </span>
            </div>
            <div className="panel-pad">
              {mitre.length === 0 ? (
                <p className="text-[12.5px]" style={{ color: "var(--txt-faint)" }}>
                  No EDR detections in this run.
                </p>
              ) : (
                <div className="flex flex-col gap-2">
                  {mitre.map((m) => {
                    const [tactic, technique] = m.split("||");
                    return (
                      <div key={m} className="flex items-center gap-2">
                        <span
                          className="font-mono text-[10.5px]"
                          style={{ color: "var(--brand-2)", minWidth: 118 }}
                        >
                          {tactic}
                        </span>
                        <span className="text-[12.5px]" style={{ color: "var(--txt)" }}>
                          {technique}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </section>

          {/* Slack */}
          <section className="panel">
            <div className="panel-head">
              <span className="eyebrow">
                Slack ·{" "}
                <span style={{ color: "var(--slack)" }}>#soc-oncall</span>
              </span>
              <span className="font-mono text-[11px]" style={{ color: "var(--txt-faint)" }}>
                {result?.slackAlerts.length ?? 0} paged
              </span>
            </div>
            <div className="panel-pad flex flex-col gap-2">
              {!result || result.slackAlerts.length === 0 ? (
                <p className="text-[12.5px]" style={{ color: "var(--txt-faint)" }}>
                  No new critical EDR detections — no page. (Latent CVEs never
                  page; avoids alert fatigue.)
                </p>
              ) : (
                result.slackAlerts.map((a, i) => (
                  <div
                    key={i}
                    className="rounded-lg border p-2.5 text-[12px] leading-snug"
                    style={{
                      borderColor: "color-mix(in srgb, var(--sev-critical) 40%, transparent)",
                      background: "color-mix(in srgb, var(--sev-critical) 8%, transparent)",
                      color: "var(--txt)",
                    }}
                  >
                    🚨 {a.replace(":rotating_light:", "").trim()}
                  </div>
                ))
              )}
            </div>
          </section>

          {/* Jira board */}
          <section className="panel">
            <div className="panel-head">
              <span className="eyebrow">Jira board · SEC</span>
              <span className="font-mono text-[11px]" style={{ color: "var(--txt-faint)" }}>
                {board.length} tickets
              </span>
            </div>
            <div className="panel-pad flex flex-col gap-1.5">
              {board.length === 0 ? (
                <p className="text-[12.5px]" style={{ color: "var(--txt-faint)" }}>
                  Empty. Tickets appear here as the pipeline creates them.
                </p>
              ) : (
                [...board]
                  .sort((a, b) => a.key.localeCompare(b.key))
                  .map((t) => (
                    <div
                      key={t.key}
                      className="flex items-center gap-2.5 rounded-lg border px-2.5 py-2"
                      style={{ borderColor: "var(--line)", background: "var(--panel-2)" }}
                    >
                      <span
                        className="sev-dot"
                        style={sv({ "--c": SEV_META[t.severity].color })}
                      />
                      <span className="font-mono text-[12px]" style={{ color: "var(--txt-bright)" }}>
                        {t.key}
                      </span>
                      <span
                        className="flex-1 truncate text-[12px]"
                        style={{ color: "var(--txt-dim)" }}
                        title={t.summary}
                      >
                        {t.summary}
                      </span>
                      {t.comments.length > 0 && (
                        <span
                          className="font-mono text-[10.5px]"
                          style={{ color: "var(--dedup)" }}
                          title={`${t.comments.length} de-dup comment(s)`}
                        >
                          💬{t.comments.length}
                        </span>
                      )}
                    </div>
                  ))
              )}
            </div>
          </section>
        </aside>
      </div>

      {/* ── TERMINAL OUTPUT ────────────────────────────────────── */}
      <section className="panel mt-5">
        <div className="panel-head">
          <span className="eyebrow">Pipeline output · stdout</span>
          <button
            className="font-mono text-[11px]"
            style={{ color: result ? "var(--brand-2)" : "var(--txt-faint)", background: "none", border: 0, cursor: result ? "pointer" : "default" }}
            onClick={downloadReport}
            disabled={!result}
          >
            ↓ download triage_report.md
          </button>
        </div>
        <div className="panel-pad">
          <div className="terminal">
            {!result ? (
              <span style={{ color: "var(--txt-faint)" }}>
                {"// awaiting run — output mirrors `python3 falcon_to_jira.py`"}
              </span>
            ) : (
              result.log.map((line, i) => <LogLine key={i} line={line} />)
            )}
          </div>
        </div>
      </section>

      {/* ── FOOTER ─────────────────────────────────────────────── */}
      <footer className="mt-6 flex flex-wrap items-center justify-between gap-3 text-[11.5px]" style={{ color: "var(--txt-faint)" }}>
        <span>
          Mock data in CrowdStrike&apos;s real API format · flips to live
          Falcon / Jira / Slack with env vars.
        </span>
        <span className="font-mono">reference engine: falcon_to_jira.py</span>
      </footer>
    </main>
  );
}

// -----------------------------------------------------------------------------
function StatCard({
  label,
  value,
  sub,
  color,
}: {
  label: string;
  value: number;
  sub: string;
  color: string;
}) {
  return (
    <div className="stat rise" style={sv({ "--c": color })}>
      <div className="s-accent" />
      <div className="s-label">{label}</div>
      <div className="s-num" style={{ color }}>
        <CountUp value={value} />
      </div>
      <div className="s-sub">{sub}</div>
    </div>
  );
}

function FindingCard({
  f,
  delay,
  aiMode,
}: {
  f: ProcessedFinding;
  delay: number;
  aiMode: "claude" | "template";
}) {
  const sev = SEV_META[f.severity];
  const isDet = f.kind === "detection";
  return (
    <article
      className="finding rise"
      style={sv({ "--c": sev.color, animationDelay: `${delay}ms` })}
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="chip chip-sev" style={sv({ "--c": sev.color })}>
          <span className="sev-dot" style={sv({ "--c": sev.color })} />
          {f.severity}
        </span>
        <span
          className="chip"
          style={{
            color: isDet ? "var(--brand-2)" : "var(--sev-low)",
            borderColor: isDet
              ? "color-mix(in srgb, var(--brand-2) 40%, transparent)"
              : "color-mix(in srgb, var(--sev-low) 40%, transparent)",
          }}
        >
          {isDet ? "EDR DETECTION" : "SPOTLIGHT CVE"}
        </span>
        <div className="flex-1" />
        <span className={`badge ${f.action === "created" ? "badge-created" : "badge-updated"}`}>
          {f.action === "created" ? "CREATED" : "DE-DUP"} · {f.ticketKey}
        </span>
      </div>

      <h3 className="f-title mt-2.5">{f.title}</h3>

      <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11.5px]" style={{ color: "var(--txt-dim)" }}>
        <span>◈ {f.asset}</span>
        {f.ip && <span>{f.ip}</span>}
        {f.platform && <span>{f.platform}</span>}
        <span style={{ color: "var(--txt-faint)" }}>· priority {f.jira_priority}</span>
      </div>

      {/* MITRE (detections) or CVE (vulns) */}
      {isDet ? (
        <div className="mt-2.5 flex flex-wrap gap-2">
          <span className="chip">🎯 {f.mitre_tactic}</span>
          <span className="chip" style={{ color: "var(--txt-bright)" }}>
            {f.mitre_technique}
          </span>
          {f.user && <span className="chip">user: {f.user}</span>}
        </div>
      ) : (
        <div className="mt-2.5 flex flex-wrap gap-2">
          <span className="chip" style={{ color: "var(--txt-bright)" }}>{f.cve}</span>
          <span className="chip">CVSS {f.score}</span>
        </div>
      )}

      {isDet && f.cmdline && (
        <div className="mono-block mt-2.5">
          <span style={{ color: "var(--txt-faint)" }}>{f.process} $ </span>
          {f.cmdline}
        </div>
      )}

      <div className="mt-3 flex items-center gap-2">
        <span
          className="font-mono text-[9.5px] tracking-wide"
          style={{ color: aiMode === "claude" ? "var(--ok)" : "var(--txt-faint)" }}
          title="AI drafts the write-up to save analyst time; a human validates. Deterministic template when no API key."
        >
          {aiMode === "claude" ? "◇ AI-DRAFTED" : "◇ AI DRAFT · TEMPLATE FALLBACK"}
        </span>
      </div>
      <p className="summary-box mt-1.5">{f.summaryBody}</p>
    </article>
  );
}

function LogLine({ line }: { line: string }) {
  let cls = "";
  if (line.startsWith("[falcon]")) cls = "t-falcon";
  else if (line.startsWith("[jira]")) cls = "t-jira";
  else if (line.startsWith("[slack]")) cls = "t-slack";
  else if (line.startsWith("===")) cls = "t-bar";
  else if (line.trimStart().startsWith("+")) cls = "t-created";
  else if (line.trimStart().startsWith("~")) cls = "t-updated";
  return <div className={cls}>{line || " "}</div>;
}
