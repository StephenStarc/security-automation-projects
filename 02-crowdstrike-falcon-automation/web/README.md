# Falcon//Ops — CrowdStrike → Jira automation dashboard

A visual **SOC operations console** for project 02. It's the same pipeline as
[`falcon_to_jira.py`](../falcon_to_jira.py) — CrowdStrike Falcon **EDR
detections** + **Spotlight vulnerabilities** → normalize → triage → fingerprint
→ **de-duplicate** → create/update **Jira** tickets → **Slack** page for new
Critical EDR — but rendered as a live dashboard instead of terminal output, so
it demos well on a screen-share.

The pipeline logic is a **faithful TypeScript port** of the Python engine (the
fingerprint hashes are byte-for-byte identical), running over the **same mock
data** in `lib/mock/`. No Python, database, or external account is needed to run
the demo.

## Run it

```bash
npm install
npm run dev
# open http://localhost:3000
```

## Demo script (what to click)

1. **Run pipeline** → 9 findings triaged, **9 Jira tickets created**, **1 Slack
   page** fires for the Critical Mimikatz/LSASS credential-dump detection.
2. **Run pipeline again** → **0 created, 9 de-duplicated.** The idempotency
   banner explains it matched every finding by fingerprint
   (`host + technique + process` for detections, `host + CVE` for vulns) — so
   re-running never makes duplicates; it comments on the existing ticket.
3. Change **Source** (`Both / EDR / Spotlight`) and **Min severity** — the CLI
   line under the controls updates to the exact `falcon_to_jira.py` flags, and
   the feed re-triages. Notice de-dup still holds because fingerprints are stable.
4. **↓ download triage_report.md** — the same markdown artifact the Python tool
   writes (the thing you'd auto-upload to Confluence/Drive).

## How it's built

| Piece | File |
| --- | --- |
| Pipeline (normalize / fingerprint / triage) | `lib/pipeline.ts` |
| Orchestrator (mirrors Python `run()`) | `lib/run.ts` |
| Mock Jira store (de-dup by fingerprint) | `lib/store.ts` |
| AI summary (template + optional Claude) | `lib/summary.ts` |
| API routes | `app/api/run`, `app/api/reset`, `app/api/state` |
| Dashboard UI | `components/Dashboard.tsx` |

The `/api/run` route runs the pipeline server-side against an in-memory Jira
store. The client also passes its current board on each run, so the de-dup /
idempotency demo stays correct even after a serverless cold start.

**AI summary:** off by default it uses a deterministic template (the offline
path). Set `ANTHROPIC_API_KEY` (and `npm i @anthropic-ai/sdk`) to switch to a
live Claude draft — the framing is *AI drafts the write-up, a human validates;
it never touches the severity/routing decision*, with a deterministic fallback
if the model is unreachable.

## Deploy to Vercel

This app lives in a subfolder, so set the **Root Directory** to
`02-crowdstrike-falcon-automation/web`.

- **Dashboard:** [vercel.com/new](https://vercel.com/new) → import
  `StephenStarc/security-automation-projects` → set Root Directory (above) →
  Deploy. Framework auto-detects as Next.js.
- **CLI:** `cd 02-crowdstrike-falcon-automation/web && npx vercel --prod`
  (first run signs you in via the browser).

## Going live with real APIs

Same as the Python tool — no code change, just env vars:
`FALCON_CLIENT_ID` / `FALCON_CLIENT_SECRET`, `JIRA_BASE_URL` / `JIRA_EMAIL` /
`JIRA_API_TOKEN`, `SLACK_WEBHOOK_URL`.

_Reference engine: [`falcon_to_jira.py`](../falcon_to_jira.py). Tech: Next.js 16,
React 19, TypeScript, Tailwind v4._
