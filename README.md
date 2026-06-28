# Security Automation Projects

A suite of small, self-contained **security-operations automations**. Each one
takes a real security workflow that teams do by hand every day and automates it
end-to-end: ingest → triage → de-duplicate → report → ticket/notify.

Every project **runs offline with realistic mock data** (no accounts needed), and
flips to **real vendor APIs** with environment variables. Built against the real
API shapes of each tool so they're production-shaped, not toys.

## The projects

| # | Project | What it automates | Real tool |
|---|---------|-------------------|-----------|
| 1 | [`01-vulnscan-to-jira`](01-vulnscan-to-jira/) | Vuln scan report → AI triage → Jira tickets | CrowdStrike Spotlight / Nessus |
| 2 | [`02-crowdstrike-falcon-automation`](02-crowdstrike-falcon-automation/) | EDR detections + Spotlight vulns → triage → ticket/alert | CrowdStrike Falcon |
| 3 | [`03-defender-alert-automation`](03-defender-alert-automation/) | Defender alerts → enrich → Jira/Slack | Microsoft Defender XDR |
| 4 | [`04-aws-securityhub-to-jira`](04-aws-securityhub-to-jira/) | Cloud findings (Security Hub/GuardDuty/S3/IAM) → delta → Jira | AWS Security Hub |
| 5 | [`05-zeroday-advisory-bot`](05-zeroday-advisory-bot/) | New CVE feed → match company assets → advisory email/ticket | NVD / TheHackerNews (fully real) |

## The common pattern

```
   source (scanner / EDR / cloud / CVE feed)
        │  normalize     → one schema regardless of vendor
        ▼
     triage              → severity rank, filter, priority mapping
        │  fingerprint   → stable id → de-dup / delta (new vs. seen vs. fixed)
        ▼
   AI summary (optional) → human-readable risk note (accelerate, don't decide)
        │
        ▼
   Jira create-or-update + report/notify   → idempotent, never duplicates
```

The hard part in all of them is the same and it's the part that matters:
**de-duplication and idempotency** — run daily, two tools reporting the same
issue, re-runs — and you still get exactly one ticket per real finding, plus
auto-close when a finding is remediated.

## The architecture layers (know this for interviews)

```
SCANNERS / SENSORS        AGGREGATOR              AUTOMATION (these projects)   TICKETING
Qualys, Nessus,           AWS Security Hub        normalize → dedup/delta  →    Jira
CrowdStrike, Defender,    (one normalized inbox)  → AI summary → notify          Slack
GuardDuty, Inspector
```

- **Scanner ≠ aggregator.** Qualys/Nessus/CrowdStrike *find* issues; Security Hub
  *collects* them; this automation *routes and de-dupes* them into Jira.

## Run any project

```bash
cd 0X-project-name
python3 *.py            # runs offline on mock data
```

Real mode: `cp .env.example .env`, fill in credentials, install `requirements.txt`.

## Security note (and an interview talking point)

Secrets live in environment variables (`.env`, gitignored) — **never committed**.
There's a `.env.example` with blanks. "Secrets in the repo" is one of the most
common developer mistakes; this repo demonstrates the right habit.
