# Project 1 — VulnScan → AI Triage → Jira Automation

Automates the daily security-ops grind: take a vulnerability scan export,
normalize it, triage by severity, **de-duplicate**, write a summary report, and
**auto-create a Jira ticket per finding** — end to end, on one command.

This is the classic Nessus/Qualys → Jira automation pattern (scheduled scan →
pull report → route to teams → create Jira jobs). It runs offline with mock data
so it can be run anywhere, and flips to real CrowdStrike/Nessus/Qualys/Jira APIs
with env vars.

---

## Run it

```bash
python3 vulnscan_to_jira.py                                  # CrowdStrike sample
python3 vulnscan_to_jira.py sample_data/nessus_findings.json # different scanner
python3 vulnscan_to_jira.py --min-severity High              # ticket High+ only
```

Run it **twice** — the second run creates **zero** new tickets and instead
comments on the existing ones. That is the idempotency / no-duplicates property.

## What it does (pipeline)

```
scan export (CrowdStrike / Nessus / Qualys JSON)
      │  normalize()      → one common schema across scanners
      ▼
   triage()              → severity rank, filter, map severity → Jira priority
      │
      ▼
   fingerprint()         → stable (asset + CVE) id  →  de-dup / idempotency
      │
      ▼
   ai_summary()          → 2-line risk summary (Claude, with safe fallback)
      │
      ▼
   Jira create_or_update → new finding = create; seen before = comment only
      │
      ▼
   triage_report.md      → the artifact you'd auto-upload to Drive/Confluence
```

## Going live (later)

```bash
# Real Jira Cloud:
export JIRA_BASE_URL="https://yourorg.atlassian.net"
export JIRA_EMAIL="you@org.com"
export JIRA_API_TOKEN="..."          # id.atlassian.com → API tokens
export JIRA_PROJECT_KEY="SEC"

# Real AI summaries:
export ANTHROPIC_API_KEY="sk-ant-..."
```

No code change needed — the script detects the env vars and switches from the
mock clients to the real REST/SDK calls.

---

_Tech: Python 3. Stdlib only for the core; `requests` for real Jira; optional
`anthropic` SDK for AI summaries. No external account needed to run the demo._
