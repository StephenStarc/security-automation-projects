# Project 3 — Microsoft Defender XDR Alert Automation

Automates the SOC grind on Microsoft's stack: pull **Defender alerts** from the
Microsoft Graph Security API, **enrich** each one (affected device, user, MITRE
technique, evidence), normalize, triage by severity, **de-duplicate**, write a
summary report, **auto-create a Jira ticket per alert**, and **fire a Slack
alert** for the High/Critical ones — end to end, on one command.

Same shape as Project 1 (vuln scan → Jira), but the source is an **EDR/XDR alert
feed** instead of a vuln scanner, so the pipeline adds an enrichment step and a
Slack notify step. It runs offline with mock data so it can be run anywhere,
and flips to the real Microsoft Graph / Jira / Slack APIs with env vars.

---

## Run it

```bash
python3 defender_to_jira.py                       # mock Defender alerts
python3 defender_to_jira.py --min-severity High   # only ticket High+
python3 defender_to_jira.py sample_data/defender_alerts.json
```

Run it **twice** — the second run creates **zero** new tickets and **zero** new
Slack alerts, and instead comments on the existing tickets. That is the
idempotency / no-duplicates property, and it's why an alert re-firing 50 times
doesn't page the team 50 times.

## What it does (pipeline)

```
Defender alerts (Microsoft Graph Security alerts_v2 JSON)
      │  normalize()       → flatten nested Graph evidence into one schema
      ▼
   enrich()               → device + user + MITRE technique + key process/file
      │
      ▼
   triage()               → severity rank, filter, map severity → Jira priority
      │
      ▼
   fingerprint()          → stable (device/user + title + MITRE) id  →  de-dup
      │
      ▼
   ai_summary()           → 2-line risk summary (Claude, with safe fallback)
      │
      ▼
   Jira create_or_update  → new alert = create; seen before = comment only
      │
      ▼
   slack_notify()         → only NEW High/Critical alerts (no spam on re-fires)
      │
      ▼
   triage_report.md       → the artifact you'd auto-upload to Confluence
```

## Going live (later)

```bash
# Real Microsoft Graph Security (Azure AD app, client-credentials):
export MS_TENANT_ID="..."             # Entra tenant (directory) ID
export MS_CLIENT_ID="..."             # App registration's client ID
export MS_CLIENT_SECRET="..."         # App registration's secret
#   → grants an OAuth2 token, then GETs /v1.0/security/alerts_v2

# Real Jira Cloud:
export JIRA_BASE_URL="https://yourorg.atlassian.net"
export JIRA_EMAIL="you@org.com"
export JIRA_API_TOKEN="..."           # id.atlassian.com → API tokens
export JIRA_PROJECT_KEY="SEC"

# Real Slack alerts:
export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..."

# Real AI summaries:
export ANTHROPIC_API_KEY="sk-ant-..."
```

No code change needed — the script detects the env vars and switches from the
mock clients to the real REST/SDK calls. With none set, it runs fully offline
on mock data using only the Python standard library.

The Azure app needs the Graph **`SecurityAlert.Read.All`** application
permission (admin-consented) for the real alert pull.

---

_Tech: Python 3. **Stdlib only** for the entire offline demo — including the real
Microsoft Graph OAuth2 + alert pull and the real Slack webhook (both via
`urllib`). `requests` is used only for the real Jira path; the optional
`anthropic` SDK only for AI summaries. Both are wrapped in try/except so a
missing package or missing credentials never breaks the offline demo. No
external account needed to run it._
