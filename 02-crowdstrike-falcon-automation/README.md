# Project 2 — CrowdStrike Falcon → Triage → Jira (+ Slack) Automation

Automates the SOC analyst's daily grind on **CrowdStrike Falcon**. Falcon is two
products in one console, and this tool ingests **both**:

- **EDR detections** (endpoint detection & response) — behavioral alerts like
  credential dumping, web-shell execution, encoded PowerShell — each carrying a
  **MITRE ATT&CK** tactic/technique, hostname, and process details.
- **Falcon Spotlight vulnerabilities** — CVEs present on hosts (vuln management).

It normalizes both into one schema, triages by severity, **de-duplicates**,
**auto-creates a Jira ticket per finding**, and fires a **Slack alert for new
Critical EDR detections** — end to end, on one command.

Same shape as Project 1 (`01-vulnscan-to-jira`), extended to handle EDR *and*
vuln data and to page on-call for active intrusions. Runs offline with mock data
in CrowdStrike's real API format, and flips to the live Falcon / Jira / Slack
APIs with env vars.

---

## Run it

```bash
python3 falcon_to_jira.py                          # both sources (detections + vulns)
python3 falcon_to_jira.py --only detections        # EDR detections only
python3 falcon_to_jira.py --only vulnerabilities   # Spotlight CVEs only
python3 falcon_to_jira.py --min-severity High       # ticket High+ only
```

Run it **twice** — the second run creates **zero** new tickets and instead
comments on the existing ones. That is the idempotency / no-duplicates property.

## What it does (pipeline)

```
Falcon EDR detections   +   Falcon Spotlight vulns   (CrowdStrike API JSON)
      │  normalize_detections()      normalize_spotlight()
      ▼            └──────────────┬──────────────┘
                            one common schema
      ▼
   triage()              → severity rank, filter, map severity → Jira priority
      │                     (detections outrank vulns at equal severity)
      ▼
   fingerprint()         → detection = (asset + technique + process)
      │                     vuln      = (asset + CVE)   →  de-dup / idempotency
      ▼
   ai_summary()          → 2-line risk draft (Claude, with safe fallback)
      │
      ▼
   Jira create_or_update → new finding = create; seen before = comment only
      │
      ▼
   Slack alert           → only for NEW Critical EDR detections (active intrusion)
      │
      ▼
   triage_report.md      → the artifact you'd auto-upload to Confluence/Drive
```

## Sample output (offline mock)

```
[falcon] using MOCK sample_data (set FALCON_CLIENT_ID to go live)
[jira] using MOCK Jira (set JIRA_BASE_URL to go live)
[slack] (mock) would alert #soc-oncall -> :rotating_light: CRITICAL EDR detection
        SEC-2000 on FIN-WKS-204 — Credential Access / OS Credential Dumping (T1003)
        (process mimikatz.exe)
  Findings processed : 9  (4 detections, 5 vulnerabilities)
  Tickets created    : 9
  Tickets updated    : 0 (de-duplicated, not re-created)
  Slack alerts fired : 1 (new Critical detections)
```

Second run: `Tickets created: 0`, `Tickets updated: 9`, `Slack alerts fired: 0`.

## Going live (later)

```bash
# Real CrowdStrike Falcon (enterprise — OAuth2 client credentials):
export FALCON_CLIENT_ID="..."
export FALCON_CLIENT_SECRET="..."
export FALCON_BASE_URL="https://api.crowdstrike.com"   # or your cloud's URL

# Real Jira Cloud:
export JIRA_BASE_URL="https://yourorg.atlassian.net"
export JIRA_EMAIL="you@org.com"
export JIRA_API_TOKEN="..."          # id.atlassian.com → API tokens
export JIRA_PROJECT_KEY="SEC"

# Real Slack alerts + AI summaries:
export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..."
export ANTHROPIC_API_KEY="sk-ant-..."
```

No code change needed — the script detects the env vars and switches from the
mock clients to the real REST/SDK calls. The real Falcon path implements the
actual flow: OAuth2 `POST /oauth2/token` → `GET /detects/queries/detects/v1`
then `POST /detects/entities/summaries/GET/v1` for detections, and
`GET /spotlight/combined/vulnerabilities/v1` for Spotlight CVEs.

---

_Tech: Python 3. Stdlib only for the core demo; `requests` for real
Falcon/Jira/Slack REST; optional `anthropic` SDK for AI summaries. No external
account needed to run the demo._
