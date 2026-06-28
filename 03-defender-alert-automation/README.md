# Project 3 — Microsoft Defender XDR Alert Automation

Automates the SOC grind on Microsoft's stack: pull **Defender alerts** from the
Microsoft Graph Security API, **enrich** each one (affected device, user, MITRE
technique, evidence), normalize, triage by severity, **de-duplicate**, write a
summary report, **auto-create a Jira ticket per alert**, and **fire a Slack
alert** for the High/Critical ones — end to end, on one command.

Same shape as Project 1 (vuln scan → Jira), but the source is an **EDR/XDR alert
feed** instead of a vuln scanner, so the pipeline adds an enrichment step and a
Slack notify step. It runs offline with mock data so it can be demoed anywhere,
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

## How to explain this in the interview (say it in this order)

**1. What Defender XDR / EDR even is (set the stage):**
> "Microsoft Defender XDR is the EDR/XDR layer — it's the sensor on every
> endpoint and the brain that correlates signals into *alerts*. EDR means
> Endpoint Detection and Response: it watches process, memory and network
> behavior on the host and flags things like encoded PowerShell, LSASS access,
> or ransomware-style mass file encryption. XDR extends that across identity,
> email and cloud, so an impossible-travel sign-in and a malware hit on the same
> user get correlated."

**2. The Microsoft Graph Security API is the integration point (this is the key fact):**
> "You don't scrape the Defender portal — you pull alerts programmatically from
> the **Microsoft Graph Security API**, the `security/alerts_v2` endpoint. Auth
> is an Azure AD app registration with client-credentials OAuth2: the app gets a
> token for the `https://graph.microsoft.com/.default` scope, then calls Graph.
> That's the same shape every Microsoft-security integration uses, so it's the
> thing they want to hear you name."

**3. Alert fatigue — why this automation matters (lead with the pain):**
> "A real Defender tenant fires hundreds of alerts a day, and the same alert
> re-fires constantly. No analyst can hand-open a Jira ticket for each one — and
> if you naively automate it, you create fifty duplicate tickets for one threat.
> The hard part isn't *making* a ticket, it's **de-dup and idempotency**. I
> fingerprint each alert on the affected device-or-user plus the alert title and
> MITRE technique — deliberately **not** the provider alert ID, because that
> changes on every re-fire. So the same threat on the same host collapses to one
> ticket, re-runs never duplicate, and Slack only pages on *new* High/Critical
> alerts."

**4. The enrichment step (this proves you understand the data, not just the plumbing):**
> "Graph alerts come back with a nested `evidence` array — typed objects for the
> device, the user, the process, the IP. I flatten that into 'who, where, what':
> the affected device, the user principal, the command line, and I map the MITRE
> technique IDs to names — `T1003.001` becomes 'LSASS Memory, OS Credential
> Dumping'. That enrichment is what turns a cryptic alert into a ticket an
> on-call engineer can act on without opening five other tools."

**5. The AI angle — framed correctly (your senior's warning: don't oversell):**
> "There's an optional Claude pass that writes the human-readable risk summary
> and the containment recommendation on each ticket. I treat it as a drafting
> aid — it **accelerates** the boring write-up, but a human still validates
> severity and decides the response. AI accelerates, it doesn't decide. And it's
> wrapped so a missing key or a network error just falls back to a deterministic
> template — the pipeline never depends on the AI being up."

## Likely follow-up questions + answers

- **"How does the Azure auth actually work?"** → App registration in Entra ID,
  client-credentials flow (no user). POST to
  `login.microsoftonline.com/{tenant}/oauth2/v2.0/token` with the client ID +
  secret and `scope=...graph.microsoft.com/.default`, get a bearer token, call
  Graph with it. The app needs `SecurityAlert.Read.All` (application
  permission), admin-consented.

- **"What if the same threat is also seen by your other tools?"** → The
  fingerprint is built on what the alert *means* (device/user + title + MITRE),
  not the vendor's alert ID. So a Defender LSASS alert and a CrowdStrike LSASS
  alert on the same host would dedup against each other if you fed both into one
  store — that's the cross-tool correlation Security Hub does at scale.

- **"Why fingerprint on device+title+MITRE instead of the alert ID?"** → The
  provider alert ID is unique per *occurrence* — the same threat re-firing gets
  a new ID every time, so keying on it would defeat dedup entirely. Keying on the
  meaning is what makes re-runs idempotent.

- **"How do you avoid paging people at 3am for nothing?"** → Two levers: a
  `--min-severity` floor so Low alerts only land in the report, and Slack fires
  **only on new** High/Critical — never on a re-fire of something already
  ticketed. The notifier is also wrapped so a Slack outage can't stop tickets
  from being created.

- **"What would you add for production?"** → Severity→priority mapping confirmed
  with the team (not hard-coded); a real ATT&CK catalog instead of the small
  lookup; pagination + delta queries on the Graph call (`@odata.nextLink`,
  filter on `lastUpdateDateTime`); retry-with-backoff on API failures; secrets in
  a vault not env vars; scheduled run (cron / Azure Function); and two-way sync —
  resolve the alert in Defender when the Jira ticket closes.

- **"Is this safe to run against production Defender?"** → It's read-only on the
  Graph side (`SecurityAlert.Read.All`) — it never modifies Defender. The only
  writes are creating Jira tickets and posting Slack messages, both of which are
  idempotent.

---

_Tech: Python 3. **Stdlib only** for the entire offline demo — including the real
Microsoft Graph OAuth2 + alert pull and the real Slack webhook (both via
`urllib`). `requests` is used only for the real Jira path; the optional
`anthropic` SDK only for AI summaries. Both are wrapped in try/except so a
missing package or missing credentials never breaks the offline demo. No
external account needed to run it._
