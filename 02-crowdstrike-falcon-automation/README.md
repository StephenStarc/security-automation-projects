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

## How to explain this in the interview (say it in this order)

**1. EDR vs vulnerability scanning (show you know what Falcon actually is):**
> "CrowdStrike Falcon is two things. **EDR** watches what's *happening* on the
> endpoint right now — it flags behavior like a process dumping credentials out
> of LSASS or a web server spawning a shell. **Spotlight** is vulnerability
> management — it tells you which *CVEs exist* on a host, whether or not anyone's
> exploiting them yet. A detection is 'something is happening, respond now'; a
> vulnerability is 'something *could* happen, patch it before it does.' My tool
> ingests both because an analyst has to deal with both."

**2. The problem (lead with the pain — managers care about time saved):**
> "A SOC analyst can face **hundreds of Falcon detections a day**, plus a rolling
> Spotlight backlog. Reading each one, deciding how serious it is, and opening a
> Jira ticket by hand is hours of repetitive work — and people get alert fatigue
> and miss the one that matters. I built a pipeline that does the whole loop on
> one command."

**3. MITRE ATT&CK mapping (this is the language SOC teams speak):**
> "Every EDR detection carries a **MITRE ATT&CK** tactic and technique — for
> example Credential Access / OS Credential Dumping, which is T1003. I carry that
> straight through onto the Jira ticket and the report. That matters because it's
> the shared vocabulary a SOC uses to reason about an attack: the tactic is the
> attacker's *goal* (credential access), the technique is *how* (dumping LSASS).
> It lets you see the kill chain instead of a pile of disconnected alerts."

**4. The hard part — de-dup and idempotency (proves you've built real integrations):**
> "The hard part isn't creating a ticket — it's **de-dup and idempotency**. I
> fingerprint each finding by its real-world identity: a detection is
> (host + technique + process), a vuln is (host + CVE). I deliberately do *not*
> key on CrowdStrike's detection_id, because that changes every time the behavior
> re-fires — which would defeat de-dup. So if Falcon re-reports the same Mimikatz
> activity tomorrow, or I re-run the script, I get **one** ticket with a new
> comment, not fifty duplicates. Re-running never duplicates."

**5. The AI angle — framed correctly (your senior's warning: don't oversell):**
> "There's an optional Claude pass that **drafts** the human-readable risk write-up
> on each ticket. I treat it as a drafting aid — it speeds up the boring summary so
> the analyst spends their time deciding, not typing. The analyst still validates
> severity and exploitability before acting. **AI accelerates the analysis, it
> doesn't make the call.** And if there's no API key, it falls back to a
> deterministic template, so the pipeline never depends on the model being up."

**6. If they push on scale / production:**
> Severity→priority mapping is a business decision (confirm with the team, not
> hard-code). Add: scheduled poll of the Falcon stream API, retry-with-backoff on
> API failure, secrets in a vault, two-way status sync (Jira closed → Falcon
> detection resolved), and tuning the Slack page so only true-positive Criticals
> wake someone at 3am.

## Likely follow-up questions + answers

- **"Why send to Jira *and* Slack — isn't that double-noise?"** → Different
  jobs. Jira is the durable work queue (everything lands there, de-duped).
  Slack is the *interrupt* — and I only page for **new Critical EDR detections**,
  i.e. an active intrusion, never for a latent CVE. That keeps the page meaningful.

- **"How is a detection different from a vulnerability in your fingerprint?"** →
  A vuln is stable identity (host + CVE). A detection is (host + technique +
  process) — because the same technique on the same host *is* the same problem
  even if Falcon assigns a fresh detection_id each time it fires.

- **"What if the same issue shows in Falcon and in your Nessus tool (Project 1)?"**
  → Both fingerprint a vuln as (asset, CVE), scanner-agnostic, so the dedup logic
  is consistent across the portfolio. In a real deployment you'd point both at the
  same Jira project and the second tool's run recognizes the first's tickets.

- **"What if Falcon or Jira is down?"** → Wrap the calls in retry-with-backoff and
  a dead-letter queue so a finding is never silently dropped. The Slack send
  already swallows errors so a Slack outage can't break the ticketing pipeline.

- **"How do you avoid alert fatigue?"** → `--min-severity` floor for ticketing;
  Slack paging gated to new Critical detections only; everything else is captured
  in the report for batch review. You ticket what matters and summarize the rest.

- **"Could the AI get the severity wrong and mis-route something?"** → It can't —
  severity and Jira priority come from Falcon's own scoring and a deterministic
  mapping, *not* from the model. The AI only writes prose. That's the whole point
  of accelerate-not-decide: the model never touches a routing decision.

---

_Tech: Python 3. Stdlib only for the core demo; `requests` for real
Falcon/Jira/Slack REST; optional `anthropic` SDK for AI summaries. No external
account needed to run the demo._
