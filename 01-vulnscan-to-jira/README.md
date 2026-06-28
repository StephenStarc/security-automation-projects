# Project 1 — VulnScan → AI Triage → Jira Automation

Automates the daily security-ops grind: take a vulnerability scan export,
normalize it, triage by severity, **de-duplicate**, write a summary report, and
**auto-create a Jira ticket per finding** — end to end, on one command.

This is the same shape as the Nessus→Jira automation a senior engineer
described from real production use (weekly scan → pull report → route to teams →
create Jira jobs). Here it runs offline with mock data so it can be demoed
anywhere, and flips to real CrowdStrike/Nessus/Qualys/Jira APIs with env vars.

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

## How to explain this in the interview (say it in this order)

**1. The problem (lead with the pain — managers care about time saved):**
> "Pulling scan reports, triaging them and opening a Jira ticket per finding is
> a couple of hours of manual work a day. I built a pipeline that does it
> end-to-end on one command."

**2. The pipeline (give the skeleton, then detail — don't ramble):**
> "It normalizes any scanner's export into one schema, triages by severity, maps
> severity to Jira priority, de-duplicates, writes a summary report, and creates
> the Jira tickets."

**3. The hard part (this is what proves you've actually built integrations):**
> "The hard part isn't creating a ticket — it's **de-dup and idempotency**. I
> fingerprint each finding by asset + CVE and search Jira for it before creating
> anything. So if the scan runs daily, or two scanners report the same CVE on the
> same host, I get **one** ticket, not fifty. Re-running never duplicates."

**4. The AI angle — but framed correctly (your senior's warning: don't oversell):**
> "There's an optional AI pass that writes a human-readable risk summary on each
> ticket. I treat it as a drafting aid — it speeds up the boring write-up, but a
> human still validates severity and exploitability. AI accelerates, it doesn't
> decide."

**5. If they push on scale / production:**
> Severity→priority mapping is a business decision (confirm with the team, not
> hard-code). Add: scheduled run (cron), retry-with-backoff on API failure,
> secrets in a vault, two-way status sync (Jira closed → scanner marked fixed),
> and a Confluence/Drive upload of the report.

## Likely follow-up questions + answers

- **"What if the same vuln appears in two scanners?"** → fingerprint is
  `(asset, CVE)`, scanner-agnostic. Demo'd: Nessus run recognizes the
  CrowdStrike tickets and doesn't duplicate them.
- **"What if Jira is down?"** → wrap the call in retry-with-backoff and a dead-
  letter queue so a finding is never silently dropped.
- **"How do you avoid alert fatigue?"** → `--min-severity` floor; only ticket
  what matters, summarize the rest in the report.
- **"Why store the fingerprint as a Jira label?"** → it makes the JQL dedup
  search cheap and keeps the mapping in Jira itself, so the script stays
  stateless.

---

_Tech: Python 3. Stdlib only for the core; `requests` for real Jira; optional
`anthropic` SDK for AI summaries. No external account needed to run the demo._
