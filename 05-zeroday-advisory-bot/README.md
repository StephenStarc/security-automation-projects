# Project 5 — Zero-day Advisory Bot (CVE feed → match assets → advisory email)

Automates the **proactive** side of vulnerability management — the part that
happens *before* a scanner ever flags you:

> read new CVEs (Hacker News / NVD) → understand the vuln → check Confluence/CMDB
> for which company assets run the affected product → **version-compare** to see
> who is actually exposed → **draft an advisory email** to the owning team asking
> them to confirm their version (especially the "downgraded version" case) →
> request a quick call → **track it** (optional Jira ticket).

This is the exact workflow a senior engineer described from real production use,
including his concrete example: a **Cisco device RCE caused by a downgraded
firmware version**. It runs offline with mock data so it can be demoed anywhere,
and the real CVE feeds (NVD API 2.0, TheHackerNews RSS) need **no credentials**.

---

## Run it

```bash
python3 zeroday_advisory_bot.py            # mock CVE feed (offline default)
python3 zeroday_advisory_bot.py --jira     # also open a Jira tracking ticket each
CVE_SOURCE=nvd python3 zeroday_advisory_bot.py   # live NVD API 2.0 (no key needed)
CVE_SOURCE=rss python3 zeroday_advisory_bot.py   # live TheHackerNews RSS
```

Run it **twice** — the second run drafts **zero** new advisories (they were
already generated). That is the de-dup / idempotency property: a CVE that stays
in the feed for days does not re-spam the owning team.

The two live feeds are wrapped in `try/except` — if `requests`/`feedparser`
isn't installed or there's no network, the bot **falls back to the mock feed**
instead of crashing. The demo is guaranteed to run on the standard library alone.

## What it does (pipeline)

```
CVE feed  (mock JSON  |  NVD API 2.0  |  TheHackerNews RSS)
      │  load_cves()        → one common CVE schema regardless of source
      ▼
   asset_inventory.json     → mock Confluence/CMDB: product, version, owner, contact
      │
      ▼
   is_affected()            → product match AND version_lt(running, fixed)
      │                        ← this is where "downgraded version" gets caught
      ▼
   ai_risk_summary()        → plain-English risk for the email (Claude, safe fallback)
      │
      ▼
   draft_advisory_email()   → realistic subject + body → written to out/*.eml
      │                        (DRAFT ONLY — the send hook is guarded, not active)
      ▼
   .advisory_state.json     → remember (CVE, asset) → de-dup on re-run
   + optional Jira ticket   → track it
   + advisory_report.md     → CVEs checked / assets matched / advisories drafted
```

## What's in the demo data (and why it proves the matching works)

| CVE | Asset in inventory | Running vs Fixed | Result |
|-----|--------------------|------------------|--------|
| CVE-2026-1170 Cisco ASA RCE | vpn-gw-01 **downgraded** 9.12.4 | 9.12.4 < 9.16.4 | **MATCH** — the downgraded-firmware case |
| CVE-2026-2841 Struts RCE | web-prod-03 Struts 2.5.30 | 2.5.30 < 6.4.0 | MATCH |
| CVE-2025-9942 OpenSSL DoS | db-prod-01 OpenSSL 3.0.2 | 3.0.2 < 3.0.14 | MATCH |
| CVE-2026-0455 F5 BIG-IP | lb-edge-02 16.1.3 | 16.1.3 < 17.1.2 | MATCH |
| CVE-2026-3322 Exim overflow | mail-relay-01 Exim **4.98.1** | 4.98.1 = fixed | **no match** (already patched — version compare proves it) |
| CVE-2026-7788 FortiOS bypass | *(no Fortinet asset)* | — | no match (not in our estate) |

The Exim "no match" is the important one: same product family, but a numeric
version comparison correctly says it's already patched and stays quiet. A
product-name-only match would have spammed that team with a false positive.

## Going live (later)

```bash
# Live CVE feeds need NO credentials — both are public:
CVE_SOURCE=nvd  python3 zeroday_advisory_bot.py     # services.nvd.nist.gov/rest/json/cves/2.0
CVE_SOURCE=rss  python3 zeroday_advisory_bot.py     # feeds.feedburner.com/TheHackersNews

# Optional Jira tracking ticket per advisory:
export JIRA_BASE_URL="https://yourorg.atlassian.net"
export JIRA_EMAIL="you@org.com"
export JIRA_API_TOKEN="..."
export JIRA_PROJECT_KEY="SEC"

# Optional AI risk summaries:
export ANTHROPIC_API_KEY="sk-ant-..."
```

**Sending email is intentionally OFF.** `send_email_REAL()` exists as a guarded
hook (SMTP/`smtplib`, sendmail, or Microsoft Graph `sendMail`) but is never
called — the bot **drafts** to `out/` and a human validates and sends. Drafting
is automated; sending stays a human decision.

---

## How to explain this in the interview (say it in this order)

**1. The workflow (lead with the full proactive loop — this is the one the
referral spent the most time on):**
> "I read TheHackerNews and new CVEs from NVD every morning. When something
> serious drops, I check our Confluence/CMDB inventory for which of our assets
> run that product, I version-compare to see who is *actually* exposed, and I
> send the owning team an advisory email asking them to confirm their version —
> especially if it might have been downgraded. If it's affected we get on a quick
> call and I track it to remediation. I built a bot that does the read → match →
> draft → track part automatically."

**2. Why version comparison / the "downgraded version" case matters (use the
Cisco example — it's their example):**
> "A product-name match isn't enough. The case that bites you is a **downgraded
> version** — like a Cisco ASA that was rolled back to old firmware for a
> hardware-compat issue. On paper it's a known product; in reality it's silently
> back below the fixed version and exposed to an RCE again. So I do a numeric
> version compare: affected only if `running_version < fixed_version`. In the
> demo the downgraded Cisco box matches, and a mail relay that's already on the
> fixed version correctly does **not** — no false-positive spam to that team."

**3. This is PROACTIVE vulnerability management, not reactive scanning (this is
the framing that separates the role from a SOC ticket-closer):**
> "A scanner tells you about a box *after* you already own the vulnerability.
> This works the other way around — it's acting on **threat intelligence**. A CVE
> is published this morning and within minutes I know which assets are affected,
> who owns them, and there's a drafted email ready to go. We're getting ahead of
> the scan and ahead of the attacker, not cleaning up behind them."

**4. The AI angle — framed correctly (the interviewer is skeptical of AI
overselling):**
> "There's an optional Claude step that turns the CVE into a plain-English risk
> paragraph for the email body. I treat it strictly as a drafting aid — it writes
> the boring summary faster, but a human still validates the CVE, checks the
> version, and approves every send. **AI accelerates, it doesn't decide.** The
> whole thing falls back to a deterministic template with no API key, so the
> automation never depends on the model being available."

## Likely follow-up questions + answers

- **"How do you avoid emailing a team about a vuln they've already patched?"** →
  the version compare. Same product, but `4.98.1` is not `< 4.98.1`, so the Exim
  relay in the demo is correctly skipped. Name-only matching would false-positive.
- **"What stops it spamming the same advisory every day the CVE is in the feed?"**
  → `.advisory_state.json` records each `(CVE, asset)` fingerprint. Re-runs
  recognize it and draft nothing. Demoed: run twice, second run drafts zero.
- **"Why draft and not just auto-send?"** → a wrong advisory to British Airways'
  network team erodes trust fast. Drafting is safe to automate; sending is a
  human gate. The real SMTP/Graph hook exists but is intentionally disabled.
- **"What if the CVE feed doesn't give you a clean version/product?"** → raw RSS
  often won't. If we can't determine a fixed version we *surface* the match for
  human review rather than silently dropping it — fail open to a human, not
  closed.
- **"How would you keep the inventory accurate?"** → it's only as good as the
  CMDB. In production I'd pull the inventory from the source of truth (CMDB API /
  Confluence API) rather than a static file, and reconcile it against what the
  scanner actually sees, so a downgraded box can't hide.
- **"Where does this fit with Project 1 (the scanner→Jira one)?"** → they're the
  two halves. Project 1 is reactive (scanner found it → ticket). This is proactive
  (intel says it's coming → warn the owner first). Same de-dup/idempotency
  backbone, same Mock/Real Jira pattern.

---

_Tech: Python 3. Stdlib only for the offline demo; `requests` for the live NVD
API and real Jira, `feedparser` for the Hacker News RSS, optional `anthropic` SDK
for AI risk summaries. No external account needed to run the demo, and the live
CVE feeds need no credentials._
