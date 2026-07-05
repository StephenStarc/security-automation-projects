# Project 5 — Zero-day Advisory Bot (CVE feed → match assets → advisory email)

Automates the **proactive** side of vulnerability management — the part that
happens *before* a scanner ever flags you:

> read new CVEs (Hacker News / NVD) → understand the vuln → check Confluence/CMDB
> for which company assets run the affected product → **version-compare** to see
> who is actually exposed → **draft an advisory email** to the owning team asking
> them to confirm their version (especially the "downgraded version" case) →
> request a quick call → **track it** (optional Jira ticket).

A common real-world workflow — e.g. a **Cisco device RCE caused by a downgraded
firmware version**, where the box is quietly back below the fixed release. It
runs offline with mock data so it can be run anywhere, and the real CVE feeds
(NVD API 2.0, TheHackerNews RSS) need **no credentials**.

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

_Tech: Python 3. Stdlib only for the offline demo; `requests` for the live NVD
API and real Jira, `feedparser` for the Hacker News RSS, optional `anthropic` SDK
for AI risk summaries. No external account needed to run the demo, and the live
CVE feeds need no credentials._
