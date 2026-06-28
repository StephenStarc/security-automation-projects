# Project 4 — AWS Security Hub (ASFF) → AI Triage → Jira Automation

Ingests **AWS Security Hub** findings in **ASFF** (AWS Security Finding Format),
normalizes them, triages by severity, **de-duplicates**, writes a summary report,
and **creates / updates / closes a Jira ticket per finding** — end to end, on one
command.

Security Hub is the **aggregator**: GuardDuty, Inspector, AWS Config, Macie, IAM
Access Analyzer (and 3rd-party scanners like Prowler / Qualys / Nessus) all feed
into it, and everything lands in one common schema (ASFF). This automation sits
**after** that inbox and routes findings to Jira — including the
**"compare old scan vs new scan"** logic that **auto-closes** a Jira ticket once
the underlying finding is remediated.

Same shape as Project 1 (VulnScan → Jira), but for the cloud side of the house.
It runs offline with mock ASFF data so it can be demoed anywhere, and flips to
real `boto3` Security Hub + real Jira APIs with env vars.

---

## Run it

```bash
python3 securityhub_to_jira.py                                       # scan-1 baseline
python3 securityhub_to_jira.py sample_data/securityhub_findings_scan2.json  # next scan
python3 securityhub_to_jira.py --min-severity HIGH                   # ticket HIGH+ only
```

**The 3-run demo (create → de-dup → close-on-remediation):**

```bash
rm -f .mock_jira_store.json                                   # start clean
python3 securityhub_to_jira.py                                # 8 tickets CREATED
python3 securityhub_to_jira.py                                # 0 created, 8 updated (no dups)
python3 securityhub_to_jira.py sample_data/securityhub_findings_scan2.json   # 1 CLOSED
```

In scan-2 the SSH-open-to-the-world security group has been fixed, so AWS marks
its finding `RecordState=ARCHIVED` / `Workflow.Status=RESOLVED`. The tool detects
that delta and **closes** the matching Jira ticket (`CLOUDSEC-1004`) instead of
leaving it open forever.

### Actual terminal output

```
=== RUN 1: baseline (CREATE) ===
  Findings processed : 8
  Tickets created    : 8
  Tickets updated    : 0 (de-duplicated, not re-created)
  Tickets CLOSED     : 0 (close-on-remediation)
  + CLOUDSEC-1000  [CRITICAL] S3 bucket allows public read access ...
  + CLOUDSEC-1002  [HIGH] EC2 instance is querying a domain associated with Bitcoin mining (GuardDuty) ...
  + CLOUDSEC-1003  [HIGH] API called from a known malicious IP by IAM user svc-deploy (GuardDuty) ...
  ... (8 total)

=== RUN 2: same scan again (DE-DUP) ===
  Tickets created    : 0
  Tickets updated    : 8 (de-duplicated, not re-created)
  Tickets CLOSED     : 0

=== RUN 3: scan-2, SSH rule fixed (CLOSE-ON-REMEDIATION) ===
  Tickets created    : 0
  Tickets updated    : 7 (de-duplicated, not re-created)
  Tickets CLOSED     : 1 (close-on-remediation)
  x CLOUDSEC-1004  Security group allows unrestricted SSH (0.0.0.0/0 on port 22)  (remediated -> closed)
```

## What it does (pipeline)

```
AWS Security Hub findings (ASFF)  — aggregated from GuardDuty / Inspector / Config / ...
      │  normalize()      → flatten ASFF (Severity.Label, Resources[], Title,
      │                     Description, Remediation, RecordState, Workflow.Status)
      ▼
   triage()              → severity rank, filter, map severity → Jira priority
      │
      ▼
   fingerprint()         → stable (account + resource + finding-type) id  →  de-dup
      │
      ▼
   ai_summary()          → 2-line risk summary (Claude, with safe fallback)
      │
      ▼
   DELTA vs last scan    → new = CREATE;  seen + ACTIVE = comment;  RESOLVED/ARCHIVED = CLOSE
      │
      ▼
   triage_report.md      → the artifact you'd auto-upload to Drive/Confluence
```

The `.mock_jira_store.json` file is the memory of "what did the last scan
create?" — it is what makes both **de-dup** and **close-on-remediation**
demonstrable across runs.

## Sample data (realistic ASFF)

`sample_data/securityhub_findings.json` is real ASFF and includes exactly the
findings a cloud security review cares about:

- **Public S3 bucket** (anonymous read) — CRITICAL
- **Root account used for API calls** — CRITICAL
- **GuardDuty `CryptoCurrency:EC2/BitcoinTool`** (compromised host mining BTC) — HIGH
- **GuardDuty `UnauthorizedAccess:IAMUser/MaliciousIPCaller`** (stolen access key in use) — HIGH
- **Security group open to `0.0.0.0/0` on port 22** — HIGH
- **Over-privileged IAM policy** (`Action:* Resource:*`) — HIGH
- **Inspector CVE-2024-3094** (xz-utils backdoor in an ECR image) — HIGH
- **IAM access key not rotated in 400 days** — MEDIUM

`securityhub_findings_scan2.json` is the same scan one day later with the SSH
finding remediated (`ARCHIVED` / `RESOLVED`) to demo close-on-remediation.

## Going live (later)

```bash
# Real AWS Security Hub (boto3 standard credential chain):
export AWS_REGION="us-east-1"        # + creds via env / shared config / IAM role
# → boto3.client("securityhub").get_findings(...)

# Real Jira Cloud:
export JIRA_BASE_URL="https://yourorg.atlassian.net"
export JIRA_EMAIL="you@org.com"
export JIRA_API_TOKEN="..."          # id.atlassian.com → API tokens
export JIRA_PROJECT_KEY="CLOUDSEC"

# Real AI summaries:
export ANTHROPIC_API_KEY="sk-ant-..."
```

No code change needed — the script detects the env vars and switches from the
mock clients to the real `boto3` / REST / SDK calls. Every optional import
(`boto3`, `requests`, `anthropic`) is wrapped in `try/except`, so a missing
package or missing credentials **never** crashes the offline demo.

### Make it real for free

You don't need a paid scanner to get real findings into Security Hub:

- **[Prowler](https://github.com/prowler-cloud/prowler)** — FOSS AWS security
  scanner. It can send its findings **directly into Security Hub** (`prowler aws
  --security-hub`), at which point `get_findings()` returns real ASFF and this
  exact pipeline becomes live.
- **[ScoutSuite](https://github.com/nccgroup/ScoutSuite)** — FOSS multi-cloud
  auditor; great for generating real misconfiguration findings to triage.

Both run against an AWS **free-tier** account, so the whole project can be made
genuinely real at zero cost.

---

## How to explain this in the interview (say it in this order)

**1. The layers — "scanner ≠ aggregator" (lead with this; it shows you understand the architecture):**
> "The thing people get wrong is treating scanners and aggregators as the same
> layer. **Scanners and sensors** — Qualys, Nessus, GuardDuty, Inspector, Config —
> each find a *specific* class of problem. **AWS Security Hub is the aggregator**:
> all of those feed into it, and it normalizes everything into one schema called
> **ASFF**. So Security Hub is like a normalized inbox for cloud security
> findings. My automation sits **after** the aggregator — it reads ASFF out of
> Security Hub and routes it to Jira. Project 1 did this for vuln scanners;
> this one does it for the cloud side."

**2. The delta / close-on-remediation logic (this is the part that proves it's a real pipeline, not a one-shot script):**
> "The interesting part isn't creating a ticket — it's the **delta between scans**.
> I fingerprint each finding by **account + resource + finding-type**, so the same
> issue gets the same ID every run. Then: a **new** finding creates a ticket; a
> finding I've **seen before and is still active** just gets a comment, no
> duplicate; and a finding that's now **`RecordState=ARCHIVED` or
> `Workflow.Status=RESOLVED`** — meaning it was fixed — makes me **close** the
> Jira ticket automatically. So when someone remediates a public S3 bucket or
> tightens a security group, the ticket closes itself on the next scan. Compare
> old scan to new scan, and create / comment / close accordingly."

**3. The attacker-side connection (shows you understand both *detecting* and *exploiting* — this is what an AppSec interviewer wants):**
> "These aren't abstract checklist items — I picked findings that chain into a
> real attack. The GuardDuty `UnauthorizedAccess:IAMUser` finding is what stolen
> IAM credentials look like in practice. And the classic way they get stolen is
> **SSRF**: an app with a server-side-request-forgery bug gets tricked into
> fetching `http://169.254.169.254/latest/meta-data/iam/security-credentials/` —
> the EC2 **instance metadata endpoint** — which hands back temporary IAM creds
> for the instance's role. The attacker now has those creds and calls AWS APIs,
> which is exactly the GuardDuty finding. The fix is **IMDSv2**, which requires a
> session token and blocks the naive SSRF fetch. So I can both *detect* the
> compromise via Security Hub **and** explain *how* the creds got stolen and how
> to prevent it."

**4. The AI angle — framed correctly (the warning was: don't oversell AI):**
> "There's an optional Claude pass that writes a 2-sentence business-risk summary
> on each ticket so the analyst doesn't have to. I treat it as a **drafting aid** —
> it accelerates the boring write-up, but a human still validates severity and
> exploitability before acting, and it **never auto-closes** a ticket; only the
> AWS-confirmed remediation state does that. **AI accelerates the analysis, it
> doesn't make the decision.** If the API key isn't set it falls back to a
> deterministic template, so the pipeline always runs."

## Likely follow-up questions + answers

- **"What's ASFF and why does it matter?"** → AWS Security Finding Format: the
  single normalized schema Security Hub puts *every* finding into, regardless of
  which scanner produced it. That's the whole point of an aggregator — I write
  one `normalize()` and it handles GuardDuty, Inspector, Config, Prowler, all of
  it.
- **"How do you avoid duplicate tickets if the scan runs hourly?"** → fingerprint
  is `(account, resource, finding-type)` and I search before creating. Re-running
  never duplicates — demo'd: run twice, second run creates zero.
- **"What happens when something is fixed?"** → AWS sets `RecordState=ARCHIVED`
  or `Workflow.Status=RESOLVED`; my delta detects that and closes the Jira
  ticket. No stale tickets for resolved issues. Demo'd with the second scan file.
- **"What if a resolved finding falls below your severity floor?"** → I still
  process resolved findings even below `--min-severity`, otherwise a fixed
  low-severity issue would leave its ticket open forever. Closing always wins.
- **"How does this get real findings?"** → `boto3 securityhub.get_findings()`
  with the standard credential chain (env / shared config / IAM role) + an
  `AWS_REGION`. For free, Prowler scans an AWS free-tier account and pushes ASFF
  straight into Security Hub.
- **"Why fingerprint on resource, not the AWS finding Id?"** → the AWS `Id` can
  change across scans/regenerations; `(account, resource, finding-type)` is
  stable for the same underlying issue, which is what de-dup and close-on-fix
  need.
- **"How is this different from Project 1?"** → same pipeline philosophy
  (normalize → triage → fingerprint → de-dup → ticket), but for the **cloud**
  aggregator instead of a vuln scanner, plus the **close-on-remediation** delta
  that Project 1 didn't need.

---

_Tech: Python 3. Stdlib only for the core; `boto3` for real Security Hub,
`requests` for real Jira, optional `anthropic` SDK for AI summaries — all
optional imports are guarded so the offline demo always runs with no account._
