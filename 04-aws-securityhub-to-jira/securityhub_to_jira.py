#!/usr/bin/env python3
"""
AWS Security Hub (ASFF) -> AI Triage -> Jira automation
=======================================================
Security Hub is the normalized AGGREGATOR for AWS security findings: GuardDuty,
Inspector, AWS Config, Macie, IAM Access Analyzer (and 3rd-party scanners like
Prowler / Qualys / Nessus) all FEED INTO it. Every finding lands in one common
schema -- ASFF (AWS Security Finding Format). This tool sits AFTER that inbox:

    get_findings (ASFF)  ->  normalize  ->  triage by severity  ->  fingerprint
    ->  DELTA vs last scan  ->  create / update / CLOSE Jira tickets  ->  report

The DELTA step is the interesting part. Each run is compared to what we created
last time:
    new finding (ACTIVE)                  -> CREATE a Jira ticket
    finding seen before & still ACTIVE    -> comment / update (no duplicate)
    finding now ARCHIVED or RESOLVED      -> CLOSE the Jira ticket
That last branch is "close-on-remediation": when an old finding disappears or is
marked resolved in the new scan, the corresponding Jira ticket auto-closes.

Runs fully OFFLINE with mock ASFF data (no AWS account needed) so you can demo it
anywhere. The real path -- boto3 securityhub.get_findings + real Jira REST --
switches on automatically when credentials are present.

Usage:
    python3 securityhub_to_jira.py                               # main mock scan
    python3 securityhub_to_jira.py sample_data/securityhub_findings_scan2.json
    python3 securityhub_to_jira.py --min-severity HIGH           # ticket HIGH+ only

Going real (free): run Prowler or ScoutSuite against an AWS free-tier account --
both are FOSS scanners; Prowler can push its findings straight into Security Hub,
at which point securityhub.get_findings() returns real ASFF and this exact code
becomes a live pipeline.
"""

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# 1. NORMALIZE  --  ASFF is already a common schema, but it is verbose and
#    deeply nested. Flatten it into the same shape Project 1 uses so the rest
#    of the pipeline (triage / fingerprint / Jira) is identical across vendors.
# ---------------------------------------------------------------------------

# ASFF Severity.Label values, ranked. (ASFF uses UPPERCASE labels.)
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFORMATIONAL": 0}

# Map ASFF severity -> Jira priority. This is a business decision, so in a real
# deployment you'd confirm the mapping with the team, not hard-code it.
SEVERITY_TO_JIRA_PRIORITY = {
    "CRITICAL": "Highest",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "INFORMATIONAL": "Lowest",
}


def _first_resource(finding: dict) -> dict:
    """ASFF Resources[] -- the affected asset(s). We key on the first one."""
    resources = finding.get("Resources") or [{}]
    return resources[0]


def _remediation_text(finding: dict) -> str:
    rec = (finding.get("Remediation") or {}).get("Recommendation") or {}
    text = rec.get("Text", "")
    url = rec.get("Url", "")
    return f"{text} ({url})".strip() if url else text


def _is_resolved(finding: dict) -> bool:
    """
    The heart of close-on-remediation. A finding is 'gone' when AWS has either
    archived the record or a human marked the workflow resolved/suppressed.
        RecordState   = ACTIVE | ARCHIVED
        Workflow.Status = NEW | NOTIFIED | RESOLVED | SUPPRESSED
    """
    record_state = finding.get("RecordState", "ACTIVE")
    workflow_status = (finding.get("Workflow") or {}).get("Status", "NEW")
    return record_state == "ARCHIVED" or workflow_status in ("RESOLVED", "SUPPRESSED")


def normalize(raw: dict) -> list[dict]:
    """Turn a Security Hub ASFF export into our common finding schema."""
    findings = []
    for f in raw.get("Findings", []):
        res = _first_resource(f)
        findings.append({
            "scanner": "aws_security_hub",
            # ProductName tells you which sensor fed Security Hub (GuardDuty,
            # Inspector, Config, ...). Great for "scanner != aggregator".
            "product": (f.get("ProductFields") or {}).get(
                "aws/securityhub/ProductName", f.get("GeneratorId", "unknown")),
            "account": f.get("AwsAccountId", "unknown"),
            "region": f.get("Region", res.get("Region", "unknown")),
            "resource_type": res.get("Type", "unknown"),
            "resource_id": res.get("Id", "unknown"),
            "finding_type": f.get("GeneratorId") or (f.get("Types") or ["Unknown"])[0],
            "title": f.get("Title", "Untitled finding"),
            "severity": (f.get("Severity") or {}).get("Label", "INFORMATIONAL"),
            "description": f.get("Description", ""),
            "remediation": _remediation_text(f),
            "record_state": f.get("RecordState", "ACTIVE"),
            "workflow_status": (f.get("Workflow") or {}).get("Status", "NEW"),
            "resolved": _is_resolved(f),
        })
    return findings


def fingerprint(f: dict) -> str:
    """
    Stable ID for a finding = (account + resource + finding type). Used for
    de-dup / idempotency AND for the delta -- two runs produce the same
    fingerprint for the same underlying issue, which is how we know whether to
    create, comment, or close.
    """
    key = f"{f['account']}|{f['resource_id']}|{f['finding_type']}".lower()
    return "ASH-" + hashlib.sha1(key.encode()).hexdigest()[:10]


# ---------------------------------------------------------------------------
# 2. TRIAGE  --  rank, filter, and attach Jira priority.
# ---------------------------------------------------------------------------

def triage(findings: list[dict], min_severity: str) -> list[dict]:
    floor = SEVERITY_RANK.get(min_severity, 0)
    kept = []
    for f in findings:
        f["fingerprint"] = fingerprint(f)
        f["jira_priority"] = SEVERITY_TO_JIRA_PRIORITY.get(f["severity"], "Medium")
        # Always keep RESOLVED findings regardless of the floor -- we still need
        # to CLOSE their tickets even if they fall below --min-severity.
        rank = SEVERITY_RANK.get(f["severity"], 0)
        if rank < floor and not f["resolved"]:
            continue
        kept.append(f)
    kept.sort(key=lambda x: SEVERITY_RANK.get(x["severity"], 0), reverse=True)
    return kept


# ---------------------------------------------------------------------------
# 3. AI SUMMARY  --  optional Claude pass. Degrades gracefully with no API key.
# ---------------------------------------------------------------------------

def ai_summary(f: dict) -> str:
    """
    Write a short, human-readable risk summary for the ticket.

    If ANTHROPIC_API_KEY is set we ask Claude; otherwise we fall back to a
    deterministic template so the pipeline always runs offline. In the interview
    this is the 'AI accelerates, doesn't decide' talking point -- the model
    drafts the write-up to save analyst time, but a human still validates
    severity and exploitability before acting. It never auto-closes a ticket.
    """
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if api_key:
        try:
            import anthropic  # type: ignore
            client = anthropic.Anthropic(api_key=api_key)
            prompt = (
                "You are a cloud security analyst. In 2 sentences, explain the "
                "business risk of this AWS Security Hub finding and the single "
                "most important remediation step. Be specific to the resource.\n\n"
                f"Finding: {json.dumps(f)}"
            )
            msg = client.messages.create(
                model="claude-sonnet-4-6",
                max_tokens=200,
                messages=[{"role": "user", "content": prompt}],
            )
            return msg.content[0].text.strip()
        except Exception as e:  # network/sdk/quota/missing pkg -> fall back, never crash
            return _template_summary(f) + f"  (AI fallback: {type(e).__name__})"
    return _template_summary(f)


def _template_summary(f: dict) -> str:
    return (
        f"{f['severity']} finding from {f['product']} on {f['resource_type']} "
        f"`{f['resource_id']}` (account {f['account']}, {f['region']}). "
        f"{f['description']} Recommended action: {f['remediation']}"
    )


# ---------------------------------------------------------------------------
# 4. JIRA  --  mock client (default) + real REST client (flip with env vars).
# ---------------------------------------------------------------------------

class MockJira:
    """
    Local stand-in for Jira. Persists 'created' tickets to a JSON file so that
    de-duplication / idempotency AND close-on-remediation are demonstrable
    across runs: the store is the memory of 'what did the last scan create?'.
    """

    STORE = os.path.join(os.path.dirname(__file__), ".mock_jira_store.json")

    def __init__(self):
        self.tickets = {}
        if os.path.exists(self.STORE):
            with open(self.STORE) as fh:
                self.tickets = json.load(fh)

    def find_by_fingerprint(self, fp: str):
        return self.tickets.get(fp)

    def create_issue(self, fp, summary, description, priority):
        key = f"CLOUDSEC-{1000 + len(self.tickets)}"
        self.tickets[fp] = {
            "key": key, "summary": summary, "description": description,
            "priority": priority, "status": "Open",
            "created": datetime.now(timezone.utc).isoformat(),
        }
        self._save()
        return key

    def add_comment(self, fp, comment):
        self.tickets[fp].setdefault("comments", []).append(comment)
        self._save()

    def close_issue(self, fp, comment):
        """Mark a ticket Done -- the close-on-remediation path."""
        self.tickets[fp]["status"] = "Done"
        self.tickets[fp].setdefault("comments", []).append(comment)
        self._save()

    def _save(self):
        with open(self.STORE, "w") as fh:
            json.dump(self.tickets, fh, indent=2)


class RealJira:
    """
    Real Jira Cloud REST client. Activated when JIRA_BASE_URL / JIRA_EMAIL /
    JIRA_API_TOKEN are set. De-dup is done with a JQL search on a label that
    carries the finding fingerprint -- the same idea as the mock. Closing a
    ticket POSTs a workflow transition to the 'Done' state.
    """

    def __init__(self):
        import requests  # noqa
        self.requests = requests
        self.base = os.environ["JIRA_BASE_URL"].rstrip("/")
        self.auth = (os.environ["JIRA_EMAIL"], os.environ["JIRA_API_TOKEN"])
        self.project = os.environ.get("JIRA_PROJECT_KEY", "CLOUDSEC")

    def find_by_fingerprint(self, fp):
        jql = f'project = {self.project} AND labels = "{fp}"'
        r = self.requests.post(
            f"{self.base}/rest/api/3/search",
            json={"jql": jql, "maxResults": 1, "fields": ["status"]},
            auth=self.auth,
        )
        issues = r.json().get("issues", [])
        if not issues:
            return None
        return {"key": issues[0]["key"],
                "status": issues[0]["fields"]["status"]["name"]}

    def create_issue(self, fp, summary, description, priority):
        payload = {"fields": {
            "project": {"key": self.project},
            "summary": summary,
            "description": description,
            "issuetype": {"name": "Bug"},
            "priority": {"name": priority},
            "labels": [fp, "securityhub-automation"],
        }}
        r = self.requests.post(
            f"{self.base}/rest/api/3/issue", json=payload, auth=self.auth)
        return r.json()["key"]

    def add_comment(self, fp, comment):
        issue = self.find_by_fingerprint(fp)
        if issue:
            self.requests.post(
                f"{self.base}/rest/api/3/issue/{issue['key']}/comment",
                json={"body": comment}, auth=self.auth)

    def close_issue(self, fp, comment):
        issue = self.find_by_fingerprint(fp)
        if not issue:
            return
        self.add_comment(fp, comment)
        # Look up the transition id that lands the issue in a Done state.
        r = self.requests.get(
            f"{self.base}/rest/api/3/issue/{issue['key']}/transitions",
            auth=self.auth)
        for t in r.json().get("transitions", []):
            if t["to"]["statusCategory"]["key"] == "done":
                self.requests.post(
                    f"{self.base}/rest/api/3/issue/{issue['key']}/transitions",
                    json={"transition": {"id": t["id"]}}, auth=self.auth)
                break


def get_jira():
    if os.environ.get("JIRA_BASE_URL"):
        print("[jira] using REAL Jira Cloud API")
        return RealJira()
    print("[jira] using MOCK Jira (set JIRA_BASE_URL to go live)")
    return MockJira()


# ---------------------------------------------------------------------------
# 5. (OPTIONAL) REAL SECURITY HUB  --  boto3 get_findings. Mock by default.
# ---------------------------------------------------------------------------

def load_findings(path: str | None) -> dict:
    """
    Default: read a mock ASFF file. If AWS_REGION is set and boto3 + creds are
    available, pull live findings via the standard boto3 credential chain
    (env vars / shared config / IAM role) and return them in the same ASFF
    {"Findings": [...]} shape. Any failure falls back to the mock file so the
    offline demo never crashes.
    """
    if os.environ.get("AWS_REGION") and not path:
        try:
            import boto3  # type: ignore
            print("[securityhub] pulling LIVE findings via boto3.get_findings")
            client = boto3.client("securityhub")
            # Only ACTIVE + still-open findings; ARCHIVED come back via a second
            # call if you want to detect remediations from AWS directly.
            resp = client.get_findings(
                Filters={
                    "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
                },
                MaxResults=100,
            )
            return {"Findings": resp.get("Findings", [])}
        except Exception as e:  # no creds / no boto3 / API error -> mock
            print(f"[securityhub] live pull failed ({type(e).__name__}); using mock")

    path = path or os.path.join(
        os.path.dirname(__file__), "sample_data/securityhub_findings.json")
    with open(path) as fh:
        return json.load(fh)


# ---------------------------------------------------------------------------
# 6. ORCHESTRATE  --  normalize -> triage -> DELTA -> create/update/close -> report
# ---------------------------------------------------------------------------

def run(path: str | None, min_severity: str):
    raw = load_findings(path)
    findings = triage(normalize(raw), min_severity)
    jira = get_jira()

    created, updated, closed = [], [], []
    report_lines = [
        "# AWS Security Hub -> Jira Triage Report",
        f"_Source: ASFF ({raw.get('ScanLabel', 'security hub findings')})  |  "
        f"Generated: {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}  |  "
        f"{len(findings)} findings >= {min_severity} (resolved kept for close)_\n",
    ]

    for f in findings:
        fp = f["fingerprint"]
        existing = jira.find_by_fingerprint(fp)

        # --- DELTA branch 1: finding is resolved/archived -> close its ticket.
        if f["resolved"]:
            if existing and existing.get("status") != "Done":
                jira.close_issue(
                    fp,
                    f"Auto-closed: finding no longer active in latest scan "
                    f"(RecordState={f['record_state']}, "
                    f"Workflow={f['workflow_status']}) on "
                    f"{datetime.now(timezone.utc):%Y-%m-%d}.")
                closed.append((existing["key"], f["title"]))
                status = f"CLOSED   {existing['key']}"
            else:
                # Resolved but we never opened a ticket (or already closed) -> skip.
                status = "skipped  (resolved, no open ticket)"
            report_lines.append(
                f"- **[RESOLVED] {f['title']}** on `{f['resource_id']}` "
                f"-> {status}")
            continue

        # --- DELTA branch 2: active finding we've seen before -> comment only.
        summary = f"[{f['severity']}] {f['title']} ({f['product']}) on {f['resource_type']}"
        body = ai_summary(f)
        if existing:
            jira.add_comment(
                fp,
                f"Still active in latest scan "
                f"({datetime.now(timezone.utc):%Y-%m-%d}).")
            updated.append((existing["key"], summary))
            status = f"updated  {existing['key']}"
        # --- DELTA branch 3: brand-new active finding -> create a ticket.
        else:
            key = jira.create_issue(fp, summary, body, f["jira_priority"])
            created.append((key, summary))
            status = f"CREATED  {key}"

        report_lines.append(
            f"- **{summary}**  (account {f['account']}, priority "
            f"{f['jira_priority']}) -> {status}\n  - {body}")

    report_path = os.path.join(os.path.dirname(__file__), "triage_report.md")
    with open(report_path, "w") as fh:
        fh.write("\n".join(report_lines))

    print(f"\n{'='*64}")
    print(f"  Findings processed : {len(findings)}")
    print(f"  Tickets created    : {len(created)}")
    print(f"  Tickets updated    : {len(updated)} (de-duplicated, not re-created)")
    print(f"  Tickets CLOSED     : {len(closed)} (close-on-remediation)")
    print(f"  Report written     : {report_path}")
    print(f"{'='*64}")
    for key, summary in created:
        print(f"  + {key}  {summary}")
    for key, summary in updated:
        print(f"  ~ {key}  {summary}  (already existed)")
    for key, title in closed:
        print(f"  x {key}  {title}  (remediated -> closed)")


def main():
    p = argparse.ArgumentParser(
        description="AWS Security Hub (ASFF) -> AI triage -> Jira")
    p.add_argument("findings", nargs="?", default=None,
                   help="path to a Security Hub ASFF export (JSON). "
                        "Omit to use the default mock scan or live boto3 pull.")
    p.add_argument("--min-severity", default="LOW",
                   choices=list(SEVERITY_RANK.keys()),
                   help="only create tickets for this severity and above "
                        "(resolved findings are always processed so they close)")
    args = p.parse_args()
    run(args.findings, args.min_severity)


if __name__ == "__main__":
    main()
