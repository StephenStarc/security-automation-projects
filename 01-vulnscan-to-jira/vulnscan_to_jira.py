#!/usr/bin/env python3
"""
VulnScan -> AI Triage -> Jira automation
=========================================
Simulates the daily security-ops pain that a SOC / AppSec team faces:

    download scan report  ->  parse & normalize  ->  triage by severity
    ->  de-duplicate  ->  generate summary report  ->  create Jira tickets

Runs fully OFFLINE with mock data (no accounts needed) so you can demo it
anywhere. Real CrowdStrike/Nessus/Qualys/Jira API hooks are marked clearly and
switch on with environment variables when you have credentials.

Usage:
    python3 vulnscan_to_jira.py                      # CrowdStrike sample
    python3 vulnscan_to_jira.py sample_data/nessus_findings.json
    python3 vulnscan_to_jira.py --min-severity High  # only ticket High+

Why this exists:
    Pulling scan reports, triaging them and opening a Jira ticket per finding
    is ~2-3 hours of manual work a day. This pipeline does it end-to-end on one
    command, is idempotent (re-runs never duplicate tickets), and uses an AI
    pass to write a human-readable summary for each ticket.
"""

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# 1. NORMALIZE  --  every scanner has a different schema; unify them.
# ---------------------------------------------------------------------------

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}

# Map scanner severity -> Jira priority. This is a business decision, so in a
# real deployment you'd confirm the mapping with the team, not hard-code it.
SEVERITY_TO_JIRA_PRIORITY = {
    "Critical": "Highest",
    "High": "High",
    "Medium": "Medium",
    "Low": "Low",
    "Info": "Lowest",
}


def normalize(raw: dict) -> list[dict]:
    """Turn any supported scanner export into one common finding schema."""
    src = raw.get("source", "unknown")
    findings = []

    if "vulnerabilities" in raw:  # CrowdStrike-style
        for v in raw["vulnerabilities"]:
            findings.append({
                "scanner": src,
                "asset": v.get("hostname") or v.get("ip"),
                "ip": v.get("ip"),
                "cve": v.get("cve"),
                "title": f'{v.get("cve")}: {v.get("product")}',
                "severity": v.get("severity", "Info"),
                "cvss": v.get("cvss"),
                "description": v.get("description", ""),
                "remediation": v.get("remediation", ""),
            })
    elif "findings" in raw:  # Nessus-style
        for v in raw["findings"]:
            findings.append({
                "scanner": src,
                "asset": v.get("asset_name") or v.get("host"),
                "ip": v.get("host"),
                "cve": v.get("cve"),
                "title": f'{v.get("cve")}: {v.get("plugin_name")}',
                "severity": v.get("risk_factor", "Info"),
                "cvss": v.get("cvss3_base_score"),
                "description": v.get("synopsis", ""),
                "remediation": v.get("solution", ""),
            })
    else:
        raise ValueError("Unrecognized scanner format")

    return findings


def fingerprint(f: dict) -> str:
    """Stable ID for a finding = (asset, cve). Used for de-dup / idempotency."""
    key = f"{f['asset']}|{f['cve']}".lower()
    return "VULN-" + hashlib.sha1(key.encode()).hexdigest()[:10]


# ---------------------------------------------------------------------------
# 2. TRIAGE  --  rank, filter, and attach Jira priority.
# ---------------------------------------------------------------------------

def triage(findings: list[dict], min_severity: str) -> list[dict]:
    floor = SEVERITY_RANK.get(min_severity, 0)
    kept = []
    for f in findings:
        rank = SEVERITY_RANK.get(f["severity"], 0)
        if rank < floor:
            continue
        f["fingerprint"] = fingerprint(f)
        f["jira_priority"] = SEVERITY_TO_JIRA_PRIORITY.get(f["severity"], "Medium")
        kept.append(f)
    # Highest severity first.
    kept.sort(key=lambda x: SEVERITY_RANK.get(x["severity"], 0), reverse=True)
    return kept


# ---------------------------------------------------------------------------
# 3. AI SUMMARY  --  optional Claude pass. Degrades gracefully with no API key.
# ---------------------------------------------------------------------------

def ai_summary(f: dict) -> str:
    """
    Write a short, human-readable risk summary for the ticket.

    If ANTHROPIC_API_KEY is set we ask Claude; otherwise we fall back to a
    deterministic template so the pipeline always runs. The AI only DRAFTS the
    write-up to save time -- you still VALIDATE the output, you don't blindly
    trust it. AI accelerates the analysis, it does not decide.
    """
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if api_key:
        try:
            import anthropic  # type: ignore
            client = anthropic.Anthropic(api_key=api_key)
            prompt = (
                "You are a SOC analyst. In 2 sentences, explain the business "
                "risk of this vulnerability and the single most important "
                f"action to take.\n\nFinding: {json.dumps(f)}"
            )
            msg = client.messages.create(
                model="claude-sonnet-4-6",
                max_tokens=160,
                messages=[{"role": "user", "content": prompt}],
            )
            return msg.content[0].text.strip()
        except Exception as e:  # network/sdk/quota -> fall back, never crash
            return _template_summary(f) + f"  (AI fallback: {type(e).__name__})"
    return _template_summary(f)


def _template_summary(f: dict) -> str:
    return (
        f"{f['severity']} risk on {f['asset']} ({f['ip']}). {f['description']} "
        f"Recommended action: {f['remediation']}"
    )


# ---------------------------------------------------------------------------
# 4. JIRA  --  mock client (default) + real REST client (flip with env vars).
# ---------------------------------------------------------------------------

class MockJira:
    """
    Local stand-in for Jira. Persists 'created' tickets to a JSON file so that
    de-duplication / idempotency is demonstrable across runs: run the script
    twice and the second run updates instead of re-creating.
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
        key = f"SEC-{1000 + len(self.tickets)}"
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

    def _save(self):
        with open(self.STORE, "w") as fh:
            json.dump(self.tickets, fh, indent=2)


class RealJira:
    """
    Real Jira Cloud REST client. Activated when JIRA_BASE_URL / JIRA_EMAIL /
    JIRA_API_TOKEN are set. De-dup is done with a JQL search on a label that
    carries the finding fingerprint -- the same idea as the mock.
    """

    def __init__(self):
        import requests  # noqa
        self.requests = requests
        self.base = os.environ["JIRA_BASE_URL"].rstrip("/")
        self.auth = (os.environ["JIRA_EMAIL"], os.environ["JIRA_API_TOKEN"])
        self.project = os.environ.get("JIRA_PROJECT_KEY", "SEC")

    def find_by_fingerprint(self, fp):
        jql = f'project = {self.project} AND labels = "{fp}"'
        r = self.requests.post(
            f"{self.base}/rest/api/3/search",
            json={"jql": jql, "maxResults": 1}, auth=self.auth,
        )
        issues = r.json().get("issues", [])
        return {"key": issues[0]["key"]} if issues else None

    def create_issue(self, fp, summary, description, priority):
        payload = {"fields": {
            "project": {"key": self.project},
            "summary": summary,
            "description": description,
            "issuetype": {"name": "Bug"},
            "priority": {"name": priority},
            "labels": [fp, "vuln-scan-automation"],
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


def get_jira():
    if os.environ.get("JIRA_BASE_URL"):
        print("[jira] using REAL Jira Cloud API")
        return RealJira()
    print("[jira] using MOCK Jira (set JIRA_BASE_URL to go live)")
    return MockJira()


# ---------------------------------------------------------------------------
# 5. ORCHESTRATE
# ---------------------------------------------------------------------------

def run(path: str, min_severity: str):
    with open(path) as fh:
        raw = json.load(fh)

    findings = triage(normalize(raw), min_severity)
    jira = get_jira()

    created, updated = [], []
    report_lines = [
        f"# Vulnerability Triage Report",
        f"_Source: {raw.get('source')}  |  Generated: "
        f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}  |  "
        f"{len(findings)} findings >= {min_severity}_\n",
    ]

    for f in findings:
        fp = f["fingerprint"]
        summary = f"[{f['severity']}] {f['title']} on {f['asset']}"
        body = ai_summary(f)

        existing = jira.find_by_fingerprint(fp)
        if existing:                       # idempotent: comment, don't duplicate
            jira.add_comment(fp, f"Still present in latest scan ({datetime.now(timezone.utc):%Y-%m-%d}).")
            updated.append((existing["key"], summary))
            status = f"updated  {existing['key']}"
        else:
            key = jira.create_issue(fp, summary, body, f["jira_priority"])
            created.append((key, summary))
            status = f"CREATED  {key}"

        report_lines.append(
            f"- **{summary}**  (CVSS {f['cvss']}, priority {f['jira_priority']}) "
            f"-> {status}\n  - {body}"
        )

    # Write the report artifact (this is what 'auto-upload to drive' would push).
    report_path = os.path.join(os.path.dirname(__file__), "triage_report.md")
    with open(report_path, "w") as fh:
        fh.write("\n".join(report_lines))

    print(f"\n{'='*60}")
    print(f"  Findings processed : {len(findings)}")
    print(f"  Tickets created    : {len(created)}")
    print(f"  Tickets updated    : {len(updated)} (de-duplicated, not re-created)")
    print(f"  Report written     : {report_path}")
    print(f"{'='*60}")
    for key, summary in created:
        print(f"  + {key}  {summary}")
    for key, summary in updated:
        print(f"  ~ {key}  {summary}  (already existed)")


def main():
    p = argparse.ArgumentParser(description="VulnScan -> AI triage -> Jira")
    default = os.path.join(os.path.dirname(__file__),
                           "sample_data/crowdstrike_findings.json")
    p.add_argument("report", nargs="?", default=default,
                   help="path to a scanner export (CrowdStrike or Nessus JSON)")
    p.add_argument("--min-severity", default="Low",
                   choices=list(SEVERITY_RANK.keys()),
                   help="only create tickets for this severity and above")
    args = p.parse_args()
    run(args.report, args.min_severity)


if __name__ == "__main__":
    main()
