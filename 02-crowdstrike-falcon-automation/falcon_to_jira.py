#!/usr/bin/env python3
"""
CrowdStrike Falcon -> Triage -> Jira (+ Slack) automation
=========================================================
CrowdStrike Falcon is two products in one console:

  * EDR (endpoint detection & response)  -> behavioral DETECTIONS
        e.g. credential dumping, web-shell, encoded PowerShell, with the
        MITRE ATT&CK tactic/technique that fired.
  * Falcon Spotlight (vulnerability mgmt) -> CVEs present on hosts.

This tool ingests BOTH, runs them through one pipeline, and routes the
result to Jira + Slack:

    pull detections + spotlight vulns
        -> normalize (two sources -> one schema)
        -> triage (severity -> Jira priority)
        -> fingerprint (stable id)
        -> de-dup / idempotency (re-runs never duplicate)
        -> create-or-update Jira ticket
        -> Slack alert for Critical detections
        -> write a markdown report artifact

Runs fully OFFLINE with mock data (Python stdlib only — no accounts, no pip
install needed). Real Falcon / Jira / Slack / Claude paths are clearly marked
and switch on with environment variables when you have credentials.

Usage:
    python3 falcon_to_jira.py                       # both mock sources
    python3 falcon_to_jira.py --only detections     # EDR detections only
    python3 falcon_to_jira.py --only vulnerabilities # Spotlight CVEs only
    python3 falcon_to_jira.py --min-severity High    # only ticket High+

Why this exists (interview framing):
    A SOC analyst can face hundreds of Falcon detections a day plus a rolling
    Spotlight backlog. Reading each one, judging severity, and opening a Jira
    ticket by hand is hours of repetitive work — and it duplicates tickets when
    the same issue reappears. This pipeline does the whole loop on one command,
    is idempotent (re-runs never duplicate), and uses an optional AI pass to
    DRAFT the human-readable write-up. A human still validates — AI accelerates
    analysis, it doesn't decide.
"""

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

# Optional third-party deps — wrapped so a missing package NEVER crashes the
# offline demo. `requests` is only needed for the real Falcon/Jira/Slack APIs;
# `anthropic` only for live AI summaries. Both are imported lazily at use-site.

# ---------------------------------------------------------------------------
# 1. NORMALIZE  --  Falcon has two very different payloads; unify them.
# ---------------------------------------------------------------------------

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}

# Map Falcon severity -> Jira priority. This is a business decision, so in a
# real deployment you'd confirm the mapping with the team, not hard-code it.
SEVERITY_TO_JIRA_PRIORITY = {
    "Critical": "Highest",
    "High": "High",
    "Medium": "Medium",
    "Low": "Low",
    "Info": "Lowest",
}

# Falcon Spotlight reports severity in UPPERCASE; EDR uses a numeric 0-100
# scale exposed as max_severity_displayname. Normalize both to our vocabulary.
SPOTLIGHT_SEVERITY = {
    "CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium",
    "LOW": "Low", "NONE": "Info", "UNKNOWN": "Info",
}


def _norm_severity(value: str) -> str:
    """Coerce any Falcon severity spelling into our canonical vocabulary."""
    if not value:
        return "Info"
    key = value.strip()
    if key in SEVERITY_RANK:
        return key
    return SPOTLIGHT_SEVERITY.get(key.upper(), key.capitalize())


def normalize_detections(raw: dict) -> list[dict]:
    """Falcon EDR detections (/detects/.../summaries) -> common schema."""
    findings = []
    for r in raw.get("resources", []):
        device = r.get("device", {})
        host = device.get("hostname")
        ip = device.get("local_ip")
        # A detection can carry multiple behaviors; each is its own finding so
        # the MITRE tactic/technique stays attached to the thing that fired.
        for b in r.get("behaviors", []):
            tactic = b.get("tactic", "Unknown")
            technique = b.get("technique", "Unknown")
            tech_id = b.get("technique_id", "")
            findings.append({
                "source": "falcon_edr",
                "kind": "detection",
                "asset": host,
                "ip": ip,
                "platform": device.get("platform_name", ""),
                "cve": None,
                "title": f"{b.get('display_name', technique)} on {host}",
                "severity": _norm_severity(r.get("max_severity_displayname")),
                "score": b.get("severity"),
                "mitre_tactic": tactic,
                "mitre_technique": f"{technique} ({tech_id})" if tech_id else technique,
                "mitre_technique_id": tech_id,
                "process": b.get("filename", ""),
                "cmdline": b.get("cmdline", ""),
                "user": b.get("user_name", ""),
                "description": b.get("description", ""),
                "remediation": (
                    "Isolate the host, kill the offending process, and review "
                    "the parent process chain for initial access."
                ),
                "native_id": r.get("detection_id"),
            })
    return findings


def normalize_spotlight(raw: dict) -> list[dict]:
    """Falcon Spotlight vulnerabilities (/spotlight/...) -> common schema."""
    findings = []
    for r in raw.get("resources", []):
        cve = r.get("cve", {})
        host = r.get("host_info", {})
        apps = r.get("apps", [{}])
        app = apps[0] if apps else {}
        product = app.get("product_name_version", "")
        remediation = app.get("remediation", {}).get("action", "")
        findings.append({
            "source": "falcon_spotlight",
            "kind": "vulnerability",
            "asset": host.get("hostname"),
            "ip": host.get("local_ip"),
            "platform": host.get("platform", ""),
            "cve": cve.get("id"),
            "title": f"{cve.get('id')}: {product}",
            "severity": _norm_severity(cve.get("severity")),
            "score": cve.get("base_score"),
            "mitre_tactic": None,
            "mitre_technique": None,
            "mitre_technique_id": None,
            "process": None,
            "cmdline": None,
            "user": None,
            "description": cve.get("description", ""),
            "remediation": remediation,
            "native_id": r.get("id"),
        })
    return findings


def fingerprint(f: dict) -> str:
    """
    Stable ID used for de-dup / idempotency.

      * detection  -> (asset, technique_id, process)   — same TTP on same host
      * vulnerability -> (asset, CVE)                   — same CVE on same host

    Deliberately NOT the vendor's detection_id: that changes every time the
    behavior re-fires, which would defeat de-dup. We key on the real-world
    identity of the problem, not the alert instance.
    """
    if f["kind"] == "detection":
        key = f"det|{f['asset']}|{f['mitre_technique_id']}|{f['process']}".lower()
        prefix = "FALCON-DET-"
    else:
        key = f"vuln|{f['asset']}|{f['cve']}".lower()
        prefix = "FALCON-VULN-"
    return prefix + hashlib.sha1(key.encode()).hexdigest()[:10]


# ---------------------------------------------------------------------------
# 2. TRIAGE  --  rank, filter, attach Jira priority.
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
    # Highest severity first; detections above vulns at equal severity (an
    # active intrusion outranks a latent CVE).
    kept.sort(
        key=lambda x: (SEVERITY_RANK.get(x["severity"], 0),
                       1 if x["kind"] == "detection" else 0),
        reverse=True,
    )
    return kept


# ---------------------------------------------------------------------------
# 3. AI SUMMARY  --  optional Claude pass. Degrades gracefully with no API key.
# ---------------------------------------------------------------------------

def ai_summary(f: dict) -> str:
    """
    Draft a short, human-readable risk summary for the ticket.

    If ANTHROPIC_API_KEY is set we ask Claude; otherwise we fall back to a
    deterministic template so the pipeline always runs. In the interview this
    is the 'automation using AI' talking point -- but the framing matters:
    the AI DRAFTS the write-up to save analyst time. A human still validates
    severity and exploitability. AI accelerates, it does not decide.
    """
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if api_key:
        try:
            import anthropic  # type: ignore
            client = anthropic.Anthropic(api_key=api_key)
            if f["kind"] == "detection":
                context = (
                    f"EDR detection. MITRE {f['mitre_tactic']} / "
                    f"{f['mitre_technique']}. Process: {f['process']}. "
                    f"Cmdline: {f['cmdline']}. Host: {f['asset']}."
                )
            else:
                context = (
                    f"Spotlight vulnerability {f['cve']} (CVSS {f['score']}) "
                    f"on {f['asset']}. {f['description']}"
                )
            prompt = (
                "You are a SOC analyst writing a Jira ticket. In 2 sentences, "
                "explain the business risk and the single most important next "
                "action. Be specific and do not invent facts.\n\n"
                f"Finding: {context}"
            )
            msg = client.messages.create(
                model="claude-sonnet-4-6",
                max_tokens=180,
                messages=[{"role": "user", "content": prompt}],
            )
            return msg.content[0].text.strip()
        except Exception as e:  # network/sdk/quota -> fall back, never crash
            return _template_summary(f) + f"  (AI fallback: {type(e).__name__})"
    return _template_summary(f)


def _template_summary(f: dict) -> str:
    if f["kind"] == "detection":
        return (
            f"{f['severity']} EDR detection on {f['asset']} ({f['ip']}). "
            f"MITRE ATT&CK: {f['mitre_tactic']} / {f['mitre_technique']}. "
            f"Process '{f['process']}' run by '{f['user']}'. {f['description']} "
            f"Recommended action: {f['remediation']}"
        )
    return (
        f"{f['severity']} vulnerability {f['cve']} (CVSS {f['score']}) on "
        f"{f['asset']} ({f['ip']}). {f['description']} "
        f"Recommended action: {f['remediation']}"
    )


# ---------------------------------------------------------------------------
# 4. JIRA  --  mock client (default) + real REST client (flip with env vars).
# ---------------------------------------------------------------------------

class MockJira:
    """
    Local stand-in for Jira. Persists 'created' tickets to a JSON file so that
    de-duplication / idempotency is demonstrable across runs: run the script
    twice and the second run updates (comments) instead of re-creating.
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
        key = f"SEC-{2000 + len(self.tickets)}"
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
            "labels": [fp, "falcon-automation"],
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
# 5. SLACK  --  mock alert (default) + real webhook (flip with env var).
# ---------------------------------------------------------------------------

def slack_alert(text: str):
    """
    Page the on-call channel for Critical EDR detections.

    Real path: POST the message to SLACK_WEBHOOK_URL. Mock path: just print it
    with a [slack] prefix so the demo shows the alert would have fired. Network
    errors are swallowed so a Slack outage never breaks the ticketing pipeline.
    """
    webhook = os.environ.get("SLACK_WEBHOOK_URL")
    if webhook:
        try:
            import requests  # noqa
            requests.post(webhook, json={"text": text}, timeout=5)
            print(f"[slack] sent -> {text}")
            return
        except Exception as e:
            print(f"[slack] send failed ({type(e).__name__}); message: {text}")
            return
    print(f"[slack] (mock) would alert #soc-oncall -> {text}")


# ---------------------------------------------------------------------------
# 6. INGEST  --  mock files (default) or real Falcon API (flip with env vars).
# ---------------------------------------------------------------------------

def load_mock(which: str) -> tuple[list[dict], list[dict]]:
    """Read the bundled sample_data/*.json and normalize."""
    base = os.path.join(os.path.dirname(__file__), "sample_data")
    detections, vulns = [], []
    if which in ("both", "detections"):
        with open(os.path.join(base, "falcon_detections.json")) as fh:
            detections = normalize_detections(json.load(fh))
    if which in ("both", "vulnerabilities"):
        with open(os.path.join(base, "falcon_spotlight.json")) as fh:
            vulns = normalize_spotlight(json.load(fh))
    return detections, vulns


def load_falcon_api(which: str) -> tuple[list[dict], list[dict]]:
    """
    Real CrowdStrike Falcon ingestion. Activated when FALCON_CLIENT_ID /
    FALCON_CLIENT_SECRET are set. Mirrors the actual API flow:

      OAuth2 : POST /oauth2/token (client_id+secret -> bearer token)
      EDR    : GET  /detects/queries/detects/v1   -> list of detection ids
               POST /detects/entities/summaries/GET/v1 -> full summaries
      Spotlight: GET /spotlight/combined/vulnerabilities/v1 -> CVEs on hosts
    """
    import requests  # noqa
    base = os.environ.get("FALCON_BASE_URL", "https://api.crowdstrike.com").rstrip("/")

    # --- OAuth2: trade client credentials for a short-lived bearer token. ---
    tok = requests.post(
        f"{base}/oauth2/token",
        data={
            "client_id": os.environ["FALCON_CLIENT_ID"],
            "client_secret": os.environ["FALCON_CLIENT_SECRET"],
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=15,
    )
    token = tok.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    detections, vulns = [], []

    if which in ("both", "detections"):
        # Step 1: query for detection ids (filter to new + high severity).
        q = requests.get(
            f"{base}/detects/queries/detects/v1",
            headers=headers,
            params={"filter": "status:'new'+max_severity:>=70", "limit": 200},
            timeout=30,
        )
        ids = q.json().get("resources", [])
        if ids:
            # Step 2: hydrate the ids into full detection summaries.
            s = requests.post(
                f"{base}/detects/entities/summaries/GET/v1",
                headers=headers, json={"ids": ids}, timeout=30,
            )
            detections = normalize_detections(s.json())

    if which in ("both", "vulnerabilities"):
        v = requests.get(
            f"{base}/spotlight/combined/vulnerabilities/v1",
            headers=headers,
            params={"filter": "status:'open'", "limit": 400},
            timeout=30,
        )
        vulns = normalize_spotlight(v.json())

    return detections, vulns


def ingest(which: str) -> tuple[list[dict], list[dict]]:
    if os.environ.get("FALCON_CLIENT_ID") and os.environ.get("FALCON_CLIENT_SECRET"):
        print("[falcon] using REAL CrowdStrike Falcon API")
        return load_falcon_api(which)
    print("[falcon] using MOCK sample_data (set FALCON_CLIENT_ID to go live)")
    return load_mock(which)


# ---------------------------------------------------------------------------
# 7. ORCHESTRATE
# ---------------------------------------------------------------------------

def run(which: str, min_severity: str):
    detections, vulns = ingest(which)
    findings = triage(detections + vulns, min_severity)
    jira = get_jira()

    n_det = sum(1 for f in findings if f["kind"] == "detection")
    n_vuln = sum(1 for f in findings if f["kind"] == "vulnerability")

    created, updated, alerted = [], [], []
    report_lines = [
        "# CrowdStrike Falcon Triage Report",
        f"_Generated: {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}  |  "
        f"{len(findings)} findings >= {min_severity} "
        f"({n_det} EDR detections, {n_vuln} Spotlight vulns)_\n",
    ]

    for f in findings:
        fp = f["fingerprint"]
        summary = f"[{f['severity']}] {f['title']}"
        body = ai_summary(f)

        existing = jira.find_by_fingerprint(fp)
        if existing:                       # idempotent: comment, don't duplicate
            jira.add_comment(
                fp,
                f"Still present in latest Falcon pull "
                f"({datetime.now(timezone.utc):%Y-%m-%d}).",
            )
            updated.append((existing["key"], summary))
            status = f"updated  {existing['key']}"
        else:
            key = jira.create_issue(fp, summary, body, f["jira_priority"])
            created.append((key, summary))
            status = f"CREATED  {key}"
            # Page on-call only for genuinely new Critical EDR detections —
            # an active intrusion, not a latent CVE. Avoids alert fatigue.
            if f["kind"] == "detection" and f["severity"] == "Critical":
                slack_alert(
                    f":rotating_light: CRITICAL EDR detection {key} on "
                    f"{f['asset']} — {f['mitre_tactic']} / "
                    f"{f['mitre_technique']} (process {f['process']})"
                )
                alerted.append(key)

        if f["kind"] == "detection":
            tag = f"MITRE {f['mitre_tactic']} / {f['mitre_technique']}"
        else:
            tag = f"CVE {f['cve']} (CVSS {f['score']})"
        report_lines.append(
            f"- **{summary}**  ({tag}, priority {f['jira_priority']}) "
            f"-> {status}\n  - {body}"
        )

    # Write the report artifact (this is what 'auto-upload to Confluence' pushes).
    report_path = os.path.join(os.path.dirname(__file__), "triage_report.md")
    with open(report_path, "w") as fh:
        fh.write("\n".join(report_lines))

    print(f"\n{'='*64}")
    print(f"  Findings processed : {len(findings)}  "
          f"({n_det} detections, {n_vuln} vulnerabilities)")
    print(f"  Tickets created    : {len(created)}")
    print(f"  Tickets updated    : {len(updated)} (de-duplicated, not re-created)")
    print(f"  Slack alerts fired : {len(alerted)} (new Critical detections)")
    print(f"  Report written     : {report_path}")
    print(f"{'='*64}")
    for key, summary in created:
        print(f"  + {key}  {summary}")
    for key, summary in updated:
        print(f"  ~ {key}  {summary}  (already existed)")


def main():
    p = argparse.ArgumentParser(
        description="CrowdStrike Falcon -> triage -> Jira (+ Slack)")
    p.add_argument("--only", default="both",
                   choices=["both", "detections", "vulnerabilities"],
                   help="ingest only EDR detections or only Spotlight vulns")
    p.add_argument("--min-severity", default="Low",
                   choices=list(SEVERITY_RANK.keys()),
                   help="only create tickets for this severity and above")
    args = p.parse_args()
    run(args.only, args.min_severity)


if __name__ == "__main__":
    main()
