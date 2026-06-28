#!/usr/bin/env python3
"""
Microsoft Defender XDR alerts -> enrich -> AI triage -> Jira + Slack
===================================================================
Simulates the daily SOC pain of running on Microsoft Defender:

    pull alerts (Graph Security API)  ->  enrich (device/user/MITRE/evidence)
    ->  normalize  ->  triage by severity  ->  de-duplicate
    ->  create Jira tickets  ->  Slack-alert the High/Critical ones

A Defender tenant can fire hundreds of alerts a day. An analyst can't open a
Jira ticket for each by hand, and the same alert re-firing must not create
fifty duplicate tickets. This pipeline does the whole thing on one command, is
idempotent (re-runs never duplicate), and uses an AI pass to write a
human-readable summary -- which a human still validates.

Runs fully OFFLINE with mock data (no Azure tenant needed) so you can demo it
anywhere. The real Microsoft Graph Security path and the real Jira/Slack paths
are marked clearly and switch on with environment variables.

Usage:
    python3 defender_to_jira.py                       # mock alerts
    python3 defender_to_jira.py --min-severity high   # only ticket High+
    python3 defender_to_jira.py sample_data/defender_alerts.json

Why this exists (interview framing):
    Defender XDR is the EDR/SIEM. Microsoft Graph Security is the API in front
    of it. The automation pulls alerts, enriches each with the affected device,
    user and MITRE technique, triages, de-dupes, and opens exactly one Jira
    ticket per real alert -- notifying Slack for the urgent ones.
"""

import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

# `requests` is optional; the offline demo uses only the stdlib. The real Jira
# path uses it if present. Wrapped so a missing package never breaks the demo.
try:
    import requests  # type: ignore
except Exception:  # pragma: no cover - absence is a valid, handled state
    requests = None


# ---------------------------------------------------------------------------
# 1. NORMALIZE  --  Graph Security alerts_v2 is nested; flatten to one schema.
# ---------------------------------------------------------------------------

# Defender uses lowercase severities; map to our internal Title-case ranking.
SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Informational": 0}

DEFENDER_SEVERITY = {
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Informational",
}

# Map alert severity -> Jira priority. This is a business decision, so in a
# real deployment you'd confirm the mapping with the team, not hard-code it.
SEVERITY_TO_JIRA_PRIORITY = {
    "Critical": "Highest",
    "High": "High",
    "Medium": "Medium",
    "Low": "Low",
    "Informational": "Lowest",
}

# A tiny MITRE ATT&CK lookup so the ticket reads in plain English instead of a
# bare technique ID. A real deployment would pull the full ATT&CK catalog.
MITRE_TECHNIQUES = {
    "T1059.001": "PowerShell (Command & Scripting Interpreter)",
    "T1027": "Obfuscated/Encoded Files or Information",
    "T1003.001": "LSASS Memory (OS Credential Dumping)",
    "T1204.002": "Malicious File (User Execution)",
    "T1078": "Valid Accounts",
    "T1562.001": "Disable or Modify Tools (Impair Defenses)",
    "T1486": "Data Encrypted for Impact (Ransomware)",
}


def _extract_evidence(alert: dict) -> dict:
    """
    Pull the device, user and a key process/file out of the evidence[] array.

    Graph Security evidence is a list of typed objects discriminated by
    @odata.type (deviceEvidence, userEvidence, processEvidence, ...). This is
    the ENRICHMENT step: it turns a flat alert into 'who, where, what'.
    """
    device = user = process = ipinfo = None
    for ev in alert.get("evidence", []):
        kind = ev.get("@odata.type", "")
        if kind.endswith("deviceEvidence") and device is None:
            device = ev.get("deviceDnsName") or ev.get("mdeDeviceId")
        elif kind.endswith("userEvidence") and user is None:
            acct = ev.get("userAccount", {})
            user = acct.get("userPrincipalName") or acct.get("accountName")
        elif kind.endswith("processEvidence") and process is None:
            process = ev.get("processCommandLine")
        elif kind.endswith("fileEvidence") and process is None:
            process = (ev.get("fileDetails") or {}).get("fileName")
        elif kind.endswith("ipEvidence"):
            ip = ev.get("ipAddress")
            cc = ev.get("countryLetterCode")
            tag = f"{ip} ({cc})" if cc else ip
            ipinfo = f"{ipinfo}, {tag}" if ipinfo else tag
    return {"device": device, "user": user, "process": process, "ip": ipinfo}


def _mitre_enrich(technique_ids: list) -> list:
    """Turn ['T1003.001'] -> ['T1003.001 LSASS Memory (...)']."""
    out = []
    for tid in technique_ids or []:
        name = MITRE_TECHNIQUES.get(tid)
        out.append(f"{tid} {name}" if name else tid)
    return out


def normalize(raw: dict) -> list:
    """Turn a Graph Security alerts_v2 response into one common alert schema."""
    alerts = raw.get("value")
    if alerts is None:
        raise ValueError("Unrecognized Defender format (no 'value' array)")

    findings = []
    for a in alerts:
        ev = _extract_evidence(a)
        findings.append({
            "source": a.get("serviceSource", "microsoftDefender"),
            "alert_id": a.get("id"),
            "title": a.get("title", "Defender alert"),
            "category": a.get("category", ""),
            "severity": DEFENDER_SEVERITY.get(a.get("severity", "low"), "Low"),
            "status": a.get("status", ""),
            "determination": a.get("determination", ""),
            "description": a.get("description", ""),
            "remediation": a.get("recommendedActions", ""),
            "mitre": _mitre_enrich(a.get("mitreTechniques", [])),
            "device": ev["device"],
            "user": ev["user"],
            "process": ev["process"],
            "ip": ev["ip"],
        })
    return findings


def fingerprint(f: dict) -> str:
    """
    Stable ID for an alert = (device-or-user, title, MITRE). Used for de-dup /
    idempotency. The provider alert ID changes per re-fire, so we deliberately
    DON'T key on it -- we key on what the alert *means*, so the same threat on
    the same host collapses to one ticket no matter how many times it fires.
    """
    anchor = f["device"] or f["user"] or "unknown"
    key = f"{anchor}|{f['title']}|{','.join(f['mitre'])}".lower()
    return "DEF-" + hashlib.sha1(key.encode()).hexdigest()[:10]


# ---------------------------------------------------------------------------
# 2. TRIAGE  --  rank, filter, and attach Jira priority.
# ---------------------------------------------------------------------------

def triage(findings: list, min_severity: str) -> list:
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
    deterministic template so the pipeline always runs. In the interview this
    is your 'automation using AI' talking point -- but note the AI ACCELERATES
    the write-up, it does NOT decide severity or response. A human validates.
    """
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if api_key:
        try:
            import anthropic  # type: ignore
            client = anthropic.Anthropic(api_key=api_key)
            prompt = (
                "You are a SOC analyst triaging a Microsoft Defender alert. In "
                "2 sentences, explain the business risk and the single most "
                f"important containment action. Alert: {json.dumps(f)}"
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
    who = f["user"] or "an account"
    where = f["device"] or "an unknown host"
    mitre = "; ".join(f["mitre"]) or "n/a"
    return (
        f"{f['severity']} {f['category']} alert affecting {who} on {where}. "
        f"{f['description']} MITRE: {mitre}. "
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
    carries the alert fingerprint -- the same idea as the mock.
    """

    def __init__(self):
        if requests is None:
            raise RuntimeError("`requests` not installed; cannot use real Jira")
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
            "labels": [fp, "defender-alert-automation"],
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
# 5. MICROSOFT GRAPH SECURITY  --  real alert source (flip with env vars).
# ---------------------------------------------------------------------------

def fetch_defender_alerts(path: str) -> dict:
    """
    Return Graph Security alerts_v2 JSON.

    If MS_TENANT_ID / MS_CLIENT_ID / MS_CLIENT_SECRET are set we do the real
    thing: an Azure AD client-credentials OAuth2 token grant, then a GET against
    the Microsoft Graph Security API. Otherwise we read the local mock file so
    the demo runs fully offline. Uses only the stdlib (urllib) so there is no
    dependency to install for the real path either.
    """
    tenant = os.environ.get("MS_TENANT_ID")
    client_id = os.environ.get("MS_CLIENT_ID")
    secret = os.environ.get("MS_CLIENT_SECRET")

    if tenant and client_id and secret:
        print("[defender] using REAL Microsoft Graph Security API")
        token = _graph_token(tenant, client_id, secret)
        req = urllib.request.Request(
            "https://graph.microsoft.com/v1.0/security/alerts_v2",
            headers={"Authorization": f"Bearer {token}"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode())

    print("[defender] using MOCK alerts (set MS_TENANT_ID to go live)")
    with open(path) as fh:
        return json.load(fh)


def _graph_token(tenant: str, client_id: str, secret: str) -> str:
    """Azure AD app client-credentials OAuth2: get a Graph access token."""
    data = urllib.parse.urlencode({
        "client_id": client_id,
        "client_secret": secret,
        "scope": "https://graph.microsoft.com/.default",
        "grant_type": "client_credentials",
    }).encode()
    url = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
    with urllib.request.urlopen(urllib.request.Request(url, data=data), timeout=30) as resp:
        return json.loads(resp.read().decode())["access_token"]


# ---------------------------------------------------------------------------
# 6. SLACK  --  notify for High/Critical alerts. Mock prints; real posts webhook.
# ---------------------------------------------------------------------------

def slack_notify(text: str):
    """
    Post an alert to Slack. With SLACK_WEBHOOK_URL set we POST the real webhook
    (stdlib only); otherwise we print a [slack] line so the demo shows exactly
    what would have been sent. Never crashes the pipeline on a Slack failure --
    a broken notifier must not stop tickets from being created.
    """
    url = os.environ.get("SLACK_WEBHOOK_URL")
    if not url:
        print(f"  [slack:mock] {text}")
        return
    try:
        body = json.dumps({"text": text}).encode()
        req = urllib.request.Request(
            url, data=body, headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=10)
        print(f"  [slack:sent] {text}")
    except Exception as e:  # notifier failure must never break ticketing
        print(f"  [slack:error] {type(e).__name__} -- ticket still created")


# ---------------------------------------------------------------------------
# 7. ORCHESTRATE
# ---------------------------------------------------------------------------

def run(path: str, min_severity: str):
    raw = fetch_defender_alerts(path)
    findings = triage(normalize(raw), min_severity)
    jira = get_jira()

    created, updated, notified = [], [], 0
    report_lines = [
        "# Microsoft Defender Alert Triage Report",
        f"_Generated: {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}  |  "
        f"{len(findings)} alerts >= {min_severity}_\n",
    ]

    for f in findings:
        fp = f["fingerprint"]
        summary = f"[{f['severity']}] {f['title']} on {f['device'] or f['user']}"
        body = ai_summary(f)

        existing = jira.find_by_fingerprint(fp)
        if existing:                       # idempotent: comment, don't duplicate
            jira.add_comment(fp, f"Alert re-fired in latest Defender pull ({datetime.now(timezone.utc):%Y-%m-%d}).")
            updated.append((existing["key"], summary))
            status = f"updated  {existing['key']}"
        else:
            key = jira.create_issue(fp, summary, body, f["jira_priority"])
            created.append((key, summary))
            status = f"CREATED  {key}"
            # Slack only on NEW High/Critical -- don't spam on re-fires or lows.
            if SEVERITY_RANK.get(f["severity"], 0) >= SEVERITY_RANK["High"]:
                slack_notify(f":rotating_light: {summary}  ->  {key}")
                notified += 1

        mitre = "; ".join(f["mitre"]) or "n/a"
        report_lines.append(
            f"- **{summary}**  (priority {f['jira_priority']}, MITRE {mitre}) "
            f"-> {status}\n  - {body}"
        )

    # Write the report artifact (this is what 'auto-upload to Confluence' would push).
    report_path = os.path.join(os.path.dirname(__file__), "triage_report.md")
    with open(report_path, "w") as fh:
        fh.write("\n".join(report_lines))

    print(f"\n{'='*60}")
    print(f"  Alerts processed   : {len(findings)}")
    print(f"  Tickets created    : {len(created)}")
    print(f"  Tickets updated    : {len(updated)} (de-duplicated, not re-created)")
    print(f"  Slack alerts sent  : {notified} (new High/Critical only)")
    print(f"  Report written     : {report_path}")
    print(f"{'='*60}")
    for key, summary in created:
        print(f"  + {key}  {summary}")
    for key, summary in updated:
        print(f"  ~ {key}  {summary}  (already existed)")


def main():
    p = argparse.ArgumentParser(description="Defender alerts -> enrich -> Jira + Slack")
    default = os.path.join(os.path.dirname(__file__),
                           "sample_data/defender_alerts.json")
    p.add_argument("alerts", nargs="?", default=default,
                   help="path to a Graph Security alerts_v2 JSON export")
    p.add_argument("--min-severity", default="Low",
                   choices=list(SEVERITY_RANK.keys()),
                   help="only create tickets for this severity and above")
    args = p.parse_args()
    run(args.alerts, args.min_severity)


if __name__ == "__main__":
    main()
