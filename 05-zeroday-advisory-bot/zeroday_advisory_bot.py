#!/usr/bin/env python3
"""
Zero-day Advisory Bot  --  CVE feed -> match company assets -> advisory email
=============================================================================
Automates the PROACTIVE side of vulnerability management -- the part that
happens BEFORE a scanner ever flags you:

    read new CVEs (Hacker News / NVD)  ->  understand the vuln
    ->  check Confluence/CMDB for which assets run the affected product
    ->  VERSION-COMPARE (affected if running version < fixed version)
    ->  draft an advisory email to the owning team asking them to confirm
        their version (especially "downgraded version" cases)  ->  get on a call
    ->  track it (optional Jira ticket)

Runs fully OFFLINE with mock data (no accounts, no network) using ONLY the
Python standard library. The real paths need NO credentials -- the NVD API 2.0
and the Hacker News RSS feed are both public -- and switch on with one env var.

Usage:
    python3 zeroday_advisory_bot.py                     # mock feed (default)
    CVE_SOURCE=nvd python3 zeroday_advisory_bot.py      # live NVD API 2.0
    CVE_SOURCE=rss python3 zeroday_advisory_bot.py      # live Hacker News RSS
    python3 zeroday_advisory_bot.py --jira              # also open tracking tickets

Why this exists (interview framing):
    A scanner tells you about a box AFTER you own the vuln. This works the other
    way: a CVE drops on Hacker News this morning, and within minutes you know
    *which of your assets are affected, which team owns them, and an email is
    drafted asking them to confirm their version* -- including the senior's
    "downgraded firmware" Cisco case, where a box that was rolled back to an old
    version is silently exposed again. AI drafts the plain-English risk; a human
    validates and sends. AI accelerates, it does not decide.
"""

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))


# ---------------------------------------------------------------------------
# 1. CVE FEED  --  mock (default, offline) + two real, credential-free paths.
# ---------------------------------------------------------------------------

def load_cves(source: str) -> list[dict]:
    """
    Return CVEs in one common schema regardless of where they came from.

    source = mock : read the bundled JSON file -> fully offline, no network.
    source = nvd  : NVD API 2.0 (public, no key needed) via `requests`.
    source = rss  : TheHackerNews RSS via `feedparser`.

    Both real paths are wrapped so a missing package or no network degrades to
    the mock feed instead of crashing the demo.
    """
    if source == "nvd":
        cves = _load_from_nvd()
        if cves is not None:
            return cves
        print("[feed] NVD path unavailable -> falling back to mock feed")
    elif source == "rss":
        cves = _load_from_rss()
        if cves is not None:
            return cves
        print("[feed] RSS path unavailable -> falling back to mock feed")

    path = os.path.join(HERE, "sample_data", "mock_cve_feed.json")
    with open(path) as fh:
        return json.load(fh)["cves"]


def _load_from_nvd():
    """Live NVD API 2.0 -- public, no credentials. Returns None on any failure."""
    try:
        import requests  # optional dependency
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        # Recently-published CVEs; NVD caps the window at 120 days.
        resp = requests.get(url, params={"resultsPerPage": 50}, timeout=15)
        resp.raise_for_status()
        out = []
        for item in resp.json().get("vulnerabilities", []):
            c = item["cve"]
            out.append(_from_nvd_record(c))
        print(f"[feed] pulled {len(out)} CVEs from NVD API 2.0")
        return out
    except Exception as e:  # no requests / no network / rate-limited
        print(f"[feed] NVD fetch failed ({type(e).__name__}: {e})")
        return None


def _from_nvd_record(c: dict) -> dict:
    """Map one NVD 2.0 CVE record into our common schema (best-effort)."""
    cve_id = c.get("id", "UNKNOWN")
    descs = c.get("descriptions", [])
    summary = next((d["value"] for d in descs if d.get("lang") == "en"), "")
    vendor = product = ""
    affected = fixed = ""
    # NVD encodes affected products as CPE configurations; pull the first match.
    for conf in c.get("configurations", []):
        for node in conf.get("nodes", []):
            for cpe in node.get("cpeMatch", []):
                parts = cpe.get("criteria", "").split(":")
                if len(parts) > 4:
                    vendor = vendor or parts[3]
                    product = product or parts[4]
                if cpe.get("versionEndExcluding"):
                    fixed = cpe["versionEndExcluding"]
                    affected = f"< {fixed}"
    metrics = c.get("metrics", {})
    cvss = severity = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            data = metrics[key][0]["cvssData"]
            cvss = data.get("baseScore")
            severity = data.get("baseSeverity", "").title() or _sev_from_cvss(cvss)
            break
    return {
        "cve_id": cve_id, "published": c.get("published", ""),
        "vendor": vendor.replace("_", " ").title(),
        "product": product.replace("_", " ").title(),
        "affected_versions": affected, "fixed_version": fixed,
        "cvss": cvss, "severity": severity or "Unknown",
        "title": f"{product} {cve_id}".strip(), "summary": summary,
        "exploited_in_wild": False,
        "reference": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }


def _load_from_rss():
    """Live TheHackerNews RSS. Returns None on any failure (no feedparser/net)."""
    try:
        import feedparser  # optional dependency
        feed = feedparser.parse("https://feeds.feedburner.com/TheHackersNews")
        if not feed.entries:
            return None
        out = []
        for entry in feed.entries[:25]:
            text = f"{entry.get('title','')} {entry.get('summary','')}"
            cve_id = (re.search(r"CVE-\d{4}-\d{4,7}", text) or [None])
            cve_id = cve_id.group(0) if hasattr(cve_id, "group") else None
            out.append({
                "cve_id": cve_id or "N/A",
                "published": entry.get("published", ""),
                "vendor": "", "product": entry.get("title", ""),
                "affected_versions": "", "fixed_version": "",
                "cvss": None, "severity": "Unknown",
                "title": entry.get("title", ""),
                "summary": re.sub("<[^<]+?>", "", entry.get("summary", "")),
                "exploited_in_wild": False, "reference": entry.get("link", ""),
            })
        print(f"[feed] pulled {len(out)} stories from TheHackerNews RSS")
        return out
    except Exception as e:
        print(f"[feed] RSS fetch failed ({type(e).__name__}: {e})")
        return None


def _sev_from_cvss(score) -> str:
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "Unknown"
    if s >= 9.0:
        return "Critical"
    if s >= 7.0:
        return "High"
    if s >= 4.0:
        return "Medium"
    return "Low"


# ---------------------------------------------------------------------------
# 2. VERSION COMPARISON  --  the core of "are we actually affected?".
# ---------------------------------------------------------------------------
#
# This is the part that makes the senior's "downgraded version" case work. A
# product name match is NOT enough -- a box on a DOWNGRADED firmware below the
# fixed version is exposed, while a box already patched above it is not. We
# compare versions numerically so "affected if running_version < fixed_version".

def parse_version(v: str) -> tuple:
    """'9.12.4' -> (9, 12, 4). Non-numeric chunks are dropped, so '23H2' and
    'r17.1.2' still compare sensibly. Returns a tuple for lexicographic compare."""
    nums = re.findall(r"\d+", str(v or ""))
    return tuple(int(n) for n in nums) if nums else (0,)


def version_lt(a: str, b: str) -> bool:
    """True if version a < version b, padding the shorter side with zeros so
    (9, 12) compares correctly against (9, 16, 4)."""
    ta, tb = parse_version(a), parse_version(b)
    length = max(len(ta), len(tb))
    ta += (0,) * (length - len(ta))
    tb += (0,) * (length - len(tb))
    return ta < tb


def is_affected(asset: dict, cve: dict) -> bool:
    """
    An asset is affected if the product matches AND its running version is below
    the CVE's fixed version. If we can't determine a fixed version (e.g. a raw
    RSS story), we flag it for human review rather than silently dropping it.
    """
    if not _product_matches(asset, cve):
        return False
    fixed = cve.get("fixed_version")
    if not fixed:
        return True  # unknown fix line -> surface it, let a human decide
    return version_lt(asset.get("version", ""), fixed)


def _product_matches(asset: dict, cve: dict) -> bool:
    """Loose product/vendor match -- inventory and feeds name things slightly
    differently ('Adaptive Security Appliance' vs 'ASA'), so we normalize and
    check for token overlap on the product, scoped by vendor when both list it."""
    a_prod = _norm(asset.get("product"))
    c_prod = _norm(cve.get("product"))
    if not a_prod or not c_prod:
        return False
    a_vendor = _norm(asset.get("vendor"))
    c_vendor = _norm(cve.get("vendor"))
    if a_vendor and c_vendor and a_vendor not in c_vendor and c_vendor not in a_vendor:
        return False
    return a_prod in c_prod or c_prod in a_prod


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9 ]", "", str(s or "").lower()).strip()


def fingerprint(cve_id: str, asset_id: str) -> str:
    """Stable id for a (CVE, asset) advisory -> de-dup / idempotency across runs."""
    key = f"{cve_id}|{asset_id}".lower()
    return "ADV-" + hashlib.sha1(key.encode()).hexdigest()[:10]


# ---------------------------------------------------------------------------
# 3. AI RISK SUMMARY  --  optional Claude pass. Degrades gracefully, no key.
# ---------------------------------------------------------------------------

def ai_risk_summary(cve: dict, asset: dict) -> str:
    """
    Plain-English risk paragraph for the email body.

    If ANTHROPIC_API_KEY is set we ask Claude to translate the CVE into business
    risk for THIS asset; otherwise a deterministic template is used so the bot
    always runs offline. Interview framing: this DRAFTS the write-up to save the
    analyst time -- the analyst still validates the CVE and approves the send.
    AI accelerates, it does not decide.
    """
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if api_key:
        try:
            import anthropic  # type: ignore
            client = anthropic.Anthropic(api_key=api_key)
            prompt = (
                "You are an application-security analyst writing to an asset-owning "
                "team. In 2-3 sentences, plain English, explain the business risk of "
                "this CVE for THIS specific asset and the single most important thing "
                "they must confirm or do. Do not invent facts.\n\n"
                f"CVE: {json.dumps(cve)}\n\nAsset: {json.dumps(asset)}"
            )
            msg = client.messages.create(
                model="claude-sonnet-4-6",
                max_tokens=220,
                messages=[{"role": "user", "content": prompt}],
            )
            return msg.content[0].text.strip()
        except Exception as e:  # network/sdk/quota -> fall back, never crash
            return _template_risk(cve, asset) + f"\n\n(AI fallback: {type(e).__name__})"
    return _template_risk(cve, asset)


def _template_risk(cve: dict, asset: dict) -> str:
    wild = " It is reported exploited in the wild." if cve.get("exploited_in_wild") else ""
    return (
        f"{cve.get('severity','Unknown')} severity (CVSS {cve.get('cvss','?')}). "
        f"{cve.get('summary','')}{wild} Our inventory lists {asset['hostname']} "
        f"running {asset['product']} {asset['version']}, which is below the fixed "
        f"version {cve.get('fixed_version','(see advisory)')}, so it is potentially "
        f"affected and needs confirmation."
    )


# ---------------------------------------------------------------------------
# 4. ADVISORY EMAIL  --  draft only. The send hook is GUARDED, never active.
# ---------------------------------------------------------------------------

def draft_advisory_email(cve: dict, asset: dict, risk: str) -> tuple[str, str]:
    """Return (subject, body) for the advisory email. We DRAFT only."""
    flag = "[ACTION REQUIRED] " if cve.get("severity") in ("Critical", "High") else ""
    subject = (
        f"{flag}{cve['cve_id']} may affect {asset['hostname']} "
        f"({asset['product']}) - please confirm your version"
    )

    downgrade_line = ""
    note = (asset.get("version_note") or "").lower()
    if "downgrad" in note or "roll" in note:
        downgrade_line = (
            f"\nNOTE: our records show this host was DOWNGRADED to "
            f"{asset['version']}. Downgraded/rolled-back versions are a common way "
            f"a host quietly drops back below the fixed version and becomes "
            f"exposed again -- this is exactly the case we need you to verify.\n"
        )

    body = f"""Hi {asset['owning_team']} team,

A new vulnerability was published today that may affect an asset you own. We are
reaching out PROACTIVELY (before our scanners run) so we can confirm exposure and
act early.

  CVE        : {cve['cve_id']}  ({cve.get('severity','Unknown')}, CVSS {cve.get('cvss','?')})
  Affected   : {cve.get('vendor','')} {cve.get('product','')} {cve.get('affected_versions','')}
  Fixed in   : {cve.get('fixed_version','see advisory')}
  Reference  : {cve.get('reference','')}

  Your asset : {asset['hostname']}  ({asset['asset_id']}, {asset['environment']})
  We have it as: {asset['product']} {asset['version']}
{downgrade_line}
Why we think you may be affected:
{risk}

Can you please confirm, by reply:
  1. The EXACT version this host is currently running (not the version it was
     originally deployed with -- the *current* one, including any rollback).
  2. Whether it is at or above the fixed version {cve.get('fixed_version','(see advisory)')}.
  3. If it is below the fixed version, your earliest patch / roll-forward window.

If it is confirmed affected we would like a quick 15-minute call today to agree a
remediation plan. Reply with a couple of slots that work and we will send an invite.

Thanks,
Application Security Automation
(This advisory was auto-drafted from a CVE feed and reviewed before sending.)
"""
    return subject, body


def write_advisory_file(out_dir: str, fp: str, cve: dict, asset: dict,
                        subject: str, body: str) -> str:
    """Write the draft to out/ as a .eml-style file. We do NOT send."""
    os.makedirs(out_dir, exist_ok=True)
    safe = f"{cve['cve_id']}_{asset['asset_id']}".replace("/", "-")
    path = os.path.join(out_dir, f"{safe}.eml")
    headers = (
        f"To: {asset['contact_email']}\n"
        f"From: appsec-automation@example.com\n"
        f"X-Advisory-Id: {fp}\n"
        f"X-CVE: {cve['cve_id']}\n"
        f"Subject: {subject}\n"
        f"\n"
    )
    with open(path, "w") as fh:
        fh.write(headers + body)
    return path


def send_email_REAL(asset: dict, subject: str, body: str):
    """
    GUARDED real-send hook -- intentionally NOT called anywhere in this demo.

    In production you would flip this on behind an approval gate. Three common
    real backends (all left inert here):

        # 1. SMTP / sendmail (stdlib smtplib):
        # import smtplib
        # from email.message import EmailMessage
        # msg = EmailMessage(); msg["To"] = asset["contact_email"]
        # msg["From"] = "appsec-automation@example.com"; msg["Subject"] = subject
        # msg.set_content(body)
        # with smtplib.SMTP(os.environ["SMTP_HOST"]) as s: s.send_message(msg)

        # 2. Microsoft Graph sendMail (enterprise mail):
        # requests.post(f"{GRAPH}/users/{sender}/sendMail",
        #               headers={"Authorization": f"Bearer {token}"},
        #               json={"message": {...}})

    We deliberately draft-only so a human validates the CVE and approves each
    send. Drafting is automated; sending stays a human decision.
    """
    raise NotImplementedError("Real send is intentionally disabled in the demo.")


# ---------------------------------------------------------------------------
# 5. DE-DUP STATE  --  remember which (CVE, asset) advisories we already drafted.
# ---------------------------------------------------------------------------

class AdvisoryState:
    """Local JSON record of generated advisories so re-runs are idempotent."""

    PATH = os.path.join(HERE, ".advisory_state.json")

    def __init__(self):
        self.data = {}
        if os.path.exists(self.PATH):
            with open(self.PATH) as fh:
                self.data = json.load(fh)

    def seen(self, fp: str) -> bool:
        return fp in self.data

    def record(self, fp: str, cve_id: str, asset_id: str, path: str):
        self.data[fp] = {
            "cve": cve_id, "asset": asset_id, "draft": path,
            "generated": datetime.now(timezone.utc).isoformat(),
        }
        self._save()

    def _save(self):
        with open(self.PATH, "w") as fh:
            json.dump(self.data, fh, indent=2)


# ---------------------------------------------------------------------------
# 6. JIRA  --  optional tracking ticket. Same Mock/Real pattern as Project 1.
# ---------------------------------------------------------------------------

class MockJira:
    """Local stand-in for Jira; persists to JSON so de-dup is demonstrable."""

    STORE = os.path.join(HERE, ".mock_jira_store.json")

    def __init__(self):
        self.tickets = {}
        if os.path.exists(self.STORE):
            with open(self.STORE) as fh:
                self.tickets = json.load(fh)

    def find_by_fingerprint(self, fp):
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

    def _save(self):
        with open(self.STORE, "w") as fh:
            json.dump(self.tickets, fh, indent=2)


class RealJira:
    """Real Jira Cloud REST client -- on when JIRA_BASE_URL/EMAIL/API_TOKEN set."""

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
            json={"jql": jql, "maxResults": 1}, auth=self.auth)
        issues = r.json().get("issues", [])
        return {"key": issues[0]["key"]} if issues else None

    def create_issue(self, fp, summary, description, priority):
        payload = {"fields": {
            "project": {"key": self.project},
            "summary": summary, "description": description,
            "issuetype": {"name": "Task"},
            "priority": {"name": priority},
            "labels": [fp, "zeroday-advisory"],
        }}
        r = self.requests.post(
            f"{self.base}/rest/api/3/issue", json=payload, auth=self.auth)
        return r.json()["key"]


def get_jira():
    if os.environ.get("JIRA_BASE_URL"):
        print("[jira] using REAL Jira Cloud API")
        return RealJira()
    print("[jira] using MOCK Jira (set JIRA_BASE_URL to go live)")
    return MockJira()


SEVERITY_TO_JIRA_PRIORITY = {
    "Critical": "Highest", "High": "High", "Medium": "Medium",
    "Low": "Low", "Unknown": "Medium",
}


# ---------------------------------------------------------------------------
# 7. ORCHESTRATE
# ---------------------------------------------------------------------------

def run(source: str, make_tickets: bool):
    cves = load_cves(source)
    with open(os.path.join(HERE, "sample_data", "asset_inventory.json")) as fh:
        assets = json.load(fh)["assets"]

    state = AdvisoryState()
    jira = get_jira() if make_tickets else None
    out_dir = os.path.join(HERE, "out")

    drafted, skipped, matches = [], [], 0
    report = [
        "# Zero-day Advisory Report",
        f"_Source: {source}  |  Generated: "
        f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}  |  "
        f"{len(cves)} CVEs checked against {len(assets)} assets_\n",
        "| CVE | Severity | Asset | Owning team | Status |",
        "|-----|----------|-------|-------------|--------|",
    ]

    for cve in cves:
        for asset in assets:
            if not is_affected(asset, cve):
                continue
            matches += 1
            fp = fingerprint(cve["cve_id"], asset["asset_id"])

            if state.seen(fp):
                skipped.append((cve["cve_id"], asset["hostname"]))
                status = "already drafted (de-duped)"
            else:
                risk = ai_risk_summary(cve, asset)
                subject, body = draft_advisory_email(cve, asset, risk)
                path = write_advisory_file(out_dir, fp, cve, asset, subject, body)
                state.record(fp, cve["cve_id"], asset["asset_id"], path)
                drafted.append((cve["cve_id"], asset["hostname"], path))
                status = f"DRAFTED -> {os.path.relpath(path, HERE)}"

                if jira is not None and not jira.find_by_fingerprint(fp):
                    prio = SEVERITY_TO_JIRA_PRIORITY.get(cve.get("severity"), "Medium")
                    summary = f"[{cve.get('severity')}] {cve['cve_id']} - confirm version on {asset['hostname']}"
                    key = jira.create_issue(fp, summary, body, prio)
                    status += f"  +Jira {key}"

            report.append(
                f"| {cve['cve_id']} | {cve.get('severity','?')} | "
                f"{asset['hostname']} | {asset['owning_team']} | {status} |"
            )

    report_path = os.path.join(HERE, "advisory_report.md")
    with open(report_path, "w") as fh:
        fh.write("\n".join(report) + "\n")

    print(f"\n{'='*64}")
    print(f"  CVEs checked        : {len(cves)}")
    print(f"  Assets in inventory : {len(assets)}")
    print(f"  (CVE, asset) matches: {matches}")
    print(f"  Advisories drafted  : {len(drafted)}")
    print(f"  Already drafted     : {len(skipped)} (de-duped, not re-generated)")
    print(f"  Report written      : {os.path.relpath(report_path, HERE)}")
    print(f"{'='*64}")
    for cve_id, host, path in drafted:
        print(f"  + {cve_id:16} {host:14} -> {os.path.relpath(path, HERE)}")
    for cve_id, host in skipped:
        print(f"  ~ {cve_id:16} {host:14} (already drafted)")
    if not drafted and not skipped:
        print("  (no assets matched -- nothing to draft)")


def main():
    p = argparse.ArgumentParser(
        description="Zero-day advisory bot: CVE feed -> match assets -> advisory email")
    p.add_argument("--source", default=os.environ.get("CVE_SOURCE", "mock"),
                   choices=["mock", "nvd", "rss"],
                   help="CVE feed: mock (offline default), nvd (live API), rss (Hacker News)")
    p.add_argument("--jira", action="store_true",
                   help="also create a Jira tracking ticket per advisory")
    args = p.parse_args()
    run(args.source, args.jira)


if __name__ == "__main__":
    main()
