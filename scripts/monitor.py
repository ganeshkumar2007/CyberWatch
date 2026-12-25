#!/usr/bin/env python3
"""CyberWatch 24/7 monitor.

Fetches the official CISA Known Exploited Vulnerabilities (KEV) catalog,
detects newly added CVEs compared with the last saved snapshot, updates the
dashboard data files, and pushes instant alerts via ntfy.sh.

Zero third-party dependencies: Python 3.9+ standard library only.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
NTFY_BASE = "https://ntfy.sh"
USER_AGENT = "CyberWatch/1.0 (+https://github.com/CyberWatch/threat-radar)"

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
THREATS_JSON = DATA_DIR / "threats.json"
THREATS_JS = DATA_DIR / "threats-data.js"

# Guard against flooding ntfy if the catalog is ever refreshed with a large backlog.
MAX_ALERTS_PER_RUN = 25
REQUEST_TIMEOUT = 30


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def atomic_write(path: Path, content: str) -> None:
    """Write UTF-8 text atomically so partial files are never committed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".cyberwatch-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def http_request(url: str, *, data: bytes | None = None, headers: dict[str, str] | None = None,
                 timeout: int = REQUEST_TIMEOUT) -> bytes:
    req = urllib.request.Request(url, data=data, headers=headers or {}, method="POST" if data else "GET")
    req.add_header("User-Agent", USER_AGENT)
    with urllib.request.urlopen(req, timeout=timeout) as response:
        return response.read()


def fetch_kev_feed(url: str = CISA_KEV_URL) -> dict[str, Any]:
    """Download the live CISA KEV JSON catalog with one retry on transient errors."""
    last_error: Exception | None = None
    for attempt in (1, 2):
        try:
            raw = http_request(url, headers={"Accept": "application/json"})
            payload = json.loads(raw.decode("utf-8"))
            vulns = payload.get("vulnerabilities")
            if not isinstance(vulns, list) or not vulns:
                raise ValueError("CISA KEV feed is missing a non-empty 'vulnerabilities' list")
            return payload
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
            last_error = exc
            print(f"[warn] CISA KEV fetch attempt {attempt}/2 failed: {exc}", file=sys.stderr)
    raise RuntimeError(f"Could not fetch CISA KEV feed: {last_error}")


def normalize_vulnerability(item: dict[str, Any]) -> dict[str, Any]:
    """Keep the authoritative CISA KEV fields for the dashboard."""
    fields = (
        "cveID",
        "vendorProject",
        "product",
        "vulnerabilityName",
        "dateAdded",
        "shortDescription",
        "requiredAction",
        "dueDate",
        "knownRansomwareCampaignUse",
        "notes",
        "cwes",
    )
    return {key: item[key] for key in fields if key in item}


def load_previous(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[warn] Could not read existing {path}: {exc}; treating as fresh baseline", file=sys.stderr)
        return None


def nvd_link(cve_id: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{urllib.parse.quote(cve_id, safe='')}"


def ntfy_topic_url(topic: str) -> str:
    clean = topic.strip().strip("/")
    if not clean:
        raise ValueError("NTFY_TOPIC is empty")
    if any(part in ("", ".", "..") for part in clean.split("/")):
        raise ValueError("NTFY_TOPIC contains an invalid path segment")
    return f"{NTFY_BASE}/{urllib.parse.quote(clean, safe='/')}"


def build_alert(vuln: dict[str, Any], *, test: bool = False) -> tuple[str, str, dict[str, str]]:
    cve = vuln.get("cveID", "CVE-UNKNOWN")
    vendor = vuln.get("vendorProject", "Unknown vendor")
    product = vuln.get("product", "Unknown product")
    name = vuln.get("vulnerabilityName", "Known Exploited Vulnerability")
    ransomware = str(vuln.get("knownRansomwareCampaignUse", "Unknown")).strip().lower() == "known"
    due = vuln.get("dueDate") or "See CISA guidance"
    added = vuln.get("dateAdded") or "Unknown"
    link = nvd_link(cve)

    title = f"CyberWatch TEST: {cve}" if test else f"New KEV Alert: {cve}"
    body = "\n".join(
        [
            f"*{'Test notification — ' if test else ''}New CISA KEV threat detected*",
            "",
            f"*CVE:* {cve}",
            f"*Vendor / Product:* {vendor} / {product}",
            f"*Vulnerability:* {name}",
            f"*Date Added:* {added}  |  *Due Date:* {due}",
            f"*Known Ransomware Use:* {'YES — RANSOMWARE-LINKED' if ransomware else 'No'}",
            f"*NVD Details:* {link}",
        ]
    )
    headers = {
        "Title": title,
        "Tags": "rotating_light,warning" if ransomware else "shield,new",
        "Priority": "urgent" if ransomware else "high",
        "Markdown": "yes",
        "Click": link,
        "Content-Type": "text/plain; charset=utf-8",
    }
    return title, body, headers


def send_ntfy(topic: str, vuln: dict[str, Any], *, test: bool = False) -> bool:
    url = ntfy_topic_url(topic)
    title, body, headers = build_alert(vuln, test=test)
    try:
        http_request(url, data=body.encode("utf-8"), headers=headers, timeout=15)
        print(f"[ok] ntfy alert sent: {title}")
        return True
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        print(f"[error] ntfy alert failed ({title}): {exc}", file=sys.stderr)
        return False


def resolve_topic(cli_topic: str | None) -> str:
    topic = (cli_topic or os.environ.get("NTFY_TOPIC") or "").strip()
    if not topic:
        raise ValueError(
            "NTFY_TOPIC is not set. Set the environment variable (or pass --topic) "
            "to your ntfy.sh topic name to receive push alerts."
        )
    return topic


def send_test_alert(cli_topic: str | None) -> int:
    try:
        topic = resolve_topic(cli_topic)
        ntfy_topic_url(topic)
    except ValueError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 1
    sample = {
        "cveID": "CVE-2026-0001",
        "vendorProject": "CyberWatch",
        "product": "Threat Radar",
        "vulnerabilityName": "Sample Test Alert — Push Notifications Are Working",
        "dateAdded": utc_now()[:10],
        "dueDate": (dt.date.today() + dt.timedelta(days=14)).isoformat(),
        "knownRansomwareCampaignUse": "Known",
    }
    ok = send_ntfy(topic, sample, test=True)
    print(f"[info] Topic: {topic}")
    return 0 if ok else 1


def write_outputs(payload: dict[str, Any]) -> None:
    json_text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    atomic_write(THREATS_JSON, json_text)

    # Escaping '<' prevents '</script>' inside feed text from breaking the HTML page.
    js_json = json.dumps(payload, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e")
    js_text = (
        "/* Auto-generated by scripts/monitor.py from the CISA KEV catalog. Do not edit. */\n"
        "window.CYBERWATCH_DATA = " + js_json + ";\n"
    )
    atomic_write(THREATS_JS, js_text)


def run_monitor(cli_topic: str | None, dry_run: bool) -> int:
    feed = fetch_kev_feed()
    now = utc_now()
    vulns = [normalize_vulnerability(v) for v in feed["vulnerabilities"]]
    vulns.sort(key=lambda v: (v.get("dateAdded", ""), v.get("cveID", "")), reverse=True)

    previous = load_previous(THREATS_JSON)
    previous_ids = {
        str(v.get("cveID"))
        for v in (previous or {}).get("vulnerabilities", [])
        if isinstance(v, dict) and v.get("cveID")
    }
    new_vulns = [v for v in vulns if v.get("cveID") and str(v["cveID"]) not in previous_ids]

    payload = {
        "generated_at": now,
        "source": CISA_KEV_URL,
        "catalog_version": feed.get("catalogVersion", ""),
        "date_released": feed.get("dateReleased", ""),
        "count": len(vulns),
        "last_scan": now,
        "last_new_cves": [v["cveID"] for v in new_vulns],
        "vulnerabilities": vulns,
    }

    if previous is None:
        print(f"[info] Baseline seeded with {len(vulns)} CISA KEV vulnerabilities (no alerts sent).")
    else:
        print(f"[info] Scan complete: {len(vulns)} tracked, {len(new_vulns)} new CVE(s).")

    if dry_run:
        print("[info] --dry-run: skipping file writes and ntfy alerts.")
        for v in new_vulns[:10]:
            print(f"  - {v.get('cveID')} | {v.get('vendorProject')} / {v.get('product')}")
        return 0

    write_outputs(payload)
    print(f"[ok] Updated {THREATS_JSON.relative_to(ROOT)} and {THREATS_JS.relative_to(ROOT)}")

    if not new_vulns:
        print("[info] No new CVEs; no notifications sent.")
        return 0

    try:
        topic = resolve_topic(cli_topic)
    except ValueError as exc:
        print(f"[warn] {exc}", file=sys.stderr)
        print("[info] Threat data was still updated; push notifications skipped.")
        return 0

    to_alert = new_vulns[:MAX_ALERTS_PER_RUN]
    if len(new_vulns) > MAX_ALERTS_PER_RUN:
        print(f"[warn] Sending first {MAX_ALERTS_PER_RUN} of {len(new_vulns)} new alerts to avoid rate limits.")
    failed = sum(not send_ntfy(topic, v) for v in to_alert)
    return 1 if failed == len(to_alert) else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="CyberWatch CISA KEV monitor and ntfy alert sender")
    parser.add_argument("--test-alert", action="store_true", help="Send a sample test alert to ntfy.sh and exit")
    parser.add_argument("--topic", help="Override NTFY_TOPIC for this run")
    parser.add_argument("--dry-run", action="store_true", help="Fetch and compare without writing files or alerting")
    args = parser.parse_args()

    if args.test_alert:
        return send_test_alert(args.topic)
    return run_monitor(args.topic, args.dry_run)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[info] Interrupted.", file=sys.stderr)
        sys.exit(130)
