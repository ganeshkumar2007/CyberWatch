# CyberWatch — 24/7 Automated Cybersecurity & Threat Radar

A zero-cost, zero-API-key cybersecurity early-warning system built on the official **CISA Known Exploited Vulnerabilities (KEV)** catalog. CyberWatch pairs a live SOC-style dark dashboard with 24/7 GitHub Actions automation, instant [ntfy.sh](https://ntfy.sh/) mobile push alerts, and a fully installable offline PWA.

---

## How CyberWatch Works 24/7 (Even When Your Laptop Is Off)

```
  CISA KEV JSON feed                 GitHub Actions (cloud, every 6h)
  cisa.gov/.../kev.json  ──────────▶  scripts/monitor.py
                                        │
                       ┌────────────────┼─────────────────┐
                       ▼                ▼                 ▼
              data/threats.json   data/threats-data.js   ntfy.sh push
              (snapshot + diff)   (file:// dashboard)    (phone alert)
                       │                │
                       └────────┬───────┘
                                ▼
                     Auto-commit to GitHub (main)
                                │
                                ▼
                   GitHub Pages → SOC Dashboard (PWA)
                                │
                     Service Worker + localStorage
                                ▼
                  Full offline mode on phone / desktop
```

1. **Cloud scheduler:** `.github/workflows/cyberwatch.yml` runs on a `0 */6 * * *` UTC cron (and can be triggered manually via **Run workflow**). Because it executes on GitHub's servers, monitoring continues while your computer is sleeping or powered off.
2. **Live intelligence:** `scripts/monitor.py` downloads the official CISA KEV JSON feed using only the Python standard library (no API key, no dependencies).
3. **Diff & alert:** It compares the current CVE IDs with the previous `data/threats.json`. Newly added CVEs trigger immediate ntfy.sh push notifications containing the CVE ID, vendor/product, ransomware flag, due date, and NVD link.
4. **Self-updating dashboard:** The workflow commits `data/threats.json` and `data/threats-data.js` back to the repository, so GitHub Pages always serves the freshest snapshot without any local machine running.
5. **Offline resilience:** The dashboard is a PWA. Its Service Worker caches the app shell and latest threat data, while `localStorage` holds an extra copy of the data. When the internet drops, you still see the complete cached threat catalog with an amber **Offline Mode (Cached Data)** badge; live push testing is gracefully disabled until you reconnect.

> **First-run behavior:** On the very first scan there is no previous snapshot, so CyberWatch seeds the baseline (≈1,800+ KEV entries) *without* sending a flood of alerts. Subsequent scans notify you only about genuinely new CVEs.

---

## 2-Minute Setup Guide

### 1. Pick a private ntfy topic
Install the **ntfy** app ([Android](https://play.google.com/store/apps/details?id=io.heckel.ntfy) / [iOS](https://apps.apple.com/us/app/ntfy/id1625396347)) or visit [ntfy.sh](https://ntfy.sh/). Choose a long, hard-to-guess topic name, e.g. `cyberwatch-9f3a2b7c1d4e`, and **subscribe** to it in the app (`+` → server `ntfy.sh` → topic name). Anyone who knows the topic can publish to it, so avoid short/guessable names.

### 2. Add the `NTFY_TOPIC` repository secret
In your GitHub repo: **Settings → Secrets and variables → Actions → New repository secret**

| Name | Value |
| --- | --- |
| `NTFY_TOPIC` | Your topic name only, e.g. `cyberwatch-9f3a2b7c1d4e` (no `https://ntfy.sh/` prefix) |

### 3. Enable Actions write permissions
**Settings → Actions → General → Workflow permissions** → select **Read and write permissions** and save. This lets the bot commit refreshed threat data back to the repo.

### 4. Enable GitHub Pages
**Settings → Pages → Build and deployment** → **Source: Deploy from a branch** → choose `main` and `/ (root)` → **Save**. Your SOC dashboard will be live at `https://<username>.github.io/<repo>/`.

### 5. Test it
Open **Actions → CyberWatch 24/7 Threat Radar → Run workflow**, or open the dashboard's **Live ntfy Test Panel**, enter your topic, and click **Send Test Alert**. You should receive a phone notification within seconds. You can also test from the CLI:

```bash
export NTFY_TOPIC="cyberwatch-9f3a2b7c1d4e"   # PowerShell: $env:NTFY_TOPIC="cyberwatch-9f3a2b7c1d4e"
python scripts/monitor.py --test-alert
```

---

## Offline Mode (PWA)

- **Installable:** `manifest.json` + 192/512 px icons let you add CyberWatch to your home screen or desktop as a standalone app.
- **Service Worker (`sw.js`):** Pre-caches `index.html`, `manifest.json`, CSS, JS, icons, `data/threats-data.js`, and `data/threats.json`. Page navigations and data files use network-first (fresh when online), while the app shell uses cache-first — so the dashboard boots instantly offline.
- **localStorage fallback:** Every successful load stores the latest threat payload under `cyberwatch.threats.v1`. If even the cached data script is unavailable, the app restores data from localStorage.
- **Live status badge:** Green **Online** / amber **Offline Mode (Cached Data)** updates automatically on `online` and `offline` events. While offline, **Send Test Alert** is disabled with a helpful message, and all search, filters, charts, and NVD links continue to work on cached data.
- **Works locally too:** `data/threats-data.js` assigns `window.CYBERWATCH_DATA`, so opening `index.html` directly via `file:///` needs no server and has zero CORS or ES-module issues. (Service Workers require `https://` or `localhost`, so offline PWA caching activates on GitHub Pages or a local HTTP server, not `file:///`.)

---

## Local Quick-Start

Requires **Python 3.9+** only (standard library; no `pip install` needed).

```bash
# 1. Fetch live CISA KEV data and generate data/threats.json + data/threats-data.js
python scripts/monitor.py

# 2. Inspect what would be sent without writing files or alerting
python scripts/monitor.py --dry-run

# 3. Send a sample push notification (set your topic first)
export NTFY_TOPIC="your-secret-topic"      # Windows PowerShell: $env:NTFY_TOPIC="your-secret-topic"
python scripts/monitor.py --test-alert

# 4. Open the dashboard
#    - Double-click index.html (file:/// works), or:
python -m http.server 8000                 # then visit http://localhost:8000 (enables PWA offline mode)
```

---

## Project Layout

```text
CyberWatch/
├── .github/workflows/cyberwatch.yml   # 6-hour cron + manual dispatch + auto-commit
├── .nojekyll                          # Serve all assets verbatim on GitHub Pages
├── index.html                         # SOC-style dashboard markup
├── manifest.json                      # PWA manifest
├── sw.js                              # Offline Service Worker
├── assets/
│   ├── css/styles.css                 # Dark control-room theme (responsive)
│   ├── js/app.js                      # KPIs, charts, filters, ntfy test, offline badge
│   └── icons/                         # SVG + 192/512 PNG PWA icons
├── data/
│   ├── threats.json                   # Saved CISA KEV snapshot + scan metadata
│   └── threats-data.js                # window.CYBERWATCH_DATA wrapper for file:///
├── scripts/monitor.py                 # 24/7 fetcher, diff engine & ntfy sender
└── README.md
```

## Dashboard Features

- **KPIs:** Total tracked CVEs, added in the last 30 days, known ransomware-linked threats, and last automated scan timestamp.
- **Interactive exploration:** Full-text search (CVE, vendor, product, name, description, CWE), vendor dropdown, ransomware filter, sort by newest / due date / vendor, and incremental "Load more" rendering.
- **Visual analytics:** Top 8 affected vendors bar chart and a ransomware-vs-other donut chart — both clickable to filter the feed.
- **Threat cards:** CVE ID, vendor & product, vulnerability name, date added, due date (with overdue highlighting), required action, ransomware badge, and a direct NVD detail link.
- **Live ntfy Test Panel:** Publish a sample alert straight from the browser to verify phone delivery.

## Notification Format

Each newly added CVE produces a high-priority ntfy message (urgent for ransomware-linked threats) with the title `New KEV Alert: CVE-YYYY-NNNNN`, CVE ID, vendor/product, vulnerability name, date added, due date, known-ransomware flag, and a clickable NVD link. Up to 25 alerts are sent per run to respect ntfy rate limits.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| Workflow fails to push data | Enable **Read and write permissions** under Settings → Actions → General. |
| No phone notification | Confirm the `NTFY_TOPIC` secret matches the topic subscribed in the ntfy app, then run a manual workflow dispatch or `--test-alert`. |
| "Offline Mode (Cached Data)" while connected | Browser reports `navigator.onLine === false`; check connectivity and reload. Cached data remains fully usable. |
| Dashboard shows stale catalog | Run the workflow manually or `python scripts/monitor.py`, then hard-refresh (the Service Worker refreshes data files network-first). |

## Data Source & Disclaimer

Threat data is sourced from the free, public [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and vulnerability links point to the [NVD](https://nvd.nist.gov/). CyberWatch is an informational monitoring tool — always follow the official `requiredAction` guidance from CISA and your vendors.