from __future__ import annotations

import gzip
import http.client
import json
import os
import sqlite3
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Optional

from . import util

DB_DIR = os.path.expanduser("~/.local/share/enumtool")
DB_PATH = os.path.join(DB_DIR, "cve.db")

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000
MIN_CVSS = 4.0
MAX_AGE_YEARS = 10

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS cve (
    cve_id      TEXT PRIMARY KEY,
    description TEXT,
    cvss        REAL,
    severity    TEXT,
    published   TEXT,
    refs        TEXT
);

CREATE TABLE IF NOT EXISTS cpe_match (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id                  TEXT NOT NULL,
    vendor                  TEXT NOT NULL,
    product                 TEXT NOT NULL,
    version_start           TEXT,
    version_start_including INTEGER DEFAULT 1,
    version_end             TEXT,
    version_end_excluding   INTEGER DEFAULT 1,
    exact_version           TEXT,
    FOREIGN KEY (cve_id) REFERENCES cve(cve_id)
);

CREATE INDEX IF NOT EXISTS idx_cpe_vendor_product
    ON cpe_match(vendor, product);
CREATE INDEX IF NOT EXISTS idx_cpe_cve
    ON cpe_match(cve_id);
"""


def _auto_unzip() -> bool:
    """If cve.db is missing but cve.db.zip exists in the repo, unzip it."""
    if os.path.exists(DB_PATH):
        return True
    # Look for the zip in the repo root (next to scanner.py)
    import zipfile
    candidates = [
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "cve.db.zip"),
        os.path.join(os.getcwd(), "cve.db.zip"),
    ]
    for zpath in candidates:
        if os.path.isfile(zpath):
            util.log(f"extracting CVE database from {zpath}...", level="step")
            try:
                util.ensure_dir(DB_DIR)
                with zipfile.ZipFile(zpath, "r") as zf:
                    zf.extract("cve.db", DB_DIR)
                if os.path.exists(DB_PATH):
                    util.log("CVE database ready", level="ok")
                    return True
            except (zipfile.BadZipFile, OSError, KeyError) as exc:
                util.log(f"failed to extract cve.db.zip: {exc}", level="err")
    return False


def db_exists() -> bool:
    if os.path.exists(DB_PATH):
        return True
    return _auto_unzip()


def db_age_str() -> str:
    if not db_exists():
        return "no database"
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.execute("SELECT value FROM meta WHERE key='updated'")
        row = cur.fetchone()
        conn.close()
        if row:
            return row[0]
    except (sqlite3.Error, OSError):
        pass
    return "unknown"


WINDOW_DAYS = 120

def _date_str(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")

def update_db(api_key: str = "") -> bool:
    util.ensure_dir(DB_DIR)

    # Resume support: write directly to the real DB path so progress survives crashes
    fresh = not os.path.exists(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(_SCHEMA)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")

    now = datetime.now(timezone.utc)
    cutoff = now.replace(year=now.year - MAX_AGE_YEARS)

    # Check where we left off (if resuming a partial download)
    resume_date = None
    if not fresh:
        cur = conn.execute("SELECT value FROM meta WHERE key='last_window'")
        row = cur.fetchone()
        if row:
            try:
                resume_date = datetime.fromisoformat(row[0])
                util.log(f"resuming from {resume_date.strftime('%Y-%m-%d')}",
                         level="info")
            except ValueError:
                pass

    window_start = resume_date if resume_date else cutoff

    # Count what we already have
    total_cves = conn.execute("SELECT COUNT(*) FROM cve").fetchone()[0]
    total_matches = conn.execute("SELECT COUNT(*) FROM cpe_match").fetchone()[0]

    if window_start >= now:
        util.log("database already up to date", level="ok")
        conn.close()
        return True

    util.log("downloading NVD CVE database (this takes a while without "
             "an API key)...", level="step")
    if total_cves:
        util.log(f"  resuming: {total_cves} CVEs, {total_matches} CPE matches "
                 f"already in DB", level="dim")

    while window_start < now:
        window_end = min(window_start + timedelta(days=WINDOW_DAYS), now)
        util.log(f"  window: {window_start.strftime('%Y-%m-%d')} to "
                 f"{window_end.strftime('%Y-%m-%d')}", level="dim")

        start_idx = 0
        window_total = None

        while True:
            url = (f"{NVD_API}?resultsPerPage={PAGE_SIZE}"
                   f"&startIndex={start_idx}"
                   f"&pubStartDate={_date_str(window_start)}"
                   f"&pubEndDate={_date_str(window_end)}")

            data = _fetch_json(url, api_key=api_key)
            if data is None:
                util.log("NVD API request failed; progress saved — "
                         "rerun to resume", level="err")
                conn.execute(
                    "INSERT OR REPLACE INTO meta (key, value) "
                    "VALUES ('last_window', ?)",
                    (window_start.isoformat(),))
                conn.commit()
                conn.close()
                return False

            if window_total is None:
                window_total = data.get("totalResults", 0)

            vulns = data.get("vulnerabilities", [])
            if not vulns:
                break

            for item in vulns:
                cve_obj = item.get("cve", {})
                n_c, n_m = _process_cve(conn, cve_obj)
                total_cves += n_c
                total_matches += n_m

            conn.commit()
            start_idx += len(vulns)

            if start_idx >= window_total:
                break

            time.sleep(0.6 if not api_key else 0.1)

        util.log(f"    {window_total} CVEs in window, "
                 f"{total_cves} kept total, {total_matches} CPE matches",
                 level="dim")

        # Save checkpoint after each window
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) "
            "VALUES ('last_window', ?)",
            (window_end.isoformat(),))
        conn.commit()

        window_start = window_end
        time.sleep(0.6 if not api_key else 0.1)

    # Mark complete
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('updated', ?)",
        (now.strftime("%Y-%m-%d %H:%M UTC"),))
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('cve_count', ?)",
        (str(total_cves),))
    conn.execute("DELETE FROM meta WHERE key='last_window'")
    conn.commit()
    conn.execute("VACUUM")
    conn.close()

    size_mb = os.path.getsize(DB_PATH) / (1024 * 1024)
    util.log(f"CVE database ready: {total_cves} CVEs, "
             f"{total_matches} CPE matches, {size_mb:.1f} MB",
             level="ok")
    return True


def _process_cve(conn: sqlite3.Connection, cve: dict) -> tuple[int, int]:
    cve_id = cve.get("id", "")
    if not cve_id:
        return 0, 0

    cvss, severity = _extract_cvss(cve)
    if cvss is not None and cvss < MIN_CVSS:
        return 0, 0

    configs = cve.get("configurations", [])
    matches = _extract_cpe_matches(configs)
    if not matches:
        return 0, 0

    desc = ""
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            desc = d.get("value", "")[:500]
            break

    refs = []
    for r in (cve.get("references", []) or [])[:5]:
        url = r.get("url", "")
        if url:
            refs.append(url)

    if cvss is None:
        cvss = 0.0
        severity = "unknown"

    conn.execute(
        "INSERT OR REPLACE INTO cve (cve_id, description, cvss, severity, "
        "published, refs) VALUES (?, ?, ?, ?, ?, ?)",
        (cve_id, desc, cvss, severity,
         cve.get("published", ""), json.dumps(refs)))

    n_matches = 0
    for m in matches:
        conn.execute(
            "INSERT INTO cpe_match (cve_id, vendor, product, exact_version, "
            "version_start, version_start_including, "
            "version_end, version_end_excluding) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (cve_id, m["vendor"], m["product"], m.get("exact"),
             m.get("vs"), 1 if m.get("vs_inc") else 0,
             m.get("ve"), 1 if m.get("ve_exc") else 0))
        n_matches += 1

    return 1, n_matches


def _extract_cvss(cve: dict) -> tuple[Optional[float], str]:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        if not entries:
            continue
        for entry in entries:
            data = entry.get("cvssData", {})
            score = data.get("baseScore")
            if score is not None:
                sev = data.get("baseSeverity", "").lower()
                if not sev:
                    sev = entry.get("baseSeverity", "").lower()
                return float(score), sev
    return None, ""


def _extract_cpe_matches(configs: list) -> list[dict]:
    results = []
    for config in configs:
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable", False):
                    continue
                cpe = match.get("criteria", "")
                parts = cpe.split(":")
                if len(parts) < 6:
                    continue
                vendor = parts[3]
                product = parts[4]
                version = parts[5] if len(parts) > 5 else "*"

                entry = {"vendor": vendor, "product": product}

                vs = match.get("versionStartIncluding")
                vs2 = match.get("versionStartExcluding")
                ve = match.get("versionEndIncluding")
                ve2 = match.get("versionEndExcluding")

                if vs:
                    entry["vs"] = vs
                    entry["vs_inc"] = True
                elif vs2:
                    entry["vs"] = vs2
                    entry["vs_inc"] = False

                if ve2:
                    entry["ve"] = ve2
                    entry["ve_exc"] = True
                elif ve:
                    entry["ve"] = ve
                    entry["ve_exc"] = False

                if version not in ("*", "-") and not vs and not vs2 \
                        and not ve and not ve2:
                    entry["exact"] = version

                results.append(entry)
    return results


def _fetch_json(url: str, *, api_key: str = "",
                retries: int = 3) -> Optional[dict]:
    headers = {
        "User-Agent": "enumtool-cvedb/1.0",
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
    }
    if api_key:
        headers["apiKey"] = api_key

    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
                if resp.headers.get("Content-Encoding") == "gzip":
                    raw = gzip.decompress(raw)
                return json.loads(raw)
        except urllib.error.HTTPError as exc:
            if exc.code == 403:
                util.log("NVD API rate limited; waiting 30s...", level="warn")
                time.sleep(30)
            elif exc.code == 404:
                util.log(f"NVD API 404 (bad params?); retry {attempt+1}/{retries}",
                         level="warn")
                time.sleep(10)
            elif exc.code == 503:
                util.log(f"NVD API unavailable (503); retry {attempt+1}/{retries}",
                         level="warn")
                time.sleep(10)
            else:
                util.log(f"NVD API error: HTTP {exc.code}", level="err")
                return None
        except (urllib.error.URLError, http.client.IncompleteRead,
                OSError) as exc:
            util.log(f"NVD API request failed: {exc}; "
                     f"retry {attempt+1}/{retries}", level="warn")
            time.sleep(5)
    return None


# ── Local query engine ──────────────────────────────────────────────

MAX_NO_VERSION_RESULTS = 5  # cap when version is unknown

def lookup_cpe(vendor: str, product: str,
               version: str = "") -> list[dict]:
    """Look up CVEs for a CPE vendor/product/version.

    Improvements over v1:
    - Cleans distro suffixes from version strings (e.g. '8.2p1 Ubuntu ...')
    - Falls back to product-only match when vendor+product has no hits
      (handles vendor renames like zeit -> vercel)
    - Caps results to MAX_NO_VERSION_RESULTS when no version is known
      instead of flooding every CVE for the product
    """
    if not db_exists():
        return []
    vendor = vendor.lower().strip()
    product = product.lower().strip()
    version = _clean_version(version)

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    # Try exact vendor+product first; fall back to product-only if no hits.
    results = _query_cpe(conn, vendor, product, version)
    if not results and vendor:
        results = _query_cpe(conn, "", product, version)

    conn.close()
    return results


def _query_cpe(conn: sqlite3.Connection, vendor: str, product: str,
               version: str) -> list[dict]:
    """Run the actual CVE query, optionally with or without a vendor filter."""
    if vendor:
        rows = conn.execute(
            "SELECT m.*, c.cve_id, c.description, c.cvss, c.severity, "
            "c.refs "
            "FROM cpe_match m JOIN cve c ON m.cve_id = c.cve_id "
            "WHERE m.vendor = ? AND m.product = ? "
            "ORDER BY c.cvss DESC",
            (vendor, product)).fetchall()
    else:
        rows = conn.execute(
            "SELECT m.*, c.cve_id, c.description, c.cvss, c.severity, "
            "c.refs "
            "FROM cpe_match m JOIN cve c ON m.cve_id = c.cve_id "
            "WHERE m.product = ? "
            "ORDER BY c.cvss DESC",
            (product,)).fetchall()

    results = []
    seen = set()
    for row in rows:
        cve_id = row["cve_id"]
        if cve_id in seen:
            continue

        if version and not _version_matches(row, version):
            continue

        seen.add(cve_id)
        refs = []
        try:
            refs = json.loads(row["refs"] or "[]")
        except (json.JSONDecodeError, TypeError):
            pass

        entry = {
            "cve_id": cve_id,
            "description": row["description"],
            "cvss": row["cvss"],
            "severity": row["severity"],
            "references": refs,
        }
        if not version:
            entry["version_unverified"] = True
        results.append(entry)

    # Cap results when version is unknown to avoid noise
    if not version and len(results) > MAX_NO_VERSION_RESULTS:
        results = results[:MAX_NO_VERSION_RESULTS]

    return results


def _clean_version(raw: str) -> str:
    """Normalize nmap/httpx version strings for comparison.

    '8.2p1 Ubuntu 4ubuntu0.5'  ->  '8.2p1'
    '1.18.0-ubuntu1'           ->  '1.18.0'
    '7.4.3-4ubuntu2.19'        ->  '7.4.3'
    '14.2.3'                   ->  '14.2.3'
    """
    v = raw.strip()
    if not v:
        return ""
    v = v.split()[0]
    v = v.split("+")[0].split("~")[0]
    parts = v.split("-")
    cleaned = [parts[0]]
    for p in parts[1:]:
        if p and p[0].isdigit():
            cleaned.append(p)
        else:
            break
    return "-".join(cleaned)


def lookup_from_cpe_string(cpe_string: str, version_override: str = "") -> list[dict]:
    """Look up CVEs from a full CPE string (nmap or httpx output).

    Accepts both cpe:/a:vendor:product:version and cpe:2.3:a:vendor:product:version:*...
    """
    parts = cpe_string.replace("cpe:/", "cpe:2.3:").split(":")
    if len(parts) < 5:
        return []
    vendor = parts[3]
    product = parts[4]
    version = version_override or (parts[5] if len(parts) > 5 and parts[5] not in ("*", "-", "") else "")
    return lookup_cpe(vendor, product, version)


def _version_matches(row, version: str) -> bool:
    exact = row["exact_version"]
    if exact:
        return _ver_cmp(version, exact) == 0

    vs = row["version_start"]
    ve = row["version_end"]

    if vs:
        cmp = _ver_cmp(version, vs)
        if row["version_start_including"]:
            if cmp < 0:
                return False
        else:
            if cmp <= 0:
                return False

    if ve:
        cmp = _ver_cmp(version, ve)
        if row["version_end_excluding"]:
            if cmp >= 0:
                return False
        else:
            if cmp > 0:
                return False

    if not vs and not ve and not exact:
        return True

    return True


def _ver_cmp(a: str, b: str) -> int:
    def parts(v):
        out = []
        for seg in v.replace("-", ".").split("."):
            try:
                out.append((0, int(seg)))
            except ValueError:
                out.append((1, seg))
        return out

    pa, pb = parts(a), parts(b)
    max_len = max(len(pa), len(pb))
    pa.extend([(0, 0)] * (max_len - len(pa)))
    pb.extend([(0, 0)] * (max_len - len(pb)))

    for x, y in zip(pa, pb):
        if x[0] != y[0]:
            return -1 if x[0] < y[0] else 1
        if x[1] < y[1]:
            return -1
        if x[1] > y[1]:
            return 1
    return 0


def lookup_from_wappalyzer(techs: list[dict]) -> list[dict]:
    """Look up CVEs for technologies detected by httpx/wappalyzer."""
    all_findings = []
    for tech in techs:
        name = tech.get("name", "")
        version = tech.get("version") or ""
        cpe = tech.get("cpe", "")

        vendor, product = "", ""
        if cpe:
            parts = cpe.replace("cpe:/", "cpe:2.3:").split(":")
            if len(parts) >= 5:
                vendor = parts[3]
                product = parts[4]

        if not vendor or not product:
            vendor, product = _guess_cpe(name)

        if not vendor or not product:
            continue

        cves = lookup_cpe(vendor, product, version)
        for cve in cves:
            cve["technology"] = name
            cve["detected_version"] = version
            all_findings.append(cve)
    return all_findings


def lookup_from_nmap_service(product: str, version: str,
                             cpe_string: str = "") -> list[dict]:
    """Look up CVEs from an nmap service detection.

    Prefers the nmap-provided CPE string when available (accurate vendor/product).
    Falls back to _guess_cpe from the product name.
    """
    if cpe_string:
        return lookup_from_cpe_string(cpe_string, version_override=version)
    if not product:
        return []
    vendor, prod = _guess_cpe(product)
    if not vendor or not prod:
        return []
    return lookup_cpe(vendor, prod, version)


_CPE_GUESSES = {
    "next.js": ("vercel", "next.js"),
    "nextjs": ("vercel", "next.js"),
    "react": ("facebook", "react"),
    "angular": ("google", "angular"),
    "vue.js": ("vuejs", "vue.js"),
    "jquery": ("jquery", "jquery"),
    "wordpress": ("wordpress", "wordpress"),
    "drupal": ("drupal", "drupal"),
    "joomla": ("joomla", "joomla\\!"),
    "apache": ("apache", "http_server"),
    "apache http server": ("apache", "http_server"),
    "nginx": ("f5", "nginx"),
    "iis": ("microsoft", "internet_information_services"),
    "microsoft iis": ("microsoft", "internet_information_services"),
    "openssh": ("openbsd", "openssh"),
    "openssl": ("openssl", "openssl"),
    "php": ("php", "php"),
    "python": ("python", "python"),
    "node.js": ("nodejs", "node.js"),
    "express": ("expressjs", "express"),
    "tomcat": ("apache", "tomcat"),
    "apache tomcat": ("apache", "tomcat"),
    "werkzeug": ("palletsprojects", "werkzeug"),
    "werkzeug httpd": ("palletsprojects", "werkzeug"),
    "flask": ("palletsprojects", "flask"),
    "gunicorn": ("gunicorn", "gunicorn"),
    "uvicorn": ("encode", "uvicorn"),
    "django": ("djangoproject", "django"),
    "rails": ("rubyonrails", "rails"),
    "ruby on rails": ("rubyonrails", "rails"),
    "spring": ("vmware", "spring_framework"),
    "spring boot": ("vmware", "spring_boot"),
    "laravel": ("laravel", "laravel"),
    "grafana": ("grafana", "grafana"),
    "jenkins": ("jenkins", "jenkins"),
    "gitlab": ("gitlab", "gitlab"),
    "elasticsearch": ("elastic", "elasticsearch"),
    "kibana": ("elastic", "kibana"),
    "redis": ("redis", "redis"),
    "mysql": ("oracle", "mysql"),
    "postgresql": ("postgresql", "postgresql"),
    "mongodb": ("mongodb", "mongodb"),
    "mariadb": ("mariadb", "mariadb"),
    "proftpd": ("proftpd", "proftpd"),
    "vsftpd": ("beasts", "vsftpd"),
    "exim": ("exim", "exim"),
    "postfix": ("postfix", "postfix"),
    "dovecot": ("dovecot", "dovecot"),
    "samba": ("samba", "samba"),
    "docker": ("docker", "docker"),
    "kubernetes": ("kubernetes", "kubernetes"),
    "consul": ("hashicorp", "consul"),
    "vault": ("hashicorp", "vault"),
    "traefik": ("traefik", "traefik"),
    "caddy": ("caddyserver", "caddy"),
    "haproxy": ("haproxy", "haproxy"),
    "varnish": ("varnish-software", "varnish_cache"),
    "phpmyadmin": ("phpmyadmin", "phpmyadmin"),
    "webmin": ("webmin", "webmin"),
    "cockpit": ("cockpit-project", "cockpit"),
    "struts": ("apache", "struts"),
    "log4j": ("apache", "log4j"),
}


def _guess_cpe(name: str) -> tuple[str, str]:
    lower = name.lower().strip()
    # 1. Exact match
    hit = _CPE_GUESSES.get(lower)
    if hit:
        return hit
    # 2. Substring match — longest key first to avoid 'apache' matching
    #    before 'apache tomcat'.
    for key in sorted(_CPE_GUESSES, key=len, reverse=True):
        if key in lower:
            return _CPE_GUESSES[key]
    slug = lower.replace(" ", "_").replace("-", "_")
    return (slug, slug)
