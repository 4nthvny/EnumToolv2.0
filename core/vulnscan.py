from __future__ import annotations

import glob
import json
import os
import re
import urllib.error
import urllib.request
import ssl

from . import ingest, installer, util

def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_") or "target"

# ── TLS context (ignore certs for comp boxes) ────────────────────────
_TLS = ssl.create_default_context()
_TLS.check_hostname = False
_TLS.verify_mode = ssl.CERT_NONE

class AutoVulnScanner:
    def __init__(self, out_dir: str, proxy_url: str, rate: int,
                 nuclei_severity: str = "low,medium,high,critical",
                 bbot_preset: str = "web-basic",
                 wpscan_api_token: str = "") -> None:
        self.out_dir = util.ensure_dir(os.path.join(out_dir, "vulnscan"))
        self.proxy_url = proxy_url
        self.rate = rate
        self.nuclei_severity = nuclei_severity
        self.bbot_preset = bbot_preset
        self.wpscan_api_token = wpscan_api_token
        self._cmds: dict[str, list[str] | None] = {}

    def _ensure(self, tool: str, resolver) -> bool:
        if tool not in self._cmds:
            self._cmds[tool] = resolver()
        return self._cmds[tool] is not None

    def ensure_nuclei(self) -> bool:
        return self._ensure("nuclei", installer.ensure_nuclei)

    def ensure_bbot(self) -> bool:
        return self._ensure("bbot", installer.ensure_bbot)

    def ensure_nikto(self) -> bool:
        return self._ensure("nikto", installer.ensure_nikto)

    def ensure_wpscan(self) -> bool:
        return self._ensure("wpscan", installer.ensure_wpscan)

    def ensure_secretfinder(self) -> bool:
        return self._ensure("secretfinder", installer.ensure_secretfinder)

    def ensure_httpx(self) -> bool:
        return self._ensure("httpx", installer.ensure_httpx)

    # Keep old name working
    def ensure_wappalyzer(self) -> bool:
        return self.ensure_httpx()

    # ── nuclei (vuln scan) ────────────────────────────────────────────

    def nuclei(self, url: str, ip: str) -> list[dict]:
        base = self._cmds.get("nuclei")
        if not base:
            return []
        out = os.path.join(self.out_dir, f"nuclei_{_slug(ip)}_{_slug(url)}.jsonl")
        cmd = [
            *base, "-u", url,
            "-jle", out,
            "-silent", "-nc",
            "-duc", "-ni",
            "-proxy", self.proxy_url,
            "-rate-limit", str(self.rate),
            "-timeout", "10", "-retries", "1",
        ]
        if self.nuclei_severity:
            cmd += ["-severity", self.nuclei_severity]
        util.log(f"nuclei: {url}", level="step")
        util.run(cmd, timeout=3600)
        return ingest.parse_nuclei(out, default_ip=ip)

    # ── nuclei tech detection (info severity, tech+panel tags) ────────

    def nuclei_tech(self, url: str, ip: str) -> list[dict]:
        """Run nuclei with tech/panel templates at info severity to extract
        technology versions via extractors + metadata vendor/product."""
        base = self._cmds.get("nuclei")
        if not base:
            return []
        out = os.path.join(self.out_dir,
                           f"nuclei_tech_{_slug(ip)}_{_slug(url)}.jsonl")
        cmd = [
            *base, "-u", url,
            "-jle", out,
            "-silent", "-nc",
            "-duc", "-ni",
            "-proxy", self.proxy_url,
            "-rate-limit", str(self.rate),
            "-timeout", "10", "-retries", "1",
            "-tags", "tech,panel",
            "-severity", "info",
        ]
        util.log(f"nuclei tech detect: {url}", level="step")
        util.run(cmd, timeout=600)
        return _parse_nuclei_tech(out, ip)

    # ── bbot ──────────────────────────────────────────────────────────

    def bbot(self, target: str, ip: str, include_context: bool = False) -> list[dict]:
        base = self._cmds.get("bbot")
        if not base:
            return []
        name = "bbot_" + _slug(target)
        cmd = [
            *base, "-t", target,
            "-p", self.bbot_preset,
            "-om", "json",
            "-o", self.out_dir, "-n", name,
            "-y", "--silent",
        ]
        util.log(f"bbot: {target} (preset {self.bbot_preset})", level="step")
        util.run(cmd, timeout=5400)
        matches = glob.glob(os.path.join(self.out_dir, name, "output.ndjson")) or \
            glob.glob(os.path.join(self.out_dir, name, "*.ndjson"))
        if not matches:
            util.log(f"bbot produced no NDJSON for {target}", level="warn")
            return []
        return ingest.parse_bbot(matches[0], default_ip=ip,
                                 include_context=include_context)

    # ── nikto ─────────────────────────────────────────────────────────

    def nikto(self, url: str, ip: str) -> list[dict]:
        if not self._cmds.get("nikto"):
            return []
        out = os.path.join(self.out_dir, f"nikto_{_slug(ip)}_{_slug(url)}.json")
        cmd = [
            *self._cmds["nikto"], "-h", url,
            "-Format", "json", "-output", out,
            "-useproxy", self.proxy_url,
            "-ask", "no", "-nointeractive",
        ]
        util.log(f"nikto: {url}", level="step")
        util.run(cmd, timeout=3600)
        return ingest.parse_nikto(out, default_ip=ip)

    # ── wpscan ────────────────────────────────────────────────────────

    def wpscan(self, url: str, ip: str) -> list[dict]:
        if not self._cmds.get("wpscan"):
            return []
        out = os.path.join(self.out_dir, f"wpscan_{_slug(ip)}_{_slug(url)}.json")
        cmd = [
            *self._cmds["wpscan"], "--url", url,
            "--format", "json", "-o", out,
            "--proxy", self.proxy_url,
            "--no-banner", "--disable-tls-checks",
            "--request-timeout", "20",
        ]
        if self.wpscan_api_token:
            cmd += ["--api-token", self.wpscan_api_token]
        util.log(f"wpscan: {url}", level="step")
        util.run(cmd, timeout=3600)
        return ingest.parse_wpscan(out, default_ip=ip)

    # ── httpx tech detection (replaces broken wappalyzer) ─────────────

    def httpx_tech(self, url: str, ip: str) -> list[dict]:
        """Run httpx with -td -cpe -j to detect technologies and CPEs."""
        base = self._cmds.get("httpx")
        if not base:
            return []
        out = os.path.join(self.out_dir,
                           f"httpx_{_slug(ip)}_{_slug(url)}.json")
        cmd = [
            *base,
            "-u", url,
            "-td", "-cpe",
            "-j",
            "-silent", "-nc",
            "-timeout", "15",
            "-no-fallback",
        ]
        util.log(f"httpx tech detect: {url}", level="step")
        result = util.run(cmd, timeout=120)
        stdout = (result.stdout or "").strip()

        techs = []
        cpe_list = []
        if stdout:
            for line in stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    techs.extend(data.get("tech", []) or [])
                    cpe_list.extend(data.get("cpe", []) or [])
                except json.JSONDecodeError:
                    pass

        # Save raw output
        try:
            with open(out, "w", encoding="utf-8") as fh:
                json.dump({"url": url, "tech": techs, "cpe": cpe_list}, fh, indent=2)
        except OSError:
            pass

        return _httpx_to_groups(techs, cpe_list, url, ip)

    # Keep old method name working — calls httpx instead
    def wappalyzer(self, url: str, ip: str) -> list[dict]:
        return self.httpx_tech(url, ip)

    # ── secretfinder ──────────────────────────────────────────────────

    def secretfinder(self, url: str, ip: str) -> list[dict]:
        if not self._cmds.get("secretfinder"):
            return []
        out = os.path.join(self.out_dir,
                           f"secretfinder_{_slug(ip)}_{_slug(url)}.txt")
        cmd = [*self._cmds["secretfinder"], "-i", url, "-o", "cli"]
        util.log(f"secretfinder: {url}", level="step")
        rc, text = util.stream(cmd, timeout=600)
        try:
            with open(out, "w", encoding="utf-8") as fh:
                fh.write(f"url: {url}\n{text}\n")
        except OSError:
            pass
        return ingest.parse_secretfinder(out, default_ip=ip)


# ── httpx output -> groups ────────────────────────────────────────────

def _httpx_to_groups(techs: list, cpe_list: list,
                     url: str, ip: str) -> list[dict]:
    """Convert httpx -td -cpe output to BTCT-compatible finding groups.

    httpx tech output is like: ["Nginx:1.18.0", "PHP:7.4.3", "Next.js"]
    httpx cpe output is like:  [{"cpe": "cpe:2.3:a:f5:nginx:1.18.0:...", "product": "nginx", ...}]
    """
    from .btct import _clean
    if not ip:
        return []
    findings = []
    for t in techs:
        if not isinstance(t, str):
            continue
        # httpx formats tech as "Name:Version" or just "Name"
        if ":" in t:
            name, version = t.split(":", 1)
        else:
            name, version = t, ""
        title = f"{name} {version}".strip() if version else name
        findings.append(_clean({
            "title": title,
            "severity": "info",
            "url": url,
            "details": _clean({
                "technology": name,
                "version": version,
            }),
            "evidence": title,
        }))

    if not findings:
        return []
    return [{"target": {"ip": ip}, "findings": findings,
             "_techs": techs, "_cpes": cpe_list}]


# ── nuclei tech output parser ─────────────────────────────────────────

def _parse_nuclei_tech(jsonl_path: str, ip: str) -> list[dict]:
    """Parse nuclei tech/panel JSONL output to extract technologies
    with versions from extractors and vendor/product from metadata."""
    from .btct import _clean
    from .state import Technology

    findings = []
    technologies = []

    if not os.path.exists(jsonl_path):
        return []
    try:
        with open(jsonl_path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue

                name = entry.get("info", {}).get("name", "")
                metadata = entry.get("info", {}).get("metadata", {})
                vendor = metadata.get("vendor", "")
                product = metadata.get("product", "")

                # extracted-results holds version strings from extractors
                extracted = entry.get("extracted-results") or []
                version = ""
                for val in extracted:
                    val = str(val).strip()
                    if re.match(r"^\d+[\d.]+", val):
                        version = val
                        break

                title = f"{name} {version}".strip() if version else name
                findings.append(_clean({
                    "title": title,
                    "severity": "info",
                    "url": entry.get("matched-at", ""),
                    "details": _clean({
                        "technology": name,
                        "version": version,
                        "cpe_vendor": vendor,
                        "cpe_product": product,
                        "template": entry.get("template-id", ""),
                    }),
                    "evidence": title,
                }))

                if vendor and product:
                    technologies.append(Technology(
                        name=name, version=version,
                        cpe_vendor=vendor, cpe_product=product,
                        source="nuclei",
                    ))
    except OSError:
        pass

    if not findings:
        return []
    return [{"target": {"ip": ip}, "findings": findings,
             "_technologies": technologies}]


# ── Next.js version probe ─────────────────────────────────────────────

def probe_nextjs_version(url: str, timeout: float = 10.0) -> str:
    """Detect Next.js version by downloading JS chunks and searching for
    window.next={version:"..."}.

    This catches versions that nmap and httpx both miss because the version
    is only set by JavaScript at runtime, not in headers or HTML.
    """
    url = url.rstrip("/")
    headers = {"User-Agent": "Mozilla/5.0 (enumtool)"}

    # Step 1: Check X-Powered-By header (works when not stripped)
    try:
        req = urllib.request.Request(url + "/", headers=headers)
        ctx = _TLS if url.startswith("https") else None
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            xpb = resp.getheader("X-Powered-By", "")
            if "Next.js" in xpb:
                # Sometimes it's "Next.js X.Y.Z"
                m = re.search(r"Next\.js\s+([\d.]+)", xpb)
                if m:
                    return m.group(1)
            html = resp.read(512_000).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError):
        return ""

    # Check if it's actually Next.js
    if "/_next/" not in html and "__NEXT" not in html:
        return ""

    # Step 2: Find JS chunks in the HTML and search for the version
    chunk_paths = re.findall(r'(?:src=["\']\s*)(/[^"\']*_next/static/[^"\']+\.js)', html)
    if not chunk_paths:
        chunk_paths = re.findall(r'(/_next/static/[^\s"\']+\.js)', html)

    version_re = re.compile(r'window\.next\s*=\s*\{[^}]*?version\s*:\s*"([^"]+)"')

    for chunk in chunk_paths[:15]:  # limit to first 15 chunks
        chunk_url = url + chunk if chunk.startswith("/") else chunk
        try:
            req = urllib.request.Request(chunk_url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                js = resp.read(300_000).decode("utf-8", "replace")
            m = version_re.search(js)
            if m:
                return m.group(1)
        except (urllib.error.URLError, OSError):
            continue

    return ""


# ── gitleaks (unchanged) ──────────────────────────────────────────────

def run_gitleaks(path: str, ip: str, out_dir: str, client) -> None:
    """Run gitleaks on a recovered source directory/repo and forward findings."""
    cmd = installer.ensure_gitleaks()
    if not cmd:
        return
    report = os.path.join(util.ensure_dir(os.path.join(out_dir, "vulnscan")),
                          f"gitleaks_{_slug(ip)}.json")
    scan = [*cmd, "dir", "--report-format", "json", "--report-path", report,
            "--exit-code", "0", path]
    util.log(f"gitleaks: {path}", level="step")
    util.run(scan, timeout=3600)
    groups = ingest.parse_gitleaks(report, default_ip=ip)
    total = sum(len(g["findings"]) for g in groups)
    util.log(f"gitleaks: {total} secret(s) in {path}", level="ok")
    for g in groups:
        client.send_tool("gitleaks", g["target"], g["findings"])
