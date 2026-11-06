"""Generate Full_Report.md in the output directory.

Aggregates all scan results by host (not per-port) and appends a
Priority Findings section sorted by severity.
"""
from __future__ import annotations

import os
from datetime import datetime
from typing import TYPE_CHECKING

from . import cvedb, util

if TYPE_CHECKING:
    from .state import Host, State

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}

def _sev_key(finding: dict) -> tuple[int, float]:
    sev = (finding.get("severity") or "unknown").lower()
    cvss = finding.get("cvss") or finding.get("details", {}).get("cvss") or 0
    return (_SEV_ORDER.get(sev, 5), -(float(cvss) if cvss else 0))


def _sev_badge(sev: str) -> str:
    sev = (sev or "unknown").lower()
    badges = {
        "critical": "🔴 CRITICAL",
        "high":     "🟠 HIGH",
        "medium":   "🟡 MEDIUM",
        "low":      "🔵 LOW",
        "info":     "⚪ INFO",
    }
    return badges.get(sev, f"⚪ {sev.upper()}")


def _ip_sort(ip: str):
    try:
        return tuple(int(x) for x in ip.split("."))
    except ValueError:
        return (999, 999, 999, 999)


def generate(state: "State", out_dir: str, elapsed_secs: float = 0.0) -> str:
    """Write Full_Report.md and return its path."""
    path = os.path.join(out_dir, "Full_Report.md")
    lines: list[str] = []
    w = lines.append

    # ── Header ────────────────────────────────────────────────────────
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    w(f"# EnumTool Scan Report")
    w(f"**Generated:** {now}  ")
    if elapsed_secs:
        m, s = divmod(int(elapsed_secs), 60)
        h, m = divmod(m, 60)
        w(f"**Duration:** {h}h{m:02d}m{s:02d}s  ")
    w(f"**CVE DB:** {cvedb.db_age_str()}  ")
    w(f"**Hosts discovered:** {len(state.hosts)}  ")
    w("")

    # ── Table of Contents ─────────────────────────────────────────────
    w("## Table of Contents")
    w("")
    sorted_ips = sorted(state.hosts.keys(), key=_ip_sort)
    for ip in sorted_ips:
        host = state.hosts[ip]
        label = f"{ip}"
        if host.hostnames:
            label += f" ({', '.join(host.hostnames[:3])})"
        w(f"- [{label}](#{ip.replace('.', '')})")
    w("- [Priority Findings](#priority-findings)")
    w("")

    # ── Per-Host Sections ─────────────────────────────────────────────
    all_findings: list[dict] = []  # for priority section

    for ip in sorted_ips:
        host = state.hosts[ip]
        anchor = ip.replace(".", "")
        w(f"---")
        w(f"## {ip} {{#{anchor}}}")
        w("")

        # Host info
        if host.hostnames:
            w(f"**Hostnames:** {', '.join(host.hostnames)}  ")
        if host.os_family != "unknown":
            w(f"**OS:** {host.os_name or host.os_family}  ")
        if host.mac:
            vendor = f" ({host.vendor})" if host.vendor else ""
            w(f"**MAC:** {host.mac}{vendor}  ")
        w("")

        # Ports table
        ports = host.open_ports()
        if ports:
            w("### Open Ports")
            w("")
            w("| Port | Protocol | Service | Product | Version |")
            w("|------|----------|---------|---------|---------|")
            for p in sorted(ports, key=lambda x: x.port):
                w(f"| {p.port} | {p.protocol} | {p.service} | "
                  f"{p.product} | {p.version} |")
            w("")

        # Web targets
        if host.web_targets:
            w("### Web Targets")
            w("")
            for url in host.web_targets:
                w(f"- {url}")
            w("")

        # Technologies
        if host.technologies:
            w("### Detected Technologies")
            w("")
            w("| Technology | Version | Source | CPE |")
            w("|------------|---------|--------|-----|")
            seen = set()
            for t in host.technologies:
                key = (t.name.lower(), t.version)
                if key in seen:
                    continue
                seen.add(key)
                cpe = f"{t.cpe_vendor}:{t.cpe_product}" if t.cpe_vendor else ""
                w(f"| {t.name} | {t.version or '-'} | {t.source} | {cpe} |")
            w("")

        # Findings for this host
        host_findings = list(host.findings)
        if host_findings:
            w("### Findings")
            w("")
            host_findings.sort(key=_sev_key)
            for f in host_findings:
                sev = _sev_badge((f.get("severity") or "info"))
                title = f.get("title", "untitled")
                w(f"- {sev} **{title}**")
                details = f.get("details", {})
                evidence = f.get("evidence", "")
                if details.get("cve"):
                    w(f"  - CVE: {details['cve']} (CVSS {details.get('cvss', '?')})")
                if details.get("technology"):
                    ver = details.get("detected_version") or details.get("version") or ""
                    w(f"  - Technology: {details['technology']} {ver}")
                if f.get("url"):
                    w(f"  - URL: {f['url']}")
                if evidence and len(evidence) < 300:
                    w(f"  - Evidence: {evidence}")
                if f.get("version_unverified"):
                    w(f"  - ⚠️ Version not confirmed — verify manually")
                w("")

            # Accumulate for priority section
            for f in host_findings:
                fc = dict(f)
                fc["_host"] = ip
                all_findings.append(fc)
        else:
            w("*No findings for this host.*")
            w("")

    # ── Priority Findings ─────────────────────────────────────────────
    w("---")
    w("## Priority Findings")
    w("")
    w("Findings sorted by severity (critical first). Focus on these during comp.")
    w("")

    all_findings.sort(key=_sev_key)

    if not all_findings:
        w("*No findings recorded.*")
    else:
        # Group by severity for quick scanning
        current_sev = None
        for f in all_findings:
            sev = (f.get("severity") or "unknown").lower()
            if sev != current_sev:
                current_sev = sev
                w(f"### {_sev_badge(sev)}")
                w("")

            ip = f.get("_host", "?")
            title = f.get("title", "untitled")
            details = f.get("details", {})
            port = f.get("port") or details.get("port") or ""
            loc = f"{ip}:{port}" if port else ip

            cve_str = ""
            if details.get("cve"):
                cve_str = f" — {details['cve']} (CVSS {details.get('cvss', '?')})"

            unverified = " ⚠️" if f.get("version_unverified") else ""

            w(f"- **{loc}** {title}{cve_str}{unverified}")
        w("")

    w("---")
    w(f"*Report generated by EnumTool v2.0*")
    w("")

    content = "\n".join(lines)
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        util.log(f"report written: {path}", level="ok")
    except OSError as exc:
        util.log(f"failed to write report: {exc}", level="err")

    return path
