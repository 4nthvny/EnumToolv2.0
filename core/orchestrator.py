from __future__ import annotations

import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import config, cvedb, installer, nmapscan, report, util, webdetect
from .btct import BTCTClient, _clean, gobuster_dir_findings, gobuster_dns_findings
from .gobusterscan import GobusterScanner
from .state import State, Technology
from .throttle import ThrottleProxy
from .vulnscan import AutoVulnScanner
from .webserver import StatusServer

_PHASE_ORDER = ["ping", "common", "allports", "webenum", "subdomain", "vulnscan", "done"]
_PHASE_WEIGHT = {
    "ping": 0.03, "common": 0.14, "allports": 0.28,
    "webenum": 0.25, "subdomain": 0.07, "vulnscan": 0.23,
}

def _fmt_duration(secs: float) -> str:
    m, s = divmod(int(secs), 60)
    h, m = divmod(m, 60)
    if h:
        return f"{h}h{m:02d}m{s:02d}s"
    return f"{m}m{s:02d}s"


class _KeyListener:
    def __init__(self, callback) -> None:
        self._callback = callback
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _run(self) -> None:
        try:
            import tty, termios, select  # type: ignore[import-not-found]
            fd = sys.stdin.fileno()
            old = termios.tcgetattr(fd)
            try:
                tty.setcbreak(fd)
                while not self._stop.is_set():
                    if select.select([sys.stdin], [], [], 0.5)[0]:
                        ch = sys.stdin.read(1)
                        if ch:
                            self._callback(ch)
            finally:
                termios.tcsetattr(fd, termios.TCSADRAIN, old)
        except (ImportError, OSError):
            try:
                import msvcrt  # type: ignore[import-not-found]
                while not self._stop.is_set():
                    if msvcrt.kbhit():
                        ch = msvcrt.getwch()
                        if ch:
                            self._callback(ch)
                    else:
                        self._stop.wait(0.3)
            except ImportError:
                pass


def _cve_findings(cves: list[dict], port: int | None = None,
                  host_ip: str = "") -> list[dict]:
    """Convert CVE lookup results to BTCT finding dicts.

    Also annotates with version_unverified when the CVE lookup had no
    version to filter on.
    """
    out = []
    for c in cves:
        entry = _clean({
            "title": f"{c['cve_id']} ({c.get('severity', 'unknown')})"
                     + (f" -- {c.get('technology', '')}" if c.get("technology") else ""),
            "severity": c.get("severity", "info"),
            "port": port,
            "details": _clean({
                "cve": c["cve_id"],
                "cvss": c.get("cvss"),
                "technology": c.get("technology", ""),
                "detected_version": c.get("detected_version", ""),
            }),
            "evidence": c.get("description", ""),
        })
        if c.get("version_unverified"):
            entry["version_unverified"] = True
        out.append(entry)
    return out


class Orchestrator:
    def __init__(self, args) -> None:
        self.args = args
        self.out_dir = util.ensure_dir(args.out)
        self.state = State()
        self.btct = BTCTClient(args.btct_url, args.scan_token, args.workspace,
                               scan=args.scan_name, out_dir=self.out_dir)
        self.proxy = ThrottleProxy(config.THROTTLE_PROXY_HOST,
                                   config.THROTTLE_PROXY_PORT, args.rate)
        self.web = StatusServer(self.state, port=args.web_port)
        self.scanner = GobusterScanner(
            self.out_dir, self.proxy.proxy_url,
            dir_wordlist=args.wordlist,
            sub_wordlist=args.subdomain_wordlist,
            rate=args.rate,
            depth=args.recursion_depth,
        )
        self._scanned_urls: set[str] = set()
        self._scanned_domains: set[str] = set()
        self._t0: float = 0.0
        self._phase_times: dict[str, float] = {}
        self._keys = _KeyListener(self._on_key)
        self._skip_phases: set[str] = set()

    def run(self) -> None:
        if not installer.ensure_core():
            util.log("core tools missing; aborting", level="err")
            return

        if not util.is_root():
            util.log("WARNING: not running as root -- nmap will use slower TCP "
                     "connect scans, no OS detection, no SYN scan. "
                     "Run with sudo for best results.", level="warn")

        self.web.start()
        self.proxy.start()
        self._keys.start()
        util.log(f"status site: http://127.0.0.1:{self.args.web_port}/", level="ok")
        util.log("press [s] any time for a status check with ETA", level="info")

        self._t0 = time.monotonic()

        if self.args.no_allports:
            self._skip_phases.add("allports")
        if self.args.no_vuln_scan:
            self._skip_phases.add("vulnscan")

        ranges = self.args.ranges
        self._mark_phase("ping")
        live = nmapscan.ping_sweep(ranges, self.out_dir, self.state)
        self._mark_phase_done("ping")
        if not live:
            util.log("no live hosts found; nothing to do", level="warn")
            self._idle()
            return

        self._mark_phase("common")
        common_xml = nmapscan.common_scan(live, self.out_dir, self.state)
        self._send_nmap(common_xml)
        self._mark_phase_done("common")

        # Layer 1: CVE lookup from nmap CPE + service versions
        self._cve_lookup_services()

        allports_thread = threading.Thread(
            target=self._allports_worker, args=(live,), daemon=True)
        if not self.args.no_allports:
            self._mark_phase("allports")
            allports_thread.start()

        self._mark_phase("webenum")
        self._web_enumeration(live)

        if not self.args.no_allports:
            allports_thread.join()
            self._mark_phase_done("allports")
            self._web_enumeration(live, note="post-allports")
        self._mark_phase_done("webenum")

        self._mark_phase("subdomain")
        self._subdomain_enumeration()
        self._mark_phase_done("subdomain")

        self._mark_phase("vulnscan")
        self._auto_vuln()
        self._mark_phase_done("vulnscan")

        elapsed = time.monotonic() - self._t0
        n_hosts = len(self.state.hosts)
        n_web = sum(1 for h in self.state.hosts.values() if h.web_targets)
        self.state.set_phase("done")
        util.log(f"enumeration complete in {_fmt_duration(elapsed)} -- "
                 f"{n_hosts} host(s), {n_web} with web services", level="ok")

        # Write per-host gobuster summaries + Full_Report.md
        self.scanner.write_host_summaries()
        report.generate(self.state, self.out_dir, elapsed_secs=elapsed)

        self._keys.stop()
        self._idle()

    # ── Phase tracking ────────────────────────────────────────────────

    def _mark_phase(self, phase: str) -> None:
        self._phase_times[phase] = time.monotonic()

    def _mark_phase_done(self, phase: str) -> None:
        start = self._phase_times.get(phase)
        if start:
            self._phase_times[phase] = time.monotonic() - start
            self._phase_times[f"{phase}_done"] = True  # type: ignore[assignment]

    def _on_key(self, ch: str) -> None:
        if ch.lower() == "s":
            self._print_status()

    def _print_status(self) -> None:
        elapsed = time.monotonic() - self._t0 if self._t0 else 0.0
        phase = self.state.phase
        phase_label = State.PHASES.get(phase, phase)
        n_hosts = len(self.state.hosts)
        n_ports = sum(len(h.open_ports()) for h in self.state.hosts.values())
        n_web = sum(1 for h in self.state.hosts.values() if h.web_targets)
        n_urls = len(self._scanned_urls)

        done_weight = 0.0
        done_time = 0.0
        for p, w in _PHASE_WEIGHT.items():
            if p in self._skip_phases:
                continue
            if self._phase_times.get(f"{p}_done"):
                done_weight += w
                done_time += self._phase_times.get(p, 0.0)

        active_phases = [p for p in _PHASE_ORDER[:-1]
                         if p not in self._skip_phases]
        total_weight = sum(_PHASE_WEIGHT.get(p, 0) for p in active_phases)

        if done_weight > 0 and done_weight < total_weight:
            eta_total = elapsed * total_weight / done_weight
            remaining = max(0, eta_total - elapsed)
            eta_str = f"~{_fmt_duration(remaining)} remaining"
        elif phase == "done":
            eta_str = "complete"
        else:
            eta_str = "estimating..."

        remaining_phases = []
        for p in active_phases:
            if not self._phase_times.get(f"{p}_done") and p != phase:
                remaining_phases.append(p)

        lines = [
            "",
            f"  === STATUS ============================",
            f"  Phase:     {phase_label}",
            f"  Elapsed:   {_fmt_duration(elapsed)}",
            f"  ETA:       {eta_str}",
            f"  Hosts:     {n_hosts}   Ports: {n_ports}   "
            f"Web: {n_web}   URLs scanned: {n_urls}",
        ]
        if remaining_phases:
            lines.append(f"  Remaining: {' -> '.join(remaining_phases)}")
        lines.append(f"  =======================================")
        lines.append("")

        with util._print_lock:
            for line in lines:
                print(line, flush=True)

    # ── nmap ──────────────────────────────────────────────────────────

    def _send_nmap(self, xml_path: str | None) -> None:
        if xml_path:
            self.btct.send_nmap_xml(xml_path)

    def _allports_worker(self, live: list[str]) -> None:
        xml = nmapscan.allports_scan(live, self.out_dir, self.state)
        self._send_nmap(xml)

    # ── Web enumeration ───────────────────────────────────────────────

    def _web_enumeration(self, live: list[str], note: str = "") -> None:
        self.state.set_phase("webenum")
        targets = webdetect.detect(live, self.state, add_hosts=self.args.add_hosts)
        todo = [t for t in targets if t["url"] not in self._scanned_urls]
        if not todo:
            return
        util.log(f"web enumeration{(' (' + note + ')') if note else ''}: "
                 f"{len(todo)} target(s)", level="step")
        for t in todo:
            self._scanned_urls.add(t["url"])

        max_workers = max(1, min(len(todo), self.args.web_workers))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(self.scanner.scan_target, t["url"]): t
                       for t in todo}
            for fut in as_completed(futures):
                t = futures[fut]
                try:
                    result = fut.result()
                except Exception as exc:
                    util.log(f"gobuster failed on {t['url']}: {exc}", level="warn")
                    continue
                raw_findings = result.get("findings", [])
                count = len(raw_findings)
                util.log(f"gobuster {t['url']}: {count} path(s)", level="ok")
                findings = gobuster_dir_findings(result, t["port"])
                target = {"ip": t["ip"], "port": t["port"], "url": t["url"]}
                if t.get("host") and t["host"] != t["ip"]:
                    target["hostname"] = t["host"]
                self.btct.send_tool("gobuster", target, findings)

                # Per-host aggregated output
                self.scanner.record_for_host(t["ip"], t["url"], raw_findings)

                # Accumulate gobuster findings for report
                host = self.state.hosts.get(t["ip"])
                if host:
                    for f in findings:
                        host.findings.append(f)

    # ── Subdomains ────────────────────────────────────────────────────

    def _subdomain_enumeration(self) -> None:
        pairs: dict[str, str] = {}
        for host in self.state.hosts.values():
            for name in host.hostnames:
                if "." in name and name not in pairs:
                    pairs[name] = host.ip
        pending = {d: ip for d, ip in pairs.items()
                   if d not in self._scanned_domains}
        if not pending:
            return
        util.log(f"subdomain brute on {len(pending)} domain(s)", level="step")
        if not installer.ensure_seclists():
            return
        for domain, resolver_ip in pending.items():
            self._scanned_domains.add(domain)
            result = self.scanner.scan_subdomains(domain, resolver_ip)
            findings = gobuster_dns_findings(result)
            self.btct.send_tool("gobuster", {"ip": resolver_ip}, findings)

    # ── Auto vuln scan ────────────────────────────────────────────────

    def _collect_web_targets(self) -> list[dict]:
        seen: set[str] = set()
        out = []
        for host in self.state.hosts.values():
            for url in host.web_targets:
                if url not in seen:
                    seen.add(url)
                    out.append({"ip": host.ip, "url": url})
        return out

    def _auto_vuln(self) -> None:
        if self.args.no_vuln_scan:
            return
        targets = self._collect_web_targets()
        if not targets and not self.args.bbot:
            return
        self.state.set_phase("vulnscan")
        scanner = AutoVulnScanner(
            self.out_dir, self.proxy.proxy_url, self.args.rate,
            nuclei_severity=self.args.nuclei_severity,
            bbot_preset=self.args.bbot_preset,
            wpscan_api_token=self.args.wpscan_api_token,
        )

        # Layer 2: httpx tech detection (replaces wappalyzer)
        if targets and scanner.ensure_httpx():
            self._run_web_tool("httpx", scanner.httpx_tech, targets)

        # Layer 3: nuclei tech/panel templates (info severity, version extractors)
        if targets and scanner.ensure_nuclei():
            self._run_web_tool("nuclei-tech", scanner.nuclei_tech, targets)

        # Standard nuclei vuln scan
        if targets and scanner.ensure_nuclei():
            self._run_web_tool("nuclei", scanner.nuclei, targets)
        if targets and self.args.nikto and scanner.ensure_nikto():
            self._run_web_tool("nikto", scanner.nikto, targets)
        if targets and self.args.wpscan and scanner.ensure_wpscan():
            self._run_web_tool("wpscan", scanner.wpscan, targets)
        if targets and self.args.secretfinder and scanner.ensure_secretfinder():
            self._run_web_tool("secretfinder", scanner.secretfinder, targets)

        if self.args.bbot and scanner.ensure_bbot():
            for host in self.state.hosts.values():
                if not host.open_ports():
                    continue
                target = host.hostnames[0] if host.hostnames else host.ip
                try:
                    groups = scanner.bbot(target, host.ip,
                                          include_context=self.args.bbot_context)
                except Exception as exc:
                    util.log(f"bbot failed on {target}: {exc}", level="warn")
                    continue
                self._send_groups("bbot", groups)

    def _run_web_tool(self, tool: str, fn, targets: list[dict]) -> None:
        util.log(f"auto vuln scan ({tool}) on {len(targets)} web target(s)",
                 level="step")
        workers = max(1, min(len(targets), self.args.web_workers))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(fn, t["url"], t["ip"]): t for t in targets}
            for fut in as_completed(futures):
                t = futures[fut]
                try:
                    groups = fut.result()
                except Exception as exc:  # noqa: BLE001
                    util.log(f"{tool} failed on {t['url']}: {exc}", level="warn")
                    continue
                self._send_groups(tool, groups)

                # Process tech detections for CVE lookup + report
                if tool in ("httpx", "wappalyzer"):
                    self._process_httpx_tech(groups)
                elif tool == "nuclei-tech":
                    self._process_nuclei_tech(groups)

    def _send_groups(self, tool: str, groups: list[dict]) -> None:
        for g in groups:
            count = len(g.get("findings", []))
            ip = g['target'].get('ip', '?')
            util.log(f"{tool} {ip}: {count} finding(s)", level="ok")
            self.btct.send_tool(tool, g["target"], g["findings"])

            # Accumulate findings for report
            host = self.state.hosts.get(ip)
            if host:
                for f in g.get("findings", []):
                    host.findings.append(f)

    # ── Layer 1: CVE lookup from nmap services + CPE ──────────────────

    def _cve_lookup_services(self) -> None:
        if getattr(self.args, "no_cve_lookup", False):
            return
        if not cvedb.db_exists():
            util.log("no local CVE database (run 'scanner.py update-db' "
                     "before the comp)", level="warn")
            return
        util.log(f"CVE lookup from nmap service versions "
                 f"(DB: {cvedb.db_age_str()})", level="step")
        total = 0
        for host in self.state.hosts.values():
            for p in host.open_ports():
                if not p.product and not p.cpe:
                    continue

                # Use nmap's CPE string when available (accurate), else guess
                cves = cvedb.lookup_from_nmap_service(
                    p.product, p.version, cpe_string=p.cpe)
                if not cves:
                    continue

                # Record technology for report
                if p.cpe:
                    parts = p.cpe.replace("cpe:/", "cpe:2.3:").split(":")
                    if len(parts) >= 5:
                        host.technologies.append(Technology(
                            name=p.product or parts[4],
                            version=p.version,
                            cpe_vendor=parts[3],
                            cpe_product=parts[4],
                            source="nmap",
                        ))

                findings = _cve_findings(cves, port=p.port, host_ip=host.ip)
                total += len(findings)
                for c in cves[:3]:
                    util.log(f"  {host.ip}:{p.port} {p.product} {p.version} "
                             f"-> {c['cve_id']} ({c['severity']}) "
                             f"{c['description'][:80]}", level="warn")
                if len(cves) > 3:
                    util.log(f"  ... and {len(cves)-3} more CVEs", level="warn")
                self.btct.send_tool("cve-lookup",
                                    {"ip": host.ip, "port": p.port},
                                    findings)
                host.findings.extend(findings)
        util.log(f"CVE lookup: {total} CVE(s) matched from service versions",
                 level="ok")
        self._searchsploit_services()

    # ── Layer 2: httpx tech -> CVE lookup ─────────────────────────────

    def _process_httpx_tech(self, groups: list[dict]) -> None:
        """Process httpx tech detection results: record technologies and
        run CVE lookups against the offline DB."""
        if getattr(self.args, "no_cve_lookup", False):
            return
        if not cvedb.db_exists():
            return
        for g in groups:
            ip = g["target"].get("ip", "")
            host = self.state.hosts.get(ip)

            # Build tech list from httpx output
            techs = []
            raw_techs = g.get("_techs", [])
            raw_cpes = g.get("_cpes", [])

            for t in raw_techs:
                if not isinstance(t, str):
                    continue
                name, version = (t.split(":", 1) + [""])[:2]
                techs.append({"name": name, "version": version})

                if host:
                    host.technologies.append(Technology(
                        name=name, version=version, source="httpx"))

            # Also record CPE info from httpx
            for cpe_info in raw_cpes:
                if isinstance(cpe_info, dict):
                    cpe_str = cpe_info.get("cpe", "")
                    if cpe_str and host:
                        parts = cpe_str.replace("cpe:/", "cpe:2.3:").split(":")
                        if len(parts) >= 5:
                            host.technologies.append(Technology(
                                name=cpe_info.get("product", parts[4]),
                                version=parts[5] if len(parts) > 5 and parts[5] not in ("*", "-") else "",
                                cpe_vendor=parts[3],
                                cpe_product=parts[4],
                                source="httpx",
                            ))
                    # Direct CPE lookup
                    cves = cvedb.lookup_from_cpe_string(cpe_str)
                    if cves:
                        findings = _cve_findings(cves, host_ip=ip)
                        self.btct.send_tool("cve-lookup", g["target"], findings)
                        if host:
                            host.findings.extend(findings)
                        for c in cves[:3]:
                            util.log(f"  {ip} {cpe_str} -> {c['cve_id']} "
                                     f"({c['severity']})", level="warn")

            # Fallback: use the tech name -> _guess_cpe path
            if techs:
                cves = cvedb.lookup_from_wappalyzer(techs)
                if cves:
                    for c in cves[:5]:
                        util.log(f"  {ip} {c.get('technology','')} "
                                 f"{c.get('detected_version','')} "
                                 f"-> {c['cve_id']} ({c['severity']})",
                                 level="warn")
                    findings = _cve_findings(cves)
                    self.btct.send_tool("cve-lookup", g["target"], findings)
                    if host:
                        host.findings.extend(findings)

    # ── Layer 3: nuclei tech -> CVE lookup ────────────────────────────

    def _process_nuclei_tech(self, groups: list[dict]) -> None:
        """Process nuclei tech/panel detection results."""
        if getattr(self.args, "no_cve_lookup", False):
            return
        if not cvedb.db_exists():
            return
        for g in groups:
            ip = g["target"].get("ip", "")
            host = self.state.hosts.get(ip)

            # Record technologies from nuclei metadata
            for tech in g.get("_technologies", []):
                if host:
                    host.technologies.append(tech)
                if tech.cpe_vendor and tech.cpe_product:
                    cves = cvedb.lookup_cpe(
                        tech.cpe_vendor, tech.cpe_product, tech.version)
                    if cves:
                        for c in cves[:3]:
                            util.log(f"  {ip} {tech.name} {tech.version} "
                                     f"-> {c['cve_id']} ({c['severity']})",
                                     level="warn")
                        findings = _cve_findings(cves, host_ip=ip)
                        self.btct.send_tool("cve-lookup", g["target"], findings)
                        if host:
                            host.findings.extend(findings)

    # ── searchsploit bonus layer ──────────────────────────────────────

    def _searchsploit_services(self) -> None:
        searchsploit = util.which("searchsploit")
        if not searchsploit:
            return
        util.log("searchsploit check for known exploits...", level="step")
        total = 0
        for host in self.state.hosts.values():
            for p in host.open_ports():
                if not p.product:
                    continue
                query = f"{p.product} {p.version}".strip()
                result = util.run([searchsploit, "--disable-colour", "-t", query],
                                  timeout=30)
                lines = [ln.strip() for ln in (result.stdout or "").splitlines()
                         if ln.strip() and not ln.startswith(("-", "Exploit"))
                         and "|" in ln]
                if not lines:
                    continue
                total += len(lines)
                for ln in lines[:3]:
                    title = ln.split("|")[0].strip()
                    util.log(f"  {host.ip}:{p.port} exploit-db: {title}",
                             level="warn")
                if len(lines) > 3:
                    util.log(f"  ... and {len(lines)-3} more exploits",
                             level="warn")
        if total:
            util.log(f"searchsploit: {total} potential exploit(s) found",
                     level="ok")

    # ── Idle ──────────────────────────────────────────────────────────

    def _idle(self) -> None:
        util.log("status site still serving — [s] status, Ctrl+C to stop",
                 level="info")
        try:
            while True:
                threading.Event().wait(3600)
        except KeyboardInterrupt:
            util.log("shutting down", level="info")
        finally:
            self._keys.stop()
            self.proxy.stop()
            self.web.stop()
