"""
cron.py — Scanner: Cron job vulnerabilities.

Checks:
  * writable cron drop-in directories (anyone could add a root job),
  * cron files a normal user can edit,
  * scripts run by root cron jobs that a normal user can modify,
  * wildcards in root cron commands (classic 'tar wildcard' injection).

Detection only: cron files are parsed as text; referenced scripts are checked
for writability but never run or modified.
"""

from __future__ import annotations

import glob
import os
import re

from ..core import Finding, Severity, ScanContext, human_mode, path_is_writable_by_us

CRON_FILES = ["/etc/crontab"]
CRON_DIRS = [
    "/etc/cron.d",
    "/etc/cron.hourly", "/etc/cron.daily",
    "/etc/cron.weekly", "/etc/cron.monthly",
]


class CronScanner:
    name = "Cron Jobs"

    def scan(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []

        # 1. Writable cron drop-in directories let anyone add a root job.
        for d in CRON_DIRS:
            if os.path.isdir(d) and path_is_writable_by_us(d) and os.getuid() != 0:
                findings.append(Finding(
                    category=self.name,
                    title=f"Writable cron directory: {d}",
                    severity=Severity.CRITICAL,
                    detail=f"{human_mode(d)}  {d}",
                    exploitability="You can drop a new job here that cron runs as "
                                   "root on schedule.",
                    mitigation=f"sudo chown root:root {d} && sudo chmod 755 {d}",
                ))

        # 2. Parse each cron file / drop-in for referenced commands.
        for cf in CRON_FILES:
            findings += self._scan_crontab_file(cf)
        for d in CRON_DIRS:
            for f in glob.glob(os.path.join(d, "*")):
                findings += self._scan_crontab_file(f)

        if not findings:
            findings.append(Finding(
                category=self.name,
                title="No cron vulnerabilities detected",
                severity=Severity.INFO,
                detail="System cron files and directories scanned without obvious issues.",
            ))
        return findings

    def _scan_crontab_file(self, path: str) -> list[Finding]:
        out: list[Finding] = []
        if not os.path.isfile(path):
            return out
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                lines = fh.readlines()
        except OSError:
            return out

        if path_is_writable_by_us(path) and os.getuid() != 0:
            out.append(Finding(
                category=self.name,
                title=f"Writable cron file: {path}",
                severity=Severity.CRITICAL,
                detail=f"{human_mode(path)}  {path}",
                exploitability="You can edit scheduled jobs that run as root.",
                mitigation=f"sudo chown root:root {path} && sudo chmod 644 {path}",
            ))

        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue

            # Check any absolute paths named in the command for writability.
            for token in re.findall(r"/[^\s]+", line):
                cand = token.rstrip(";&|)")
                if os.path.isfile(cand) and path_is_writable_by_us(cand) and os.getuid() != 0:
                    out.append(Finding(
                        category=self.name,
                        title=f"Cron runs a user-writable script: {cand}",
                        severity=Severity.HIGH,
                        detail=f"{path}:  {line}",
                        exploitability="A scheduled root job executes a file you can "
                                       "modify — edit it to run commands as root.",
                        mitigation=f"sudo chown root:root {cand} && sudo chmod 755 {cand}",
                    ))

            # Wildcard + a risky binary can enable argument injection.
            if re.search(r"\*", line) and re.search(r"\b(tar|rsync|chown|chmod|zip)\b", line):
                out.append(Finding(
                    category=self.name,
                    title="Cron command uses a wildcard with a risky binary",
                    severity=Severity.MEDIUM,
                    detail=f"{path}:  {line}",
                    exploitability="Wildcards expand to filenames an attacker may "
                                   "control, enabling option/argument injection "
                                   "(classic 'tar wildcard' trick).",
                    mitigation="Avoid shell wildcards in root cron jobs; use '--' "
                               "and absolute file lists.",
                ))
        return out
