"""
services.py — Scanner: Misconfigured services and sudo rules.

Checks:
  * sudo rules allowing commands with no password (NOPASSWD) or ALL, read
    from `sudo -l` run non-interactively (never prompts, never escalates).
  * systemd unit files whose ExecStart points at a file the current user can
    write (a root service running a user-controlled binary).
  * unit files that set a relative/insecure PATH.

Detection only: `sudo -n -l` is read-only; unit files are parsed as text.
"""

from __future__ import annotations

import glob
import os
import re

from ..core import Finding, Severity, ScanContext, run, path_is_writable_by_us

SYSTEMD_DIRS = [
    "/etc/systemd/system",
    "/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/run/systemd/system",
]


class ServicesScanner:
    name = "Services & Sudo"

    def scan(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        findings += self._check_sudo()
        findings += self._check_unit_files()
        if not findings:
            findings.append(Finding(
                category=self.name,
                title="No service or sudo misconfigurations detected",
                severity=Severity.INFO,
                detail="sudo rules and systemd unit files scanned without obvious issues.",
            ))
        return findings

    def _check_sudo(self) -> list[Finding]:
        out: list[Finding] = []
        # -n = non-interactive: if a password is needed, sudo exits instead of
        # prompting. So output appears only for cached/NOPASSWD rules — exactly
        # the risky cases — and it never escalates.
        text = run(["sudo", "-n", "-l"], timeout=10)
        if not text:
            return out

        for line in text.splitlines():
            line = line.strip()
            if "NOPASSWD" in line:
                sev = Severity.CRITICAL if re.search(r"NOPASSWD:\s*ALL", line) else Severity.HIGH
                out.append(Finding(
                    category=self.name,
                    title="sudo NOPASSWD rule found",
                    severity=sev,
                    detail=line,
                    exploitability=(
                        "The current user can run the listed command(s) as root "
                        "with no password. If it is a shell, editor, or GTFOBins "
                        "entry, this is a direct path to root."
                    ),
                    mitigation="Remove NOPASSWD / narrow the command in /etc/sudoers "
                               "(edit with visudo). Avoid granting ALL.",
                    reference="https://gtfobins.github.io/#+sudo",
                ))
            elif re.search(r"\(ALL(\s*:\s*ALL)?\)\s*ALL", line):
                out.append(Finding(
                    category=self.name,
                    title="sudo allows running ALL commands",
                    severity=Severity.MEDIUM,
                    detail=line,
                    exploitability="Full sudo access (password still required). "
                                   "Standard for admins, but confirm it is intended.",
                    mitigation="Grant only the specific commands each user needs.",
                ))
        return out

    def _check_unit_files(self) -> list[Finding]:
        out: list[Finding] = []
        seen_files: set[str] = set()

        for base in SYSTEMD_DIRS:
            for unit in glob.glob(os.path.join(base, "*.service")):
                real = os.path.realpath(unit)
                if real in seen_files:
                    continue
                seen_files.add(real)
                try:
                    with open(unit, encoding="utf-8", errors="ignore") as fh:
                        content = fh.read()
                except OSError:
                    continue

                if path_is_writable_by_us(unit) and os.getuid() != 0:
                    out.append(Finding(
                        category=self.name,
                        title=f"Writable systemd unit file: {unit}",
                        severity=Severity.HIGH,
                        detail=unit,
                        exploitability="You can edit the service definition; if it "
                                       "runs as root, you can execute code as root.",
                        mitigation=f"sudo chown root:root {unit} && sudo chmod 644 {unit}",
                    ))

                for m in re.finditer(r"ExecStart[^=]*=\s*[-+@!]*(\S+)", content):
                    target = m.group(1)
                    if target.startswith("/") and os.path.exists(target):
                        if path_is_writable_by_us(target) and os.getuid() != 0:
                            out.append(Finding(
                                category=self.name,
                                title=f"Service runs a user-writable binary: {target}",
                                severity=Severity.HIGH,
                                detail=f"{unit}  ->  ExecStart={target}",
                                exploitability="A root-run service executes a file you "
                                               "can modify — replace it to run as root.",
                                mitigation=f"sudo chown root:root {target} && sudo chmod 755 {target}",
                            ))

                for m in re.finditer(r"Environment=.*PATH=([^\s\"]+)", content):
                    for entry in m.group(1).split(":"):
                        if entry and not entry.startswith("/"):
                            out.append(Finding(
                                category=self.name,
                                title=f"Service uses a relative PATH entry: '{entry}'",
                                severity=Severity.MEDIUM,
                                detail=f"{unit}  PATH contains '{entry}'",
                                exploitability="A relative PATH lets the working "
                                               "directory influence which binary runs.",
                                mitigation="Use absolute paths only in service PATH settings.",
                            ))
        return out
