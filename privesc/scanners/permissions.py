"""
permissions.py — Scanner: Weak file & directory permissions.

Checks:
  1. World-writable files in sensitive, privileged locations.
  2. Bad permissions / readability on /etc/passwd, /etc/shadow, /etc/sudoers.
  3. Directories on root's PATH that the current user can write to
     (a classic way to get a privileged process to run your binary).

Detection only: we read permissions. Nothing is modified.
"""

from __future__ import annotations

import os

from ..core import Finding, Severity, ScanContext, human_mode, is_world_writable

# A world-writable file in one of these privileged dirs is far more dangerous
# than one in /tmp, so we focus here to keep noise down and signal up.
SENSITIVE_DIRS = [
    "/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin",
    "/usr/local/bin", "/usr/local/sbin", "/opt", "/lib", "/usr/lib",
    "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
    "/etc/cron.weekly", "/etc/cron.monthly", "/etc/init.d",
]

# The directories that make up root's PATH. If a normal user can write to one,
# they may be able to plant a binary that a root process calls.
ROOT_PATH_DIRS = [
    "/usr/local/sbin", "/usr/local/bin", "/usr/sbin",
    "/usr/bin", "/sbin", "/bin",
]


class PermissionsScanner:
    name = "Weak Permissions"

    def scan(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        findings += self._check_sensitive_files()
        findings += self._check_world_writable()
        findings += self._check_writable_path_dirs()
        if not findings:
            findings.append(Finding(
                category=self.name,
                title="No weak permissions detected",
                severity=Severity.INFO,
                detail="Sensitive files, PATH dirs and scanned locations looked "
                       "correctly restricted.",
            ))
        return findings

    def _check_sensitive_files(self) -> list[Finding]:
        out: list[Finding] = []
        for path in ("/etc/passwd", "/etc/shadow", "/etc/sudoers"):
            if not os.path.exists(path):
                continue
            try:
                st = os.stat(path)
            except OSError:
                continue
            mode = human_mode(path)

            if is_world_writable(path):
                out.append(Finding(
                    category=self.name,
                    title=f"World-writable critical file: {path}",
                    severity=Severity.CRITICAL,
                    detail=f"{mode}  owner_uid={st.st_uid}  {path}",
                    exploitability=(
                        f"Any user can edit {path}. Writable /etc/passwd lets an "
                        "attacker add a root account; writable /etc/shadow lets "
                        "them set a known root password."
                    ),
                    mitigation=f"Restore safe permissions: sudo chmod 644 {path} "
                               "(0640 root:shadow for /etc/shadow).",
                ))
            # Only flag /etc/shadow when OTHER (world) can read it. Group-read
            # by the 'shadow' group (the Kali/Debian default, 0640) is correct.
            if path == "/etc/shadow" and (st.st_mode & 0o004):
                out.append(Finding(
                    category=self.name,
                    title="/etc/shadow is world-readable",
                    severity=Severity.HIGH,
                    detail=f"{mode}  {path}",
                    exploitability="Password hashes can be read by any user and "
                                   "cracked offline.",
                    mitigation="sudo chmod 640 /etc/shadow && sudo chown root:shadow /etc/shadow",
                ))
        return out

    def _check_world_writable(self) -> list[Finding]:
        out: list[Finding] = []
        seen = 0
        for base in SENSITIVE_DIRS:
            if not os.path.isdir(base):
                continue
            for root, dirs, files in os.walk(base, onerror=lambda e: None):
                for name in files:
                    fpath = os.path.join(root, name)
                    try:
                        if os.path.islink(fpath):
                            continue
                        if is_world_writable(fpath):
                            seen += 1
                            if seen > 200:
                                continue
                            out.append(Finding(
                                category=self.name,
                                title=f"World-writable file in privileged path: {fpath}",
                                severity=Severity.HIGH,
                                detail=f"{human_mode(fpath)}  {fpath}",
                                exploitability=(
                                    "Any user can modify this file. If a root "
                                    "process reads or executes it, that can become "
                                    "code execution as root."
                                ),
                                mitigation=f"Remove world-write: sudo chmod o-w {fpath}",
                            ))
                    except OSError:
                        continue
        if seen > 200:
            out.append(Finding(
                category=self.name,
                title=f"{seen} world-writable files found (showing first 200)",
                severity=Severity.MEDIUM,
                detail="Review the full list with: "
                       "find / -xdev -type f -perm -0002 -not -path '/proc/*'",
            ))
        return out

    def _check_writable_path_dirs(self) -> list[Finding]:
        out: list[Finding] = []
        for d in ROOT_PATH_DIRS:
            if os.path.isdir(d) and os.access(d, os.W_OK) and os.getuid() != 0:
                out.append(Finding(
                    category=self.name,
                    title=f"PATH directory writable by current user: {d}",
                    severity=Severity.HIGH,
                    detail=f"{human_mode(d)}  {d}",
                    exploitability=(
                        "You can place a binary here that a privileged process "
                        "may execute, shadowing the real command."
                    ),
                    mitigation=f"Restrict to root: sudo chown root:root {d} && sudo chmod 755 {d}",
                ))
        return out
