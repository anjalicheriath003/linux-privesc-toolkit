"""
suid.py — Scanner: SUID / SGID binary discovery.

A SUID file runs with its OWNER's privileges (often root), whoever launches
it. A handful of standard binaries, if they carry the SUID bit, let a normal
user run commands as root by abusing a legitimate feature. The community
catalogue of these tricks is GTFOBins. This scanner finds SUID/SGID files
and flags any whose name is a known GTFOBins escalation candidate.

Detection only: we find and rank the binaries. We never run them.
"""

from __future__ import annotations

import os

from ..core import Finding, Severity, ScanContext, human_mode

# Binaries on GTFOBins that can give a root shell / run commands via SUID.
# This is the "high-risk binary list" the spec asks for.
GTFOBINS_SUID = {
    "bash": "runs a shell directly; SUID bash = instant root shell",
    "sh": "runs a shell directly; SUID = instant root shell",
    "dash": "runs a shell directly; SUID = instant root shell",
    "find": "-exec runs any command, inheriting SUID privileges",
    "awk": "can run system() / spawn a shell as the file owner",
    "gawk": "can run system() / spawn a shell as the file owner",
    "nmap": "interactive mode (older versions) runs commands as owner",
    "vim": ":!cmd and :py run commands with the owner's rights",
    "vi": ":!cmd runs commands with the owner's rights",
    "nano": "can write arbitrary files (e.g. overwrite /etc/passwd)",
    "less": "!cmd escapes to a shell as the owner",
    "more": "!cmd escapes to a shell as the owner",
    "man": "pager escape (!cmd) runs commands as the owner",
    "perl": "-e executes arbitrary code as the owner",
    "python": "-c executes arbitrary code as the owner",
    "python3": "-c executes arbitrary code as the owner",
    "ruby": "-e executes arbitrary code as the owner",
    "php": "-r executes arbitrary code as the owner",
    "env": "runs an arbitrary binary with the owner's privileges",
    "cp": "can overwrite sensitive files such as /etc/passwd",
    "tar": "--checkpoint-action can execute a command as the owner",
    "zip": "-T -TT can execute a command as the owner",
    "nohup": "launches an arbitrary command as the owner",
    "node": "-e executes arbitrary code as the owner",
    "socat": "can spawn a shell as the owner",
    "systemctl": "can define and start a root service",
}

# Binaries that legitimately ship as SUID. Reported only as INFO so the real
# signal isn't buried under normal system binaries.
EXPECTED_SUID = {
    "sudo", "su", "passwd", "chsh", "chfn", "newgrp", "gpasswd",
    "mount", "umount", "pkexec", "fusermount", "fusermount3",
    "ping", "ping6", "chrome-sandbox", "dbus-daemon-launch-helper",
    "ssh-keysign", "polkit-agent-helper-1", "unix_chkpwd",
}

# Pseudo-filesystems we skip for speed and safety.
SKIP_DIRS = {"/proc", "/sys", "/dev", "/run", "/snap"}


class SuidScanner:
    name = "SUID/SGID Binaries"

    def scan(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []

        for path in self._walk_suid_sgid():
            base = os.path.basename(path)
            mode = human_mode(path)

            if base in GTFOBINS_SUID:
                findings.append(Finding(
                    category=self.name,
                    title=f"Exploitable SUID/SGID binary: {path}",
                    severity=Severity.CRITICAL,
                    detail=f"{mode}  {path}",
                    exploitability=(
                        f"'{base}' is a known GTFOBins vector — "
                        f"{GTFOBINS_SUID[base]}. If the owner is root, a normal "
                        "user can likely gain root."
                    ),
                    mitigation=(
                        f"Remove the bit unless required:  sudo chmod u-s,g-s {path}"
                    ),
                    reference=f"https://gtfobins.github.io/gtfobins/{base}/",
                ))
            elif base in EXPECTED_SUID:
                findings.append(Finding(
                    category=self.name,
                    title=f"Standard SUID/SGID binary: {base}",
                    severity=Severity.INFO,
                    detail=f"{mode}  {path}",
                    exploitability="Expected on most systems; not a finding by itself.",
                    mitigation="No action needed unless your baseline forbids it.",
                ))
            else:
                findings.append(Finding(
                    category=self.name,
                    title=f"Non-standard SUID/SGID binary: {path}",
                    severity=Severity.MEDIUM,
                    detail=f"{mode}  {path}",
                    exploitability=(
                        "Not a common system binary. Review why it is SUID/SGID "
                        "and whether it can run attacker input."
                    ),
                    mitigation=(
                        f"Verify the owning package; remove the bit if unneeded: "
                        f"chmod u-s {path}"
                    ),
                ))

        if not findings:
            findings.append(Finding(
                category=self.name,
                title="No SUID/SGID binaries found",
                severity=Severity.INFO,
                detail="The filesystem scan returned no SUID/SGID files.",
            ))
        return findings

    def _walk_suid_sgid(self) -> list[str]:
        """Walk the filesystem, return paths carrying the SUID or SGID bit."""
        results: list[str] = []
        for root, dirs, files in os.walk("/", topdown=True, onerror=lambda e: None):
            dirs[:] = [d for d in dirs
                       if os.path.join(root, d) not in SKIP_DIRS]
            for fname in files:
                fpath = os.path.join(root, fname)
                try:
                    st = os.lstat(fpath)
                except OSError:
                    continue
                if st.st_mode & 0o6000:   # 0o4000 = SUID, 0o2000 = SGID
                    results.append(fpath)
        return results
