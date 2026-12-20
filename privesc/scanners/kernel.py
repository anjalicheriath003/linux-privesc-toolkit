"""
kernel.py — Scanner: Kernel exploit (CVE) detection.

Captures the running kernel version and compares it against a small, bundled
database of well-known Linux privilege-escalation CVEs. Also flags kernels
that look outdated / end-of-life.

Detection only: we match versions and report. We NEVER download or run any
exploit. Production tools use live feeds (e.g. the NVD); this bundled list is
a representative teaching subset.
"""

from __future__ import annotations

import re

from ..core import Finding, Severity, ScanContext

# Each entry's affected range is [min, max] inclusive, as (major, minor, patch).
# A running kernel whose version falls in the range is reported.
KNOWN_CVES = [
    {
        "id": "CVE-2016-5195", "name": "Dirty COW",
        "min": (2, 6, 22), "max": (4, 8, 2),
        "desc": "Copy-on-write race lets a user write to read-only files and "
                "escalate to root.",
        "mitigation": "Update the kernel to 4.8.3+ (or your distro's patched build).",
    },
    {
        "id": "CVE-2017-16995", "name": "eBPF sign-extension",
        "min": (4, 4, 0), "max": (4, 14, 7),
        "desc": "eBPF verifier bounds flaw allows arbitrary kernel memory read/write.",
        "mitigation": "Update the kernel; set sysctl kernel.unprivileged_bpf_disabled=1.",
    },
    {
        "id": "CVE-2021-3493", "name": "OverlayFS (Ubuntu)",
        "min": (5, 4, 0), "max": (5, 11, 0),
        "desc": "OverlayFS permission-check flaw on Ubuntu kernels yields root.",
        "mitigation": "Apply the distro kernel update.",
    },
    {
        "id": "CVE-2022-0847", "name": "Dirty Pipe",
        "min": (5, 8, 0), "max": (5, 16, 10),
        "desc": "Uninitialised pipe buffer flags allow overwriting read-only "
                "files, leading to privilege escalation.",
        "mitigation": "Update to 5.16.11 / 5.15.25 / 5.10.102 or later.",
    },
    {
        "id": "CVE-2023-32233", "name": "nf_tables use-after-free",
        "min": (5, 15, 0), "max": (6, 3, 0),
        "desc": "Use-after-free in netfilter nf_tables allows local root.",
        "mitigation": "Update the kernel to a patched 6.3+ build.",
    },
]


def parse_version(release: str) -> tuple[int, int, int] | None:
    """Pull (major, minor, patch) out of a string like '6.16.8+kali-amd64'."""
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", release)
    if m:
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    m = re.match(r"(\d+)\.(\d+)", release)
    if m:
        return (int(m.group(1)), int(m.group(2)), 0)
    return None


class KernelScanner:
    name = "Kernel CVEs"

    def scan(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        version = parse_version(ctx.kernel_release)

        # Always record the detected kernel as context in the report.
        findings.append(Finding(
            category=self.name,
            title=f"Detected kernel: {ctx.kernel_release}",
            severity=Severity.INFO,
            detail=f"Parsed version: {version}" if version else "Could not parse version.",
            exploitability="Baseline information; matched against known CVEs below.",
            mitigation="Keep the kernel updated with your distribution's patches.",
        ))

        if version is None:
            return findings

        matched = False
        for cve in KNOWN_CVES:
            if cve["min"] <= version <= cve["max"]:
                matched = True
                findings.append(Finding(
                    category=self.name,
                    title=f"Possibly vulnerable: {cve['id']} ({cve['name']})",
                    severity=Severity.HIGH,
                    detail=f"Running kernel {ctx.kernel_release} is within the "
                           f"affected range {cve['min']}–{cve['max']}.",
                    exploitability=cve["desc"],
                    mitigation=cve["mitigation"],
                    reference=f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
                ))

        # A very old major version is likely end-of-life regardless of CVEs.
        if version < (4, 19, 0):
            findings.append(Finding(
                category=self.name,
                title="Kernel may be end-of-life / outdated",
                severity=Severity.MEDIUM,
                detail=f"Kernel {ctx.kernel_release} predates 4.19 (a long-term branch).",
                exploitability="Old kernels miss years of security fixes.",
                mitigation="Plan an upgrade to a currently supported kernel.",
            ))

        if not matched:
            findings.append(Finding(
                category=self.name,
                title="No known kernel CVEs matched",
                severity=Severity.INFO,
                detail="The running kernel is not in the bundled CVE database's "
                       "affected ranges.",
                mitigation="Still keep the kernel patched; this list is a subset.",
            ))
        return findings
