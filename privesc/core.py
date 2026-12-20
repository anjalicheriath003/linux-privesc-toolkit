"""
core.py — shared building blocks for the toolkit.

Defines the Finding record, the Severity scale, and small helper functions
that every scanner uses. Keeping them here means all scanners report results
in the same shape, so the report generator can treat them uniformly.

DETECTION ONLY: nothing here runs an exploit. We read system state and
report it. No file is modified, no privilege is escalated.
"""

from __future__ import annotations

import os
import stat
import shutil
import subprocess
from dataclasses import dataclass, asdict, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Risk level of a finding. Higher number = more serious."""
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:
        return self.name


@dataclass
class Finding:
    """One thing the toolkit noticed on the system."""
    category: str          # which scanner found it
    title: str             # one-line summary
    severity: Severity     # a Severity level
    detail: str            # the evidence (a path, a command output, etc.)
    exploitability: str = ""   # how it could be abused
    mitigation: str = ""       # how a defender should fix it
    reference: str = ""        # optional link or CVE id

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = str(self.severity)   # store the readable name
        return d


@dataclass
class ScanContext:
    """System facts gathered in Step 1, handed to every scanner."""
    user: str = ""
    uid: int = -1
    is_root: bool = False
    groups: list[str] = field(default_factory=list)
    hostname: str = ""
    kernel_release: str = ""
    kernel_version: str = ""
    os_release: str = ""
    architecture: str = ""


# ---- helper functions used by the scanners --------------------------------

def run(cmd: list[str], timeout: int = 30) -> str:
    """Run a read-only command, return its output. Empty string on any error.

    We pass a list (not a shell string) so arguments are never interpreted by
    a shell — safe, and good practice to mention in your write-up.
    """
    if shutil.which(cmd[0]) is None:
        return ""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True,
                                timeout=timeout, check=False)
        return result.stdout
    except (subprocess.TimeoutExpired, OSError):
        return ""


def is_world_writable(path: str) -> bool:
    """True if 'other' users can write to this path (the o+w bit)."""
    try:
        return bool(os.stat(path).st_mode & 0o002)
    except OSError:
        return False


def path_is_writable_by_us(path: str) -> bool:
    """True if the current user can write to this path."""
    return os.access(path, os.W_OK)


def human_mode(path: str) -> str:
    """Permission string like '-rwsr-xr-x' for a path, or '' on error."""
    try:
        return stat.filemode(os.stat(path).st_mode)
    except OSError:
        return ""
