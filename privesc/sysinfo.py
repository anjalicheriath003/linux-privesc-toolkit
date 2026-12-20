"""
sysinfo.py — Step 1 of the workflow: System Information Collection.

Builds a ScanContext describing who we are and what system we're on. Every
scanner receives this. None of it is a vulnerability by itself; it's the
baseline the rest of the audit is read against.
"""

from __future__ import annotations

import os
import platform
import socket

from .core import ScanContext, run


def _read_os_release() -> str:
    """Return the friendly OS name from /etc/os-release, if present."""
    try:
        with open("/etc/os-release", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return platform.platform()


def _current_groups() -> list[str]:
    """Return the names of the groups the current user belongs to."""
    names: list[str] = []
    try:
        import grp
        for gid in os.getgroups():
            try:
                names.append(grp.getgrgid(gid).gr_name)
            except KeyError:
                names.append(str(gid))
    except Exception:
        pass
    return names


def collect() -> ScanContext:
    """Gather system context. Pure reads — nothing here changes the system."""
    uid = os.getuid()
    try:
        import pwd
        user = pwd.getpwuid(uid).pw_name
    except (KeyError, ImportError):
        user = os.environ.get("USER", str(uid))

    return ScanContext(
        user=user,
        uid=uid,
        is_root=(uid == 0),
        groups=_current_groups(),
        hostname=socket.gethostname(),
        kernel_release=platform.release(),
        kernel_version=run(["uname", "-v"]).strip(),
        os_release=_read_os_release(),
        architecture=platform.machine(),
    )


def format_banner(ctx: ScanContext) -> str:
    """A short text block describing the target, shown at the top of reports."""
    privilege = "root (full access)" if ctx.is_root else "unprivileged user"
    groups = ", ".join(ctx.groups) if ctx.groups else "(none)"
    return (
        f"User          : {ctx.user} (uid={ctx.uid}) — {privilege}\n"
        f"Groups        : {groups}\n"
        f"Hostname      : {ctx.hostname}\n"
        f"OS            : {ctx.os_release}\n"
        f"Kernel        : {ctx.kernel_release}\n"
        f"Architecture  : {ctx.architecture}"
    )
