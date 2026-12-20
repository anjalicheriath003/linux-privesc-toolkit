"""
report.py — Step 3 (analysis) + Step 4 (report generation).

Takes the system context and the full list of findings, computes a severity
summary (the 'analysis engine' — it ranks findings and highlights the
high-risk ones), and renders a report as plain text, HTML, or JSON.
"""

from __future__ import annotations

import html
import json
from datetime import datetime

from .core import Finding, Severity
from . import sysinfo

# Order we present findings in: most serious first.
SEVERITY_ORDER = [
    Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO
]


def summarize(findings: list[Finding]) -> dict[Severity, int]:
    """Count findings per severity level (the analysis step)."""
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] += 1
    return counts


def overall_risk(counts: dict[Severity, int]) -> Severity:
    """The highest severity that actually occurred (ignoring INFO)."""
    for s in SEVERITY_ORDER:
        if s is Severity.INFO:
            break
        if counts.get(s, 0) > 0:
            return s
    return Severity.INFO


def _sorted(findings: list[Finding]) -> list[Finding]:
    """Findings sorted most-severe first."""
    return sorted(findings, key=lambda f: f.severity, reverse=True)


# ---- plain text -----------------------------------------------------------

def text_report(ctx, findings: list[Finding]) -> str:
    counts = summarize(findings)
    lines = []
    lines.append("=" * 60)
    lines.append(" Linux Privilege Escalation Audit Report")
    lines.append(f" Generated: {datetime.now():%Y-%m-%d %H:%M:%S}")
    lines.append("=" * 60)
    lines.append("\n[System Information]\n")
    lines.append(sysinfo.format_banner(ctx))
    lines.append("\n[Summary]\n")
    for s in SEVERITY_ORDER:
        lines.append(f"  {str(s):<9}: {counts[s]}")
    lines.append(f"\n  Overall risk: {overall_risk(counts)}")
    lines.append("\n[Findings] (most severe first)\n")
    for f in _sorted(findings):
        lines.append(f"  [{f.severity}] {f.category} — {f.title}")
        if f.detail:
            lines.append(f"        detail : {f.detail}")
        if f.exploitability:
            lines.append(f"        why    : {f.exploitability}")
        if f.mitigation:
            lines.append(f"        fix    : {f.mitigation}")
        if f.reference:
            lines.append(f"        ref    : {f.reference}")
        lines.append("")
    return "\n".join(lines)


# ---- JSON -----------------------------------------------------------------

def json_report(ctx, findings: list[Finding]) -> str:
    counts = summarize(findings)
    data = {
        "generated": datetime.now().isoformat(timespec="seconds"),
        "system": {
            "user": ctx.user, "uid": ctx.uid, "is_root": ctx.is_root,
            "hostname": ctx.hostname, "os": ctx.os_release,
            "kernel": ctx.kernel_release, "architecture": ctx.architecture,
        },
        "summary": {str(s): counts[s] for s in SEVERITY_ORDER},
        "overall_risk": str(overall_risk(counts)),
        "findings": [f.to_dict() for f in _sorted(findings)],
    }
    return json.dumps(data, indent=2)


# ---- HTML -----------------------------------------------------------------

_COLORS = {
    Severity.CRITICAL: "#b00020",
    Severity.HIGH: "#e8590c",
    Severity.MEDIUM: "#f0ad4e",
    Severity.LOW: "#17a2b8",
    Severity.INFO: "#6c757d",
}


def html_report(ctx, findings: list[Finding]) -> str:
    counts = summarize(findings)
    risk = overall_risk(counts)

    def esc(x: str) -> str:
        return html.escape(x or "")

    cards = []
    for f in _sorted(findings):
        color = _COLORS[f.severity]
        cards.append(f"""
        <div class="card" style="border-left:6px solid {color}">
          <div class="badge" style="background:{color}">{f.severity}</div>
          <div class="cat">{esc(f.category)}</div>
          <h3>{esc(f.title)}</h3>
          {f'<p class="detail"><b>Detail:</b> {esc(f.detail)}</p>' if f.detail else ''}
          {f'<p><b>Why it matters:</b> {esc(f.exploitability)}</p>' if f.exploitability else ''}
          {f'<p><b>Mitigation:</b> {esc(f.mitigation)}</p>' if f.mitigation else ''}
          {f'<p><a href="{esc(f.reference)}">{esc(f.reference)}</a></p>' if f.reference else ''}
        </div>""")

    summary_cells = "".join(
        f'<span class="pill" style="background:{_COLORS[s]}">{s}: {counts[s]}</span>'
        for s in SEVERITY_ORDER
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Privilege Escalation Audit Report</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 0; background:#f4f5f7; color:#1a1a1a; }}
  header {{ background:#1f2937; color:#fff; padding:24px 32px; }}
  header h1 {{ margin:0 0 4px; font-size:22px; }}
  header p {{ margin:0; opacity:.8; font-size:13px; }}
  .wrap {{ max-width:900px; margin:0 auto; padding:24px 32px; }}
  .sys {{ background:#fff; border-radius:8px; padding:16px 20px; margin-bottom:20px;
         white-space:pre-wrap; font-family:monospace; font-size:13px; }}
  .pill {{ color:#fff; padding:5px 12px; border-radius:20px; font-size:13px;
          margin-right:6px; display:inline-block; }}
  .risk {{ font-size:15px; margin:14px 0 24px; }}
  .card {{ background:#fff; border-radius:8px; padding:14px 18px; margin-bottom:14px;
          box-shadow:0 1px 3px rgba(0,0,0,.08); }}
  .card h3 {{ margin:6px 0; font-size:16px; }}
  .badge {{ color:#fff; font-size:11px; font-weight:bold; padding:3px 8px;
           border-radius:4px; display:inline-block; }}
  .cat {{ color:#6c757d; font-size:12px; display:inline-block; margin-left:8px; }}
  .detail {{ font-family:monospace; font-size:13px; }}
  a {{ color:#1d6fb8; }}
</style>
</head>
<body>
<header>
  <h1>Linux Privilege Escalation Audit Report</h1>
  <p>Generated {datetime.now():%Y-%m-%d %H:%M:%S} &middot; Detection-only toolkit</p>
</header>
<div class="wrap">
  <h2>System Information</h2>
  <div class="sys">{esc(sysinfo.format_banner(ctx))}</div>
  <h2>Summary</h2>
  <div>{summary_cells}</div>
  <p class="risk"><b>Overall risk:</b> {risk}</p>
  <h2>Findings</h2>
  {''.join(cards)}
</div>
</body>
</html>"""


def render(ctx, findings: list[Finding], fmt: str) -> str:
    """Pick a renderer by format name."""
    if fmt == "html":
        return html_report(ctx, findings)
    if fmt == "json":
        return json_report(ctx, findings)
    return text_report(ctx, findings)
