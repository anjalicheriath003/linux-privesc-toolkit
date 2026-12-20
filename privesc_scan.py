#!/usr/bin/env python3
"""
privesc_scan.py — Linux Privilege Escalation Audit Toolkit (detection only).

Workflow:
  Step 1  collect system info
  Step 2  run every scanner
  Step 3  analyse (severity summary)
  Step 4  write a report file (text / html / json)

Usage:
  python3 privesc_scan.py                 # text report -> privesc_report.txt
  python3 privesc_scan.py -f html         # HTML report -> privesc_report.html
  python3 privesc_scan.py -f json -o r.json
  python3 privesc_scan.py --quiet -f html # don't print findings, just save
"""

import argparse

from privesc import sysinfo, report
from privesc.scanners import ALL_SCANNERS
from privesc.core import Severity


def print_findings(findings) -> None:
    for f in findings:
        print(f"  [{f.severity}] {f.title}")
        if f.detail:
            print(f"        detail : {f.detail}")
        if f.exploitability:
            print(f"        why    : {f.exploitability}")
        if f.mitigation:
            print(f"        fix    : {f.mitigation}")
        print()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Linux Privilege Escalation Audit Toolkit (detection only)")
    parser.add_argument("-f", "--format", choices=["text", "html", "json"],
                        default="text", help="report file format (default: text)")
    parser.add_argument("-o", "--output", help="report file path")
    parser.add_argument("--quiet", action="store_true",
                        help="don't print findings to the screen, just save the report")
    args = parser.parse_args()

    print("=" * 60)
    print(" Linux Privilege Escalation Audit Toolkit")
    print("=" * 60)

    # Step 1: system information
    ctx = sysinfo.collect()
    if not args.quiet:
        print("\n[ System Information ]\n")
        print(sysinfo.format_banner(ctx))

    # Step 2: run every scanner, collecting all findings
    all_findings = []
    for scanner in ALL_SCANNERS:
        findings = scanner.scan(ctx)
        all_findings.extend(findings)
        if not args.quiet:
            print(f"\n[ {scanner.name} ]\n")
            print_findings(findings)

    # Step 3: analysis — severity summary
    counts = report.summarize(all_findings)
    print("\n" + "=" * 60)
    print(" Summary")
    print("=" * 60)
    for s in report.SEVERITY_ORDER:
        print(f"  {str(s):<9}: {counts[s]}")
    print(f"  Overall risk: {report.overall_risk(counts)}")

    # Step 4: write the report file
    ext = {"text": "txt", "html": "html", "json": "json"}[args.format]
    out_path = args.output or f"privesc_report.{ext}"
    content = report.render(ctx, all_findings, args.format)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(content)
    print(f"\n[+] Report saved to: {out_path}")


if __name__ == "__main__":
    main()
