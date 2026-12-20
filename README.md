# Linux Privilege Escalation Automation Toolkit

A **detection-only** auditing tool that scans a Linux system for common
privilege-escalation weaknesses and produces a structured security report.
It reflects real-world red-team enumeration and blue-team auditing practice —
it **finds and reports** risks, and never runs an exploit or modifies the system.

## Features

The toolkit runs five scanners, then analyses and reports the results:

| # | Scanner | What it checks |
|---|---------|----------------|
| 1 | **SUID/SGID** | Files with the SUID/SGID bit, flagging known GTFOBins escalation binaries |
| 2 | **Weak Permissions** | World-writable files in privileged paths, `/etc/passwd` & `/etc/shadow` perms, writable PATH dirs |
| 3 | **Services & Sudo** | Passwordless (NOPASSWD) sudo rules, writable systemd unit files and ExecStart targets |
| 4 | **Cron Jobs** | Writable cron files/directories, root-run scripts a user can edit, risky wildcards |
| 5 | **Kernel CVEs** | Kernel version matched against a database of known privilege-escalation CVEs |

Each finding includes a **severity** (INFO → CRITICAL), the **evidence**,
**why it matters**, and a **mitigation** step for defenders.

## Requirements

- Linux
- Python 3.8+
- No external dependencies (Python standard library only)

## Usage

```bash
# Print findings and save a text report
python3 privesc_scan.py

# Save an HTML report (best for viewing)
python3 privesc_scan.py --quiet -f html

# Save a JSON report (machine-readable)
python3 privesc_scan.py --quiet -f json

# Choose the output file name
python3 privesc_scan.py -f html -o my_report.html
```

Run as a normal user to see what an attacker would see, or with `sudo` to let
the scanners read more (e.g. all systemd and cron files).

## Workflow

```
START
  -> System Information Gathering
  -> Scan for SUID/SGID Binaries
  -> Scan for Weak Permissions
  -> Scan for Misconfigured Services
  -> Scan for Vulnerable Cron Jobs
  -> Scan for Kernel Exploit Possibilities
  -> Analyse All Findings (severity summary)
  -> Generate Final Security Report
END
```

## Project structure

```
privesc-scan/
├── privesc_scan.py          # entry point / launcher
├── privesc/
│   ├── core.py              # Finding model, Severity, helpers
│   ├── sysinfo.py           # Step 1: system information
│   ├── report.py            # analysis + text/HTML/JSON report
│   └── scanners/
│       ├── suid.py
│       ├── permissions.py
│       ├── services.py
│       ├── cron.py
│       └── kernel.py
└── README.md
```

## Disclaimer

This tool is for **authorised security auditing and educational use only**.
Run it only on systems you own or have explicit permission to test.

## Author

Anjali Jyothikumar
