#!/usr/bin/env python3
"""SSH Auth Log Analyzer.

Reads a Linux auth log (the kind sshd writes) and finds signs of attack. It
counts failed logins, groups them by source IP and by targeted username, and
flags any IP that crosses a brute-force threshold.

This is a defensive, blue-team tool. It helps you spot who is hammering a server
and which accounts they are trying.

Usage:
    python3 log_analyzer.py sample_auth.log
    python3 log_analyzer.py /var/log/auth.log --threshold 10
    python3 log_analyzer.py /var/log/auth.log --json report.json
"""

import argparse
import json
import re
import sys
from collections import Counter

# Matches: "Failed password for [invalid user] NAME from IP port ..."
FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
# Matches: "Accepted password|publickey for NAME from IP ..."
ACCEPTED_RE = re.compile(
    r"Accepted \S+ for (?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def analyze(lines):
    """Parse log lines and return a summary dict."""
    failed_by_ip = Counter()
    failed_by_user = Counter()
    accepted_by_ip = Counter()
    total_failed = 0
    total_accepted = 0

    for line in lines:
        failed = FAILED_RE.search(line)
        if failed:
            total_failed += 1
            failed_by_ip[failed.group("ip")] += 1
            failed_by_user[failed.group("user")] += 1
            continue
        accepted = ACCEPTED_RE.search(line)
        if accepted:
            total_accepted += 1
            accepted_by_ip[accepted.group("ip")] += 1

    return {
        "total_failed": total_failed,
        "total_accepted": total_accepted,
        "failed_by_ip": failed_by_ip,
        "failed_by_user": failed_by_user,
        "accepted_by_ip": accepted_by_ip,
    }


def find_bruteforce(failed_by_ip, threshold):
    """Return a list of (ip, count) over the threshold, worst first."""
    return [
        (ip, count)
        for ip, count in failed_by_ip.most_common()
        if count >= threshold
    ]


def print_report(summary, threshold):
    print("=== SSH Auth Log Summary ===\n")
    print(f"Successful logins: {summary['total_accepted']}")
    print(f"Failed logins:     {summary['total_failed']}\n")

    print("Top source IPs by failed logins:")
    for ip, count in summary["failed_by_ip"].most_common(5):
        print(f"  {ip:<18}{count}")
    print("\nTop targeted usernames:")
    for user, count in summary["failed_by_user"].most_common(5):
        print(f"  {user:<18}{count}")

    attackers = find_bruteforce(summary["failed_by_ip"], threshold)
    print(f"\nBrute-force suspects (>= {threshold} failed attempts):")
    if not attackers:
        print("  None.")
    else:
        for ip, count in attackers:
            flag = " (also logged in successfully!)" if ip in summary["accepted_by_ip"] else ""
            print(f"  {ip:<18}{count} failed{flag}")


def parse_args():
    parser = argparse.ArgumentParser(
        description="Analyze an SSH auth log for brute-force activity."
    )
    parser.add_argument("logfile", help="Path to the auth log")
    parser.add_argument(
        "-t", "--threshold", type=int, default=5,
        help="Failed attempts from one IP to flag it (default: 5)",
    )
    parser.add_argument("--json", metavar="FILE", help="Write the report to JSON")
    return parser.parse_args()


def main():
    args = parse_args()
    try:
        with open(args.logfile, "r", encoding="utf-8", errors="ignore") as handle:
            lines = handle.readlines()
    except OSError as error:
        sys.exit(f"Could not read log file: {error}")

    summary = analyze(lines)
    print_report(summary, args.threshold)

    if args.json:
        payload = {
            "total_failed": summary["total_failed"],
            "total_accepted": summary["total_accepted"],
            "failed_by_ip": dict(summary["failed_by_ip"]),
            "failed_by_user": dict(summary["failed_by_user"]),
            "bruteforce_suspects": find_bruteforce(
                summary["failed_by_ip"], args.threshold
            ),
        }
        with open(args.json, "w") as handle:
            json.dump(payload, handle, indent=2)
        print(f"\nReport written to {args.json}")


if __name__ == "__main__":
    main()
