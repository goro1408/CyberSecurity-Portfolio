# SSH Auth Log Analyzer

A defensive Python tool that reads an SSH auth log and finds brute-force attacks.

## What it does

The analyzer scans a Linux auth log, the kind `sshd` writes to
`/var/log/auth.log`. It counts failed and successful logins, groups the failures
by source IP and by targeted username, and flags any IP that crosses a
brute-force threshold. If an IP that was hammering the server also logged in
successfully, it calls that out, because that is a sign of a breach.

This is a blue-team tool. It answers: who is attacking, which accounts, and did
any of it work.

## What it shows

- Log parsing with regular expressions.
- Counting and ranking with `collections.Counter`.
- Threat thinking: spotting brute force and a possible compromise.
- JSON export for feeding a report or a SIEM.

## Features

- Counts failed and successful logins.
- Ranks top attacking IPs and most-targeted usernames.
- Flags brute-force IPs over a threshold you set.
- Warns when an attacking IP also logged in.
- JSON export.

## Install

No external dependencies. Python 3.8 or newer. A sample log is included.

## Usage

```sh
python3 log_analyzer.py sample_auth.log
python3 log_analyzer.py /var/log/auth.log --threshold 10
python3 log_analyzer.py /var/log/auth.log --json report.json
```

## Sample output

From `sample_auth.log`, a made-up practice log:

```
=== SSH Auth Log Summary ===

Successful logins: 3
Failed logins:     10

Top source IPs by failed logins:
  203.0.113.9       7
  198.51.100.7      3

Top targeted usernames:
  root              6
  admin             1
  test              1
  oracle            1
  ubuntu            1

Brute-force suspects (>= 5 failed attempts):
  203.0.113.9       7 failed
```

## Where to get real logs

On most Linux systems the SSH log is at `/var/log/auth.log` (Debian, Ubuntu) or
`/var/log/secure` (RHEL, CentOS). You need read access, usually via sudo.

## Why it matters

Brute-force attacks against SSH are constant on any public server. Reading the
log by eye does not scale. A tool that ranks attackers and flags a successful
breach is a core defensive skill.

## Analyst findings

See [INCIDENT-REPORT.md](INCIDENT-REPORT.md) for a practice Tier 1 SOC analyst
report based on this tool's output: timeline, IOCs, MITRE ATT&CK mapping, and
recommended actions. It shows how I triage an alert, not just run a script.
