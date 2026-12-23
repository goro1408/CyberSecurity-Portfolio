# Incident Findings Report: SSH Brute-Force Attempt

This is a practice report, the kind a Tier 1 SOC analyst writes after triaging
an alert. The log is made up, so this is not a real incident. The numbers come
from running `log_analyzer.py` on `sample_auth.log` in this project. The report
shows how I read a log, confirm what happened, and decide what to do.

- Report ID: IR-2026-0001
- Analyst: Orlando Del Valle Sanchez
- Date: 2026-12-02
- Data source: Linux SSH auth log (`sample_auth.log`)
- Tool used: `log_analyzer.py`

## 1. Executive summary

A single external host carried out an SSH brute-force attempt against the
server. It made 7 failed login attempts in under three minutes, mostly against
the `root` account. The attack did not succeed. No login from the attacker's IP
was accepted. All successful logins came from internal, expected hosts.

- Verdict: True positive, attempted brute force.
- Outcome: Unsuccessful. No evidence of compromise.
- Priority: Medium. The attack is confirmed, but it did not succeed.

## 2. What the data shows

From the tool output:

```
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

## 3. Timeline

| Time (Dec 2) | Event |
|---|---|
| 09:14:01 | Legitimate login: `orlando` from 192.168.1.50 (internal). |
| 09:15:22 - 09:15:30 | 203.0.113.9 makes 5 rapid failed logins (`root`, `admin`). |
| 09:16:02 - 09:16:03 | 198.51.100.7 tries invalid users `test`, `oracle`. |
| 09:16:05 | Legitimate login: `orlando` from 192.168.1.50 (internal). |
| 09:17:40 - 09:17:42 | 203.0.113.9 resumes: 2 more failed `root` logins. |
| 09:18:10 | 198.51.100.7 fails against `ubuntu`. |
| 09:20:00 | Legitimate key-based login: `deploy` from 10.0.0.5 (internal). |

## 4. Indicators of compromise (IOCs)

| Type | Value | Note |
|---|---|---|
| IP | 203.0.113.9 | Primary attacker. 7 failed logins, targeted `root`. |
| IP | 198.51.100.7 | Secondary. 3 failed logins: `test` and `oracle` (invalid users) and `ubuntu`. |
| Username | root, admin | Common high-value targets of the attempt. |

Note: these IPs are RFC 5737 documentation ranges, used here because the
log is made up. In a real case I would check them against threat-intel sources.

## 5. MITRE ATT&CK mapping

- T1110.001 Brute Force: Password Guessing. Repeated failed SSH logins against
  known accounts.
- T1021.004 Remote Services: SSH. The attacker targeted SSH for access.
- T1078 Valid Accounts: not observed. No attacker login succeeded, so there is
  no sign of valid-account abuse.

## 6. Analysis

The pattern is a classic automated brute-force attempt:

- High speed. Five attempts in eight seconds is not a human typing.
- Focus on `root` and `admin`, the highest-value accounts.
- A second IP trying common account names (`test`, `oracle`, `ubuntu`), which
  suggests a script working through a username list. The log marks `test` and
  `oracle` as invalid users but not `ubuntu`, so that account may exist on the
  server and should be checked.

The key question for triage is: did it work? The answer is no. Every accepted
login in the log came from an internal IP (192.168.1.50, 10.0.0.5) and matched
expected users (`orlando`, `deploy`). No accepted login came from either
attacker IP. So this is an attempt, not a breach.

## 7. Recommended actions

Immediate:
1. Block 203.0.113.9 and 198.51.100.7 at the firewall.
2. Confirm `root` login over SSH is disabled (`PermitRootLogin no`).

Short term:
3. Enforce key-based SSH auth and disable password auth where possible.
4. Deploy fail2ban or an equivalent to auto-block repeat offenders.
5. Add a SIEM rule: 5 or more failed SSH logins from one IP in 5 minutes.

Follow-up:
6. Review whether these IPs appear in other logs or against other hosts.
7. Keep the ticket open until the firewall block is confirmed.

## 8. What I would escalate

As a Tier 1 analyst, I would escalate to Tier 2 if any of these were true:

- An accepted login came from either attacker IP.
- The same IPs showed activity on multiple internal hosts.
- Threat intel tied the IPs to a known active campaign.

None of those are present here, so this stays a Medium event.
