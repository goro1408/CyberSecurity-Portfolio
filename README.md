# Cybersecurity Portfolio

**Orlando Del Valle Sanchez** · Orlando, Florida · English and Spanish

My background is in cybersecurity product support. At ThreatLocker, I helped customers troubleshoot endpoint agents, investigate policy decisions and escalate issues to engineering. In these Python projects and practice investigations, I follow the same process. I start with a question, check the evidence and explain what to do next.

I studied at Holberton School from June 2024 to February 2025.

## Featured investigations

### Did any of the suspicious SSH logins succeed?

I built a [Python log analyzer](projects/log-analyzer) to group failed SSH logins by source IP and username. The sample log is made up for practice. In it, one address accounted for seven of ten failures in under three minutes. I checked the successful logins and found none from that address. The log supports a finding of attempted brute force, with no evidence of a successful login from that source.

[Read the incident report](projects/log-analyzer/INCIDENT-REPORT.md) · [Inspect the sample log](projects/log-analyzer/sample_auth.log) · [Review the Python code](projects/log-analyzer/log_analyzer.py)

### Would you trust this Microsoft 365 email?

I created a simulated phishing email and investigated it from the recipient’s perspective. In the [phishing analysis](reports/phishing-email-analysis.md), I examine the headers, identify suspicious indicators and explain how I would respond to a report from a user.

## Try the SSH investigation

From the repository root, run the analyzer against the included sample with Python 3.8 or newer.

```sh
python3 projects/log-analyzer/log_analyzer.py projects/log-analyzer/sample_auth.log
```

Compare the output with the incident timeline. The default threshold flags an address with five or more failed logins. A flag tells you which source to investigate. The successful login records help you assess the outcome.

## Threat research

I use NVD and CISA sources to explain vulnerabilities and their impact in short [analyst reports](reports).

- [Log4Shell](reports/log4shell-threat-report.md) covers CVE-2021-44228 in Apache Log4j.
- [Citrix Bleed](reports/cve-brief-citrix-bleed.md) covers CVE-2023-4966 and the risk of session theft.

## Python projects

### Defense and utility

| Project | What it does | Key tech |
|---|---|---|
| [SSH Log Analyzer](projects/log-analyzer) | Reads an auth log and flags brute-force attacks. | regex, collections |
| [Password Strength Checker](projects/password-checker) | Spots common words, years, and keyboard runs, then rates the password. | regex, math |
| [Password Generator](projects/password-generator) | Creates random passwords and passphrases from the EFF word list. | secrets |

### Reconnaissance

| Project | What it does | Key tech |
|---|---|---|
| [Network Scanner](projects/network-scanner) | Finds live hosts with ARP or a no-root ping sweep. | scapy, sockets, threading |
| [Port Scanner](projects/port-scanner) | Finds open TCP ports and grabs service banners. | sockets, threading |
| [Subdomain Enumerator](projects/dns-enum) | Finds live subdomains from a wordlist. | sockets, threading |

### Offense and crypto

| Project | What it does | Key tech |
|---|---|---|
| [Hash Identifier and Cracker](projects/hash-identifier) | Identifies a hash type and cracks unsalted hashes. | hashlib |
| [ZIP Password Recovery](projects/zip-cracker) | Recovers a lost ZIP password by wordlist or brute force. | zipfile, threading |

## Tests

Every tool has unit tests that use local data only. GitHub Actions runs all the checks on every push.

```sh
bash scripts/check.sh
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the quality standards this repo
follows, and [ROADMAP.md](ROADMAP.md) for the open improvements.

## Lab writeups

No lab writeups are published yet. The [writeups folder](writeups) has the [template](writeups/TEMPLATE.md) I will use.

## Authorized use only

Use these tools only in labs, CTFs or environments you own or have written permission to test.

## Contact

- [LinkedIn](https://www.linkedin.com/in/ods1408/)
- [Email](mailto:orlando_sanchez1224@hotmail.com)

## License

Licensed under the MIT License. See [LICENSE](LICENSE).
