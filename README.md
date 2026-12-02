# Cybersecurity Portfolio

Author: Orlando Del Valle Sanchez
Focus: offensive security and red team work
Location: Puerto Rico

This portfolio holds small security tools I built to learn by doing. Each tool
is written in Python. Each one shows a core concept I use in labs, CTFs, and
authorized testing: host discovery, port scanning, password analysis, and
password recovery.

The goal is simple. Show that I can read a problem, write clean code to solve
it, and explain how it works and when to use it.

## Skills shown here

This portfolio covers several security domains, not just one.

- Reconnaissance: host discovery, port scanning, subdomain enumeration.
- Offensive basics: service fingerprinting, password and hash cracking.
- Defensive basics: log analysis and brute-force detection.
- Crypto basics: hashing, hash identification, secure random generation.
- Python for security: sockets, scapy, threading, hashlib, secrets, regex.
- Secure coding habits: input handling, timeouts, clear error paths.
- Testing: a unit test suite covers the core logic (`tests/`).
- Documentation: each tool has its own README, usage, and sample output.
- Safe lab practice: every tool carries an authorized use notice.

## Projects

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

### Defense and utility

| Project | What it does | Key tech |
|---|---|---|
| [SSH Log Analyzer](projects/log-analyzer) | Reads an auth log and flags brute-force attacks. | regex, collections |
| [Password Strength Checker](projects/password-checker) | Rates a password, entropy, and crack time. | regex, math |
| [Password Generator](projects/password-generator) | Creates strong passwords and passphrases. | secrets |

## Tests

The core logic is covered by unit tests, and CI runs them on every push.

```sh
python3 tests/test_tools.py
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the quality standards this repo
follows, and [ROADMAP.md](ROADMAP.md) for the open improvements.

## Research and reports

Analyst-style research and reporting. These show the fundamentals of the SOC
role: reading primary sources, investigating, and writing clear, sourced
reports. See [reports](reports).

- [Log4Shell Threat Report](reports/log4shell-threat-report.md): a threat
  intelligence brief on CVE-2021-44228, sourced from NVD and CISA.
- [Phishing Email Analysis](reports/phishing-email-analysis.md): an
  investigation of a credential-harvesting email, from headers to IOCs.
- [CVE Brief: Citrix Bleed](reports/cve-brief-citrix-bleed.md): a brief on
  CVE-2023-4966, session-token theft that bypasses MFA, sourced from NVD and
  CISA.
- [SSH Incident Report](projects/log-analyzer/INCIDENT-REPORT.md): a findings
  report built from my own log analyzer. Timeline, IOCs, MITRE ATT&CK mapping,
  and recommended actions.

## Writeups

Short reports from labs and CTFs I have solved: recon, the weakness, how I used
it, and how to fix it. See [writeups](writeups). A reusable
[template](writeups/TEMPLATE.md) is included.

## Quick start

Each project is self contained. Go into its folder and read the README.

```sh
git clone https://github.com/goro1408/CyberSecurity-Portfolio.git
cd CyberSecurity-Portfolio/projects/port-scanner
pip install -r requirements.txt
python3 port_scanner.py --help
```

Python 3.8 or newer is recommended.

## Authorized use only

These tools are for learning, CTFs, and systems you own or have written
permission to test. Scanning or attacking hosts, networks, or files without
consent is illegal in most places. Use them only in an authorized lab or
engagement.

## About me

I am Orlando. I work in IT and cybersecurity and I am building toward offensive
security and red team work. I learn best by building tools, breaking lab
targets, and writing down what I find. I speak English and Spanish.

## Contact

- [LinkedIn](https://www.linkedin.com/in/orlando-del-valle-sanchez-499434314/)
- [Twitter / X](https://x.com/G0R026)
- [Email](mailto:goro.1408@gmail.com)

## License

Licensed under the MIT License. See [LICENSE](LICENSE).
