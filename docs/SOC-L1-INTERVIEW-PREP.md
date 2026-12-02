# Tier 1 SOC Analyst: Interview Prep

This note maps common Tier 1 (L1) security analyst interview questions to the
projects in this portfolio. The goal is simple: when an interviewer asks a core
question, I can answer it and point to something I built.

It is study material for me. It also shows a reader that the projects were made
with the analyst role in mind.

---

## How my projects map to the L1 role

| Project | L1 skill it shows |
|---|---|
| SSH Log Analyzer + Incident Report | Log triage, brute-force detection, IOCs, ATT&CK, escalation. |
| Port Scanner | Knowing ports and services, reading a scan, attack surface. |
| Hash Identifier and Cracker | How hashes and password storage work. |
| Password Checker and Generator | Password policy, entropy, good hygiene advice. |
| Network Scanner | Host discovery, ARP vs ICMP, mapping a network. |
| Subdomain Enumerator | Recon and external attack surface. |

---

## Core concepts and answers

### What is the CIA triad?
Confidentiality, Integrity, Availability. The three goals of security.
- Confidentiality: only the right people can read the data.
- Integrity: the data is not changed without authorization.
- Availability: the data and systems are up when needed.

### What does a SOC analyst do?
Watch alerts from tools like a SIEM, triage them, decide if they are real or
false positives, and respond or escalate. L1 is first response and triage.

### Walk me through triaging an alert.
1. Read the alert. What fired, on what host, from what source.
2. Gather context. Logs, user, IP, time, is it normal for this host.
3. Decide: false positive, or real.
4. If real, contain and follow the playbook. If unsure or serious, escalate.
5. Document everything in the ticket.
> Point to my Incident Report in the log-analyzer project. It follows this flow.

### What is a false positive? A false negative?
- False positive: an alert fired, but nothing bad happened.
- False negative: something bad happened, but no alert fired. Worse, because it
  is missed.

### What is a SIEM?
Security Information and Event Management. It collects logs from many sources,
correlates them, and raises alerts. Examples: Splunk, Microsoft Sentinel,
Elastic, QRadar.

### What is the difference between IDS and IPS?
- IDS detects and alerts only.
- IPS detects and can block the traffic in line.

### What is MITRE ATT&CK?
A knowledge base of attacker tactics and techniques, each with an ID. It gives
analysts a shared language. For example, T1110 is Brute Force.
> My incident report maps the SSH attack to T1110.001 and T1021.004.

### What are indicators of compromise (IOCs)?
Evidence that a system may be attacked or breached: bad IPs, file hashes, domain
names, odd process names.
> My incident report lists IOCs: the attacker IPs and targeted usernames.

---

## Networking questions

### Name some common ports.
- 21 FTP, 22 SSH, 23 Telnet, 25 SMTP, 53 DNS, 80 HTTP, 443 HTTPS,
  445 SMB, 3389 RDP, 3306 MySQL.
> My port scanner maps these to service names. I know them from building it.

### TCP vs UDP?
- TCP: connection based, reliable, ordered. Used for web, SSH, email.
- UDP: connectionless, fast, no guarantee. Used for DNS, video, VoIP.

### What is the TCP three-way handshake?
SYN, SYN-ACK, ACK. The client and server agree to talk before data flows.
> My port scanner does a full connect scan, which completes this handshake.

### What is ARP?
Address Resolution Protocol. It maps an IP to a MAC address on a local network.
> My network scanner uses ARP to find live hosts on a LAN.

---

## Attacks and defense

### What is a brute-force attack? How do you detect it?
Trying many passwords until one works. Detect it by many failed logins from one
source in a short time.
> This is exactly what my log analyzer flags.

### Why are MD5 and SHA-256 bad for storing passwords?
They are fast, so an attacker can test billions of guesses per second. Passwords
need slow, salted hashing: bcrypt, scrypt, or Argon2.
> My hash cracker shows a common password falling in a few tries.

### What makes a strong password?
Length first, then variety, and uniqueness per site. Long random passphrases
from a password manager are best.
> My password checker scores entropy; my generator uses the secure `secrets`
> module.

### What is phishing? How do you analyze a suspicious email?
A fake message that tricks a user into clicking or giving credentials. To
analyze: check the sender, the real link target, headers, and attachments in a
safe environment. Never click the live link.

### What are the steps of incident response?
Preparation, Identification, Containment, Eradication, Recovery, Lessons
learned. (The SANS PICERL model.)

---

## Questions they may ask about me

### Why security? Why SOC?
I like finding how things break and how to defend them. SOC is where I learn the
full picture of real attacks every day. It is the strongest base for moving into
offensive work later.

### What do you do to learn on your own?
I build tools, solve labs, and write up what I find. This portfolio is that
work: scanners, a log analyzer, and an incident report.

### What is your weakness / gap?
Be honest. Name a real gap and how I am closing it. For example: limited
production SIEM time, so I am practicing with free Splunk and TryHackMe SOC
rooms.

---

## Good questions to ask them
- What SIEM and EDR does the team use?
- What does a normal L1 shift look like?
- How are alerts escalated from L1 to L2?
- What is the path to grow here?

---

## Honest note to myself
An interviewer will test whether I understand my own projects. I should be able
to open any file in this repo and explain what each part does and why. The
projects are only an asset if I can defend them line by line.
