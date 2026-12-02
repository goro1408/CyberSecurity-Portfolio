# [Box or Challenge Name]

- Platform: [HackTheBox / TryHackMe / PortSwigger / CTF name]
- Difficulty: [Easy / Medium / Hard]
- Date: [YYYY-MM-DD]
- Tags: [web, privesc, smb, buffer overflow, ...]
- Target: [IP or scope, lab only]

> Authorized lab only. This was done on a target I am allowed to attack.

## Summary

Two or three sentences. What the box was, the main weakness, and how I went from
nothing to full control. Write this last, but put it first.

## Recon

What I found before touching anything.

```sh
# example: port scan
nmap -sC -sV -oN nmap.txt [TARGET]
```

- Open ports and services: [list]
- Anything interesting: [versions, odd ports, default pages]

## Enumeration

How I dug into the services that looked weak.

- Service: [http on 80]
- What I looked at: [directories, params, logins]
- What I found: [the foothold]

```sh
# example: directory brute force
gobuster dir -u http://[TARGET] -w [wordlist]
```

## Exploitation (foothold)

How I got the first shell or access.

- Vulnerability: [name it, e.g. file upload, SQLi, known CVE]
- Why it worked: [one or two lines]
- Steps:

```sh
# the exact commands or request
```

- Proof: [user flag or first access]

```
[paste the user flag or a screenshot note]
```

## Privilege escalation

How I went from low user to root or admin.

- What I checked: [sudo -l, SUID, cron, kernel, creds]
- The path: [the one that worked]
- Steps:

```sh
# the exact commands
```

- Proof: [root flag]

```
[paste the root flag or a screenshot note]
```

## Root cause and fix

This is the part employers care about most. Show you understand defense.

- Root cause: [why the box was vulnerable]
- Fix: [patch, config change, least privilege, input validation]
- Detection: [what a defender would see in logs]

## Lessons

- [One thing I learned]
- [One tool or technique I will reuse]

## References

- [CVE link, tool docs, or writeup that helped]
