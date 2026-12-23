# Subdomain Enumerator

A Python recon tool that finds live subdomains of a domain using a wordlist.

## What it does

The tool takes a domain, like `example.com`, and tries names from a wordlist in
front of it: `www.example.com`, `mail.example.com`, and so on. For each one it
asks DNS to resolve the name. If DNS returns an IP, the subdomain is live. It
runs many lookups at once with a thread pool and prints each hit as it finds it.

It uses only the standard library, so there is nothing extra to install.

## What it shows

- DNS resolution with `socket.getaddrinfo`.
- Concurrency with a thread pool for fast recon.
- Attack-surface mapping: finding hosts an owner may have forgotten.

## Features

- Wordlist-based subdomain discovery.
- Concurrent lookups with an adjustable thread count.
- Prints hits live, with their IPs.
- JSON export of all findings.

## Install

No external dependencies. Python 3.8 or newer. A starter `subdomains.txt` is
included.

## Usage

```sh
python3 dns_enum.py example.com
python3 dns_enum.py example.com --wordlist subdomains.txt --threads 50
python3 dns_enum.py example.com --json found.json
```

## Output format

This shows the format. The addresses are examples, not a real scan.

```
Enumerating subdomains of example.com (20 names, 40 threads)...

[+] www.example.com                        192.0.2.10
[+] mail.example.com                       192.0.2.10

Done. 2 subdomain(s) found.
```

## Why it matters

Finding subdomains is one of the first steps in recon. Forgotten dev, staging,
or admin hosts are common ways into a network. Mapping the full attack surface
is how both attackers and defenders understand what is exposed.

## Notes and limits

- This is a brute-force resolver. It only finds names that are in your wordlist.
- It relies on public DNS, so it will not find internal-only names.
- For deeper recon, real tools also use certificate logs and passive DNS data.

## Authorized use only

Enumerate only domains you own or are allowed to test.
