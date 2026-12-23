#!/usr/bin/env python3
"""Subdomain Enumerator.

Finds live subdomains of a domain by trying names from a wordlist. For each
candidate like "mail.example.com" it asks DNS to resolve the name. If DNS
returns an address, the subdomain exists.

This uses only the standard library (socket), so it needs no extra packages. It
runs many lookups at once with a thread pool.

Enumeration is recon. Run it only against domains you own or are allowed to test.

Usage:
    python3 dns_enum.py example.com
    python3 dns_enum.py example.com --wordlist subdomains.txt --threads 50
    python3 dns_enum.py example.com --json found.json
"""

import argparse
import json
import os
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed


DEFAULT_WORDLIST = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "subdomains.txt"
)


def resolve(name):
    """Return a list of IPs for a hostname, or an empty list if it does not resolve."""
    try:
        # getaddrinfo returns several records; collect the unique IPs.
        infos = socket.getaddrinfo(name, None)
        return sorted({info[4][0] for info in infos})
    except (socket.gaierror, socket.herror, UnicodeError):
        return []


def enumerate_subdomains(domain, words, threads=40):
    """Try each word as a subdomain of domain. Return a list of found dicts."""
    found = []
    candidates = {f"{word.strip()}.{domain}" for word in words if word.strip()}

    with ThreadPoolExecutor(max_workers=threads) as pool:
        future_to_name = {pool.submit(resolve, name): name for name in candidates}
        for future in as_completed(future_to_name):
            name = future_to_name[future]
            ips = future.result()
            if ips:
                print(f"[+] {name:<40}{', '.join(ips)}")
                found.append({"subdomain": name, "ips": ips})
    return sorted(found, key=lambda item: item["subdomain"])


def load_words(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            return handle.read().splitlines()
    except OSError as error:
        sys.exit(f"Could not read wordlist: {error}")


def parse_args():
    parser = argparse.ArgumentParser(
        description="Find live subdomains of a domain with a wordlist."
    )
    parser.add_argument("domain", help="Target domain, e.g. example.com")
    parser.add_argument(
        "-w", "--wordlist", default=DEFAULT_WORDLIST,
        help="Wordlist of subdomain names (default: subdomains.txt beside this script)",
    )
    parser.add_argument(
        "-T", "--threads", type=int, default=40,
        help="Number of concurrent lookups (default: 40)",
    )
    parser.add_argument("--json", metavar="FILE", help="Write found subdomains to JSON")
    return parser.parse_args()


def main():
    args = parse_args()
    words = load_words(args.wordlist)

    print(f"Enumerating subdomains of {args.domain} "
          f"({len(words)} names, {args.threads} threads)...\n")

    found = enumerate_subdomains(args.domain, words, threads=args.threads)

    print(f"\nDone. {len(found)} subdomain(s) found.")

    if args.json:
        with open(args.json, "w") as handle:
            json.dump(found, handle, indent=2)
        print(f"Results written to {args.json}")


if __name__ == "__main__":
    main()
