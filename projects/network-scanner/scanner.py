#!/usr/bin/env python3
"""Network Scanner.

Discovers live hosts on a local network. It has two modes:

  - ARP mode (default): sends ARP requests with scapy. Fast and accurate, but it
    needs root and only sees the local segment. This is how real tools map a LAN.
  - Ping mode: sends ICMP echo requests with the system ping. Works without root
    and without scapy, and can cross routers. Use it when ARP is not available.

For each live host it can resolve a hostname by reverse DNS and export the
result to JSON or CSV.

Authorized use only. Scan only networks you own or are allowed to test.

Usage:
    sudo python3 scanner.py 192.168.1.0/24
    python3 scanner.py 192.168.1.0/24 --mode ping
    python3 scanner.py 192.168.1.0/24 --mode ping --resolve --csv hosts.csv
"""

import argparse
import csv
import ipaddress
import json
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor


def scan_arp(ip_range, timeout=3):
    """Send ARP requests across ip_range and return hosts that reply."""
    try:
        from scapy.all import ARP, Ether, srp
    except ImportError:
        sys.exit(
            "scapy is required for ARP mode. Install it with "
            "'pip install -r requirements.txt', or use --mode ping."
        )

    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip_range)
    answered = srp(packet, timeout=timeout, verbose=0)[0]
    return [
        {"ip": received.psrc, "mac": received.hwsrc}
        for _sent, received in answered
    ]


def ping_host(ip, timeout=1):
    """Ping one host. Return its IP string if it replies, else None."""
    # -c 1: one packet. -W timeout: wait seconds. Works on Linux and macOS.
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", str(timeout), str(ip)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        sys.exit("The 'ping' command was not found.")
    return str(ip) if result.returncode == 0 else None


def scan_ping(ip_range, timeout=1, workers=100):
    """Ping every address in ip_range concurrently and return live hosts."""
    network = ipaddress.ip_network(ip_range, strict=False)
    hosts = list(network.hosts())
    live = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for ip in pool.map(lambda h: ping_host(h, timeout), hosts):
            if ip is not None:
                live.append({"ip": ip, "mac": ""})
    return live


def resolve_hostname(ip):
    """Return the reverse-DNS hostname for an IP, or an empty string."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


def sort_key(device):
    """Sort devices by numeric IP so output reads in order."""
    try:
        return ipaddress.ip_address(device["ip"])
    except ValueError:
        return ipaddress.ip_address("0.0.0.0")


def print_table(devices):
    if not devices:
        print("No hosts replied.")
        return
    print(f"{'IP Address':<18}{'MAC Address':<20}{'Hostname'}")
    print("-" * 60)
    for device in devices:
        print(f"{device['ip']:<18}{device.get('mac', ''):<20}"
              f"{device.get('hostname', '')}")
    print(f"\n{len(devices)} host(s) up.")


def export_json(devices, path):
    with open(path, "w") as handle:
        json.dump(devices, handle, indent=2)


def export_csv(devices, path):
    fields = ["ip", "mac", "hostname"]
    with open(path, "w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for device in devices:
            writer.writerow({field: device.get(field, "") for field in fields})


def parse_args():
    parser = argparse.ArgumentParser(
        description="Discover live hosts on a local network (ARP or ping)."
    )
    parser.add_argument("target", help="Target range in CIDR, e.g. 192.168.1.0/24")
    parser.add_argument(
        "--mode", choices=["arp", "ping"], default="arp",
        help="Discovery mode (default: arp, needs root)",
    )
    parser.add_argument(
        "-t", "--timeout", type=int, default=3,
        help="Reply timeout in seconds (default: 3)",
    )
    parser.add_argument(
        "--resolve", action="store_true",
        help="Resolve hostnames by reverse DNS",
    )
    parser.add_argument("--json", metavar="FILE", help="Write results to JSON")
    parser.add_argument("--csv", metavar="FILE", help="Write results to CSV")
    return parser.parse_args()


def main():
    args = parse_args()
    try:
        ipaddress.ip_network(args.target, strict=False)
    except ValueError:
        sys.exit(f"Not a valid IP range: {args.target}. Try 192.168.1.0/24.")

    print(f"Scanning {args.target} in {args.mode} mode...\n")
    if args.mode == "arp":
        devices = scan_arp(args.target, timeout=args.timeout)
    else:
        devices = scan_ping(args.target, timeout=args.timeout)

    if args.resolve:
        for device in devices:
            device["hostname"] = resolve_hostname(device["ip"])

    devices.sort(key=sort_key)
    print_table(devices)

    if args.json:
        export_json(devices, args.json)
        print(f"Results written to {args.json}")
    if args.csv:
        export_csv(devices, args.csv)
        print(f"Results written to {args.csv}")


if __name__ == "__main__":
    main()
