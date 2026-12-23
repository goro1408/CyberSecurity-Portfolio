#!/usr/bin/env python3
"""Port Scanner.

Checks which TCP ports are open on a target host and tries to read a service
banner from each open port. It uses a thread pool so a full sweep finishes in
seconds instead of minutes.

A TCP connect scan completes the full handshake, so it is simple and accurate.
It is also easy for the target to log, so use it only where you are allowed to.

Authorized use only. Scan only hosts you own or are allowed to test.

Usage:
    python3 port_scanner.py 127.0.0.1
    python3 port_scanner.py 192.168.1.10 --ports 1-1024 --timeout 0.5
    python3 port_scanner.py 10.0.0.5 --ports 22,80,443,8080 --banner
    python3 port_scanner.py 10.0.0.5 --top --json out.json
"""

import argparse
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor

# A friendly service name for common ports, for readable output.
COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 443: "https", 445: "microsoft-ds", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1521: "oracle", 2049: "nfs", 3306: "mysql", 3389: "rdp",
    5432: "postgresql", 5900: "vnc", 6379: "redis", 8080: "http-proxy",
    8443: "https-alt", 27017: "mongodb",
}

# A short list of the most useful ports to check when you want a fast look.
TOP_PORTS = sorted(COMMON_SERVICES.keys())


def grab_banner(sock):
    """Try to read a short service banner from an open socket.

    Returns a cleaned one-line string, or an empty string if nothing came back.
    Some services (like HTTP) say nothing until you speak first, so we send a
    tiny probe before reading.
    """
    try:
        sock.settimeout(1.5)
        try:
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        except OSError:
            pass
        data = sock.recv(256)
        text = data.decode("utf-8", errors="ignore").strip()
        return text.splitlines()[0] if text else ""
    except OSError:
        return ""


def scan_port(ip, port, timeout=1.0, banner=False):
    """Check one port. Return a result dict if open, else None."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        if sock.connect_ex((ip, port)) != 0:
            return None
        result = {
            "port": port,
            "service": COMMON_SERVICES.get(port, "unknown"),
            "banner": grab_banner(sock) if banner else "",
        }
        return result


def scan_ports(ip, ports, timeout=1.0, banner=False, workers=200):
    """Scan many ports at once. Return a list of open-port result dicts."""
    open_ports = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(scan_port, ip, port, timeout, banner) for port in ports
        ]
        for future in futures:
            result = future.result()
            if result is not None:
                open_ports.append(result)
    return sorted(open_ports, key=lambda r: r["port"])


def parse_ports(spec):
    """Turn a port spec into a sorted list of unique ints.

    Accepts ranges and lists mixed together, for example "22,80,8000-8010".
    Raises ValueError for text that is not a port or a range.
    """
    ports = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, end = chunk.split("-", 1)
            ports.update(range(max(1, int(start)), min(65535, int(end)) + 1))
        else:
            ports.add(int(chunk))
    return sorted(p for p in ports if 0 < p < 65536)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Scan a host for open TCP ports, with optional banners."
    )
    parser.add_argument("target", help="Target IP address or hostname")
    parser.add_argument(
        "-p", "--ports", default="1-1024",
        help='Ports to scan, e.g. "1-1024" or "22,80,8000-8010" (default: 1-1024)',
    )
    parser.add_argument(
        "--top", action="store_true",
        help="Scan a short list of common ports instead of --ports",
    )
    parser.add_argument(
        "-t", "--timeout", type=float, default=1.0,
        help="Per-port timeout in seconds (default: 1.0)",
    )
    parser.add_argument(
        "-b", "--banner", action="store_true",
        help="Try to read a service banner from each open port",
    )
    parser.add_argument(
        "--json", metavar="FILE", help="Also write results to a JSON file"
    )
    return parser.parse_args()


def main():
    args = parse_args()

    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        sys.exit(f"Could not resolve host: {args.target}")

    try:
        ports = TOP_PORTS if args.top else parse_ports(args.ports)
    except ValueError:
        sys.exit(f'Bad port list: {args.ports!r}. Try "1-1024" or "22,80,8000-8010".')
    if not ports:
        sys.exit("No valid ports to scan.")

    print(f"Scanning {args.target} ({ip}) across {len(ports)} port(s)...\n")
    start = time.time()
    open_ports = scan_ports(ip, ports, timeout=args.timeout, banner=args.banner)
    elapsed = time.time() - start

    if not open_ports:
        print("No open ports found.")
    else:
        header = f"{'PORT':<8}{'STATE':<7}{'SERVICE':<15}"
        if args.banner:
            header += "BANNER"
        print(header)
        print("-" * len(header))
        for row in open_ports:
            line = f"{row['port']:<8}{'open':<7}{row['service']:<15}"
            if args.banner:
                line += row["banner"]
            print(line)
        print(f"\n{len(open_ports)} open port(s).")

    print(f"Scan finished in {elapsed:.2f}s.")

    if args.json:
        payload = {
            "target": args.target,
            "ip": ip,
            "scanned": len(ports),
            "elapsed_seconds": round(elapsed, 2),
            "open_ports": open_ports,
        }
        with open(args.json, "w") as handle:
            json.dump(payload, handle, indent=2)
        print(f"Results written to {args.json}")


if __name__ == "__main__":
    main()
