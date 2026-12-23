# Network Scanner

A Python tool that finds live hosts on a local network, with two discovery
modes and export to JSON or CSV.

## What it does

The scanner finds which hosts are up on a network range. It has two modes:

- ARP mode (default): sends ARP requests with scapy. Fast and accurate, but it
  needs root and only sees the local segment. This is how real tools map a LAN.
- Ping mode: sends ICMP echo requests with the system `ping`. Works without root
  and without scapy, and can cross routers. Use it when ARP is not an option.

For each live host it can resolve a hostname by reverse DNS, then export the full
result to JSON or CSV.

## What it shows

- Two host-discovery methods and when each one fits.
- Layer 2 (ARP) vs layer 3 (ICMP) discovery.
- Concurrency for the ping sweep, and reverse-DNS lookups.
- Clean data handling with JSON and CSV export.

## Features

- ARP mode and a no-root ping mode.
- Reverse-DNS hostname lookup with `--resolve`.
- Sorted table output by IP.
- JSON and CSV export.

## Install

```sh
pip install -r requirements.txt   # only needed for ARP mode
```

Ping mode needs no dependencies at all.

## Usage

```sh
sudo python3 scanner.py 192.168.1.0/24
python3 scanner.py 192.168.1.0/24 --mode ping
python3 scanner.py 192.168.1.0/24 --mode ping --resolve --csv hosts.csv
```

## Output format

This shows the format. The hosts are examples, not a real network.

```
Scanning 192.168.1.0/24 in ping mode...

IP Address        MAC Address         Hostname
------------------------------------------------------------
192.168.1.1                           router.local
192.168.1.10                          desktop.local
192.168.1.24                          phone.local

3 host(s) up.
```

## ARP vs ping

- ARP works at layer 2. It is fast, hard to block, and shows MAC addresses, but
  it cannot cross a router and needs root.
- ICMP ping works at layer 3. It needs no special rights and can reach other
  subnets, but some hosts and firewalls drop ping, so it can miss hosts.

A real engagement often uses both and compares the results.

## Authorized use only

Scan only networks you own or are allowed to test.
