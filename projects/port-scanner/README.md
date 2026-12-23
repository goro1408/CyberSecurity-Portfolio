# Port Scanner

A fast, multi-threaded TCP port scanner with banner grabbing.

## What it does

The scanner opens a TCP connection to each port you ask for. If the handshake
completes, the port is open. A thread pool runs up to 200 checks at once, so a
full 1-1024 sweep takes seconds. For each open port it can also read a short
service banner, which can show the software behind the port.

This is a TCP connect scan. It is accurate and simple, but it finishes the full
handshake, so the target can log it.

## What it shows

- TCP connect scanning with standard sockets.
- Concurrency with a thread pool for speed.
- Banner grabbing to fingerprint services.
- Flexible port input, timing, and JSON export.

## Features

- Scan a range, a list, or both mixed: `22,80,8000-8010`.
- `--top` mode for a quick look at common ports only.
- `--banner` to read service banners from open ports.
- Hostname resolution, adjustable timeout, and a scan timer.
- `--json` export for use in other tools or reports.

## Install

No external dependencies. Python 3.8 or newer.

## Usage

```sh
python3 port_scanner.py 127.0.0.1
python3 port_scanner.py 192.168.1.10 --ports 1-1024 --timeout 0.5
python3 port_scanner.py 10.0.0.5 --ports 22,80,443,8080 --banner
python3 port_scanner.py 10.0.0.5 --top --json out.json
```

## Sample output

A run against my own machine, with a test web server on port 8000:

```
$ python3 port_scanner.py 127.0.0.1 --ports 7990-8010 --banner
Scanning 127.0.0.1 (127.0.0.1) across 21 port(s)...

PORT    STATE  SERVICE        BANNER
------------------------------------
8000    open   unknown        HTTP/1.0 200 OK

1 open port(s).
Scan finished in 0.01s.
```

## How banner grabbing works

Some services announce themselves the moment you connect, like SSH. Others, like
HTTP, say nothing until you speak first. The scanner sends a tiny `HEAD` request,
then reads the first line of the reply. SSH servers often
give their version there. For HTTP, the first line only confirms a web server.

## Notes and limits

- TCP only. It does not scan UDP.
- A connect scan is visible in target logs.
- Banner text comes from the target, so treat it as untrusted.

## Authorized use only

Scan only hosts you own or have written permission to test.
