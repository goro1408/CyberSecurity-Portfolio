#!/usr/bin/env python3
"""ZIP Password Recovery.

Recovers the password of a ZIP file you own but have lost access to. It tries
candidate passwords until one opens the archive.

Two modes:
  - Wordlist: try each line of a password list. Fast and realistic. Runs across
    several threads and shows live progress.
  - Brute force: try every combination up to a length. Only good for very short
    passwords, since the work grows fast.

Authorized use only. Use this only on archives you own or are allowed to test,
for example recovering your own file or a CTF challenge.

Usage:
    python3 zip_cracker.py secret.zip --wordlist rockyou.txt
    python3 zip_cracker.py secret.zip --wordlist rockyou.txt --threads 8
    python3 zip_cracker.py secret.zip --brute --max-length 4
"""

import argparse
import itertools
import string
import sys
import threading
import time
import zipfile
import zlib


def open_archive(zip_path):
    """Open the ZIP and return (ZipFile, first_member_name)."""
    try:
        archive = zipfile.ZipFile(zip_path)
    except (FileNotFoundError, zipfile.BadZipFile) as error:
        sys.exit(f"Could not open ZIP: {error}")
    names = archive.namelist()
    if not names:
        sys.exit("The archive is empty.")
    return archive, names[0]


def try_password(archive, member, password):
    """Return True if password opens the archive.

    A wrong password shows up as one of a few specific errors:
      - RuntimeError: the usual "Bad password" from ZipCrypto.
      - zlib.error: the decrypt produced garbage that failed to decompress.
      - zipfile.BadZipFile: a bad CRC or header after a wrong decrypt.
    We catch only those. Any other error is a real bug and should surface.
    """
    try:
        archive.read(member, pwd=password.encode())
        return True
    except (RuntimeError, zlib.error, zipfile.BadZipFile):
        return False


def count_lines(path):
    """Count lines in a file for progress reporting. Returns None on failure."""
    try:
        with open(path, "rb") as handle:
            return sum(1 for _ in handle)
    except OSError:
        return None


def crack_with_wordlist(zip_path, wordlist_path, threads=4):
    """Try each password in a wordlist across several threads.

    Returns (password, tried) or (None, tried).
    """
    archive, member = open_archive(zip_path)
    total = count_lines(wordlist_path)

    found = {"password": None}
    tried = {"count": 0}
    lock = threading.Lock()
    stop = threading.Event()
    start = time.time()

    def worker(candidates):
        for password in candidates:
            if stop.is_set():
                return
            password = password.strip()
            if not password:
                continue
            with lock:
                tried["count"] += 1
                count = tried["count"]
            if count % 2000 == 0:
                report_progress(count, total, start)
            if try_password(archive, member, password):
                with lock:
                    found["password"] = password
                stop.set()
                return

    # Read the whole list, then split it across worker threads.
    try:
        with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as handle:
            words = handle.read().splitlines()
    except OSError as error:
        sys.exit(f"Could not read wordlist: {error}")

    chunks = [words[i::threads] for i in range(threads)]
    pool = [threading.Thread(target=worker, args=(chunk,)) for chunk in chunks]
    for thread in pool:
        thread.start()
    for thread in pool:
        thread.join()

    print()  # finish the progress line
    return found["password"], tried["count"]


def report_progress(count, total, start):
    """Print a single-line progress update with an ETA."""
    elapsed = time.time() - start
    rate = count / elapsed if elapsed > 0 else 0
    if total and rate > 0:
        remaining = (total - count) / rate
        sys.stdout.write(
            f"\rTried {count}/{total} "
            f"({rate:.0f}/s, ETA {remaining:.0f}s)   "
        )
    else:
        sys.stdout.write(f"\rTried {count} ({rate:.0f}/s)   ")
    sys.stdout.flush()


def crack_brute_force(zip_path, max_length, charset):
    """Try every combination of charset up to max_length."""
    archive, member = open_archive(zip_path)
    tried = 0
    start = time.time()
    for length in range(1, max_length + 1):
        for combo in itertools.product(charset, repeat=length):
            password = "".join(combo)
            tried += 1
            if tried % 2000 == 0:
                report_progress(tried, None, start)
            if try_password(archive, member, password):
                print()
                return password, tried
    print()
    return None, tried


def parse_args():
    parser = argparse.ArgumentParser(
        description="Recover the password of a ZIP file you own."
    )
    parser.add_argument("zipfile", help="Path to the password-protected ZIP")
    parser.add_argument(
        "-w", "--wordlist", help="Path to a wordlist file (one password per line)"
    )
    parser.add_argument(
        "-b", "--brute", action="store_true", help="Use brute force instead"
    )
    parser.add_argument(
        "-m", "--max-length", type=int, default=4,
        help="Max length for brute force (default: 4)",
    )
    parser.add_argument(
        "--threads", type=int, default=4,
        help="Threads for wordlist mode (default: 4)",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    if not args.wordlist and not args.brute:
        sys.exit("Choose a mode: --wordlist FILE or --brute")

    start = time.time()
    if args.wordlist:
        print(f"Trying passwords from {args.wordlist} on {args.threads} thread(s)...")
        password, count = crack_with_wordlist(
            args.zipfile, args.wordlist, threads=args.threads
        )
    else:
        charset = string.ascii_lowercase + string.digits
        print(f"Brute forcing up to length {args.max_length}...")
        password, count = crack_brute_force(args.zipfile, args.max_length, charset)

    elapsed = time.time() - start
    if password is not None:
        print(f"\nPassword found: {password}")
        print(f"Tried {count} candidate(s) in {elapsed:.1f}s.")
    else:
        print(f"\nPassword not found. Tried {count} candidate(s) in {elapsed:.1f}s.")


if __name__ == "__main__":
    main()
