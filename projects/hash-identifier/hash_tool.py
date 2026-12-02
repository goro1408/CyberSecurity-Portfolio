#!/usr/bin/env python3
"""Hash Identifier and Cracker.

Two jobs in one tool:

  - Identify: guess the hash type from its length and shape (MD5, SHA-1,
    SHA-256, SHA-512, and a few others).
  - Crack: recover the plaintext behind an unsalted hash by hashing each word in
    a wordlist and comparing. Supports MD5, SHA-1, SHA-256, and SHA-512.

This teaches how password hashes work and why unsalted, fast hashes are weak.

Authorized use only. Crack only hashes you own or are allowed to test, such as
your own data or a CTF challenge.

Usage:
    python3 hash_tool.py --identify 5f4dcc3b5aa765d61d8327deb882cf99
    python3 hash_tool.py --crack 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist words.txt
    python3 hash_tool.py --crack <sha256> --wordlist words.txt --algo sha256
"""

import argparse
import hashlib
import sys

# Hash algorithms we can crack, keyed by name.
ALGORITHMS = {
    "md5": hashlib.md5,
    "sha1": hashlib.sha1,
    "sha256": hashlib.sha256,
    "sha512": hashlib.sha512,
}

# Length of the hex digest -> likely hash types.
# Note: identification is by length only, so a 32-char hash could be MD5, NTLM,
# or MD4. Cracking supports the MD5 and SHA families only (see ALGORITHMS).
# NTLM and MD4 are reported for awareness but are not cracked by this tool.
LENGTH_HINTS = {
    32: ["MD5", "NTLM", "MD4"],
    40: ["SHA-1"],
    56: ["SHA-224"],
    64: ["SHA-256"],
    96: ["SHA-384"],
    128: ["SHA-512"],
}


def is_hex(text):
    """Return True if text is all hexadecimal digits."""
    try:
        int(text, 16)
        return True
    except ValueError:
        return False


def identify(hash_value):
    """Return a list of likely hash types for the given string."""
    hash_value = hash_value.strip()
    if not is_hex(hash_value):
        return []
    return LENGTH_HINTS.get(len(hash_value), [])


def crack(hash_value, wordlist_path, algo="md5"):
    """Hash each word in the list and compare. Return (word, tried) or (None, tried)."""
    hash_value = hash_value.strip().lower()
    func = ALGORITHMS.get(algo)
    if func is None:
        sys.exit(f"Unsupported algo '{algo}'. Choose from: {', '.join(ALGORITHMS)}")

    tried = 0
    try:
        with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                word = line.strip()
                if not word:
                    continue
                tried += 1
                if func(word.encode()).hexdigest() == hash_value:
                    return word, tried
    except OSError as error:
        sys.exit(f"Could not read wordlist: {error}")
    return None, tried


def parse_args():
    parser = argparse.ArgumentParser(
        description="Identify a hash type, or crack an unsalted hash with a wordlist."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-i", "--identify", metavar="HASH", help="Identify a hash type")
    group.add_argument("-c", "--crack", metavar="HASH", help="Crack a hash")
    parser.add_argument("-w", "--wordlist", help="Wordlist file (required for --crack)")
    parser.add_argument(
        "-a", "--algo", default="md5", choices=list(ALGORITHMS),
        help="Hash algorithm for cracking (default: md5)",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    if args.identify:
        guesses = identify(args.identify)
        if not guesses:
            print("Not a recognized hex hash, or unknown length.")
        else:
            print(f"Length {len(args.identify.strip())} hex. Likely: {', '.join(guesses)}")
        return

    if not args.wordlist:
        sys.exit("--crack needs --wordlist FILE")

    print(f"Cracking {args.algo} hash against {args.wordlist}...")
    word, tried = crack(args.crack, args.wordlist, args.algo)
    if word is not None:
        print(f"Found: {word}  (after {tried} tries)")
    else:
        print(f"Not found. Tried {tried} word(s).")


if __name__ == "__main__":
    main()
