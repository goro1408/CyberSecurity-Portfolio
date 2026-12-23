#!/usr/bin/env python3
"""Secure Password Generator.

Creates strong, random passwords and passphrases. It uses Python's `secrets`
module, which is built for security and is safe for passwords and tokens. The
plain `random` module is not, so this tool never uses it.

Two modes:
  - Password: a random mix of letters, digits, and symbols.
  - Passphrase: random words from the EFF large word list, joined by a
    separator and ending in a number. Easier to remember than a password.

This pairs with the Password Strength Checker in this portfolio.

Usage:
    python3 password_generator.py
    python3 password_generator.py --length 20 --count 5
    python3 password_generator.py --no-symbols --no-ambiguous
    python3 password_generator.py --passphrase --words 7
"""

import argparse
import math
import os
import secrets
import string
import sys

# Characters that are easy to confuse: O/0, l/1/I, etc.
AMBIGUOUS = set("O0oIl1|`'\"{}[]()/\\")

# The EFF large word list: 7,776 words, one per line. See README.md for credit.
WORDLIST_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "eff_large_wordlist.txt"
)


def load_wordlist(path=WORDLIST_PATH):
    """Read the word list and drop blank lines and duplicates."""
    try:
        with open(path, encoding="utf-8") as handle:
            words = [line.strip() for line in handle if line.strip()]
    except OSError as error:
        sys.exit(f"Could not read word list: {error}")
    return list(dict.fromkeys(words))


def build_charset(use_symbols=True, avoid_ambiguous=False):
    """Return the pool of characters to draw from, given the options."""
    pool = string.ascii_letters + string.digits
    if use_symbols:
        pool += "!@#$%^&*-_=+?"
    if avoid_ambiguous:
        pool = "".join(c for c in pool if c not in AMBIGUOUS)
    return pool


def generate_password(length=16, use_symbols=True, avoid_ambiguous=False):
    """Generate one random password of the given length.

    It retries until the result contains at least one lowercase, one uppercase,
    and one digit, so every password meets a basic policy.
    """
    pool = build_charset(use_symbols, avoid_ambiguous)
    if length < 4:
        length = 4
    while True:
        password = "".join(secrets.choice(pool) for _ in range(length))
        if (any(c.islower() for c in password)
                and any(c.isupper() for c in password)
                and any(c.isdigit() for c in password)):
            return password


def generate_passphrase(words=6, separator="-", add_number=True, wordlist=None):
    """Generate a passphrase from random words, optionally ending in a number."""
    wordlist = wordlist or load_wordlist()
    chosen = [secrets.choice(wordlist) for _ in range(words)]
    phrase = separator.join(chosen)
    if add_number:
        phrase += separator + str(secrets.randbelow(100))
    return phrase


def passphrase_bits(words, list_size, add_number=True):
    """Return the strength in bits when the attacker knows the list and format."""
    return words * math.log2(list_size) + (math.log2(100) if add_number else 0)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Generate strong random passwords or passphrases."
    )
    parser.add_argument(
        "-l", "--length", type=int, default=16,
        help="Password length (default: 16)",
    )
    parser.add_argument(
        "-c", "--count", type=int, default=1,
        help="How many to generate (default: 1)",
    )
    parser.add_argument(
        "--no-symbols", action="store_true", help="Use only letters and digits"
    )
    parser.add_argument(
        "--no-ambiguous", action="store_true",
        help="Avoid easy-to-confuse characters like O, 0, l, 1",
    )
    parser.add_argument(
        "--passphrase", action="store_true",
        help="Generate a word-based passphrase instead",
    )
    parser.add_argument(
        "--words", type=int, default=6,
        help="Words in a passphrase (default: 6)",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    if args.passphrase:
        if args.words < 1:
            sys.exit("Use at least 1 word.")
        wordlist = load_wordlist()
        # stderr keeps the note out of piped output.
        print(f"About {passphrase_bits(args.words, len(wordlist)):.0f} bits: "
              f"{args.words} words from a list of {len(wordlist)}, plus a number.",
              file=sys.stderr)
    for _ in range(max(1, args.count)):
        if args.passphrase:
            print(generate_passphrase(words=args.words, wordlist=wordlist))
        else:
            print(generate_password(
                length=args.length,
                use_symbols=not args.no_symbols,
                avoid_ambiguous=args.no_ambiguous,
            ))


if __name__ == "__main__":
    main()
