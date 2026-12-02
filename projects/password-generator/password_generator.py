#!/usr/bin/env python3
"""Secure Password Generator.

Creates strong, random passwords and passphrases. It uses Python's `secrets`
module, which is built for security and is safe for passwords and tokens. The
plain `random` module is not, so this tool never uses it.

Two modes:
  - Password: a random mix of letters, digits, and symbols.
  - Passphrase: several random words joined by a separator, like
    "river-tiger-stone-42". Easier to remember, still strong when long enough.

This pairs with the Password Strength Checker in this portfolio.

Usage:
    python3 password_generator.py
    python3 password_generator.py --length 20 --count 5
    python3 password_generator.py --no-symbols --no-ambiguous
    python3 password_generator.py --passphrase --words 5
"""

import argparse
import secrets
import string

# Characters that are easy to confuse: O/0, l/1/I, etc.
AMBIGUOUS = set("O0oIl1|`'\"{}[]()/\\")

# A small built-in word list for passphrases. Short, common, easy to type.
WORDLIST = [
    "river", "tiger", "stone", "cloud", "amber", "maple", "orbit", "frost",
    "ember", "delta", "ivory", "lunar", "copper", "willow", "harbor", "cobalt",
    "sierra", "pepper", "violet", "cosmic", "falcon", "garnet", "nimbus",
    "quartz", "cedar", "onyx", "zephyr", "cactus", "meadow", "pixel",
]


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


def generate_passphrase(words=4, separator="-", add_number=True):
    """Generate a passphrase from random words, optionally ending in a number."""
    chosen = [secrets.choice(WORDLIST) for _ in range(words)]
    phrase = separator.join(chosen)
    if add_number:
        phrase += separator + str(secrets.randbelow(100))
    return phrase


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
        "--words", type=int, default=4,
        help="Words in a passphrase (default: 4)",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    for _ in range(max(1, args.count)):
        if args.passphrase:
            print(generate_passphrase(words=args.words))
        else:
            print(generate_password(
                length=args.length,
                use_symbols=not args.no_symbols,
                avoid_ambiguous=args.no_ambiguous,
            ))


if __name__ == "__main__":
    main()
