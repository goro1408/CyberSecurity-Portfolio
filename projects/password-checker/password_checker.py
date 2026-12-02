#!/usr/bin/env python3
"""Password Strength Checker.

Rates a password, estimates how long it would take to crack, and explains how
to make it stronger. Everything runs locally. Nothing is stored or sent.

It looks at four things:
  1. Length and character variety (the policy checks).
  2. Entropy in bits, based on the character set used and the length.
  3. An estimated offline crack time at a fast guess rate.
  4. Obvious weaknesses: common passwords, repeats, and simple sequences.

Usage:
    python3 password_checker.py
    python3 password_checker.py --password "CorrectHorse9!"
    python3 password_checker.py --file passwords.txt
"""

import argparse
import math
import re
import sys

SYMBOLS = r"[!@#$%^&*()_+\-=\[\]{};:'\",.<>/?\\|`~ ]"

# A tiny sample of passwords that appear at the top of every leak list.
# This is a teaching sample, not a full blocklist. Use --file with a real
# list like rockyou.txt for serious checks.
COMMON_PASSWORDS = {
    "123456", "123456789", "password", "qwerty", "abc123", "111111",
    "12345678", "iloveyou", "admin", "welcome", "monkey", "dragon",
    "letmein", "football", "password1", "qwerty123", "000000", "sunshine",
}

# Rough offline guess rate for a fast GPU rig against a weak, fast hash.
# This is a deliberately pessimistic number so the estimate errs toward caution.
GUESSES_PER_SECOND = 1e11


def character_pool(password):
    """Estimate the size of the character set the password draws from."""
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"\d", password):
        pool += 10
    if re.search(SYMBOLS, password):
        pool += 33
    return pool


def entropy_bits(password):
    """Return a rough entropy estimate in bits: length * log2(pool size)."""
    pool = character_pool(password)
    if pool == 0 or not password:
        return 0.0
    return len(password) * math.log2(pool)


def estimate_crack_time(password):
    """Return a human-readable offline crack-time estimate."""
    bits = entropy_bits(password)
    # Average case is half the keyspace.
    guesses = (2 ** bits) / 2
    seconds = guesses / GUESSES_PER_SECOND
    return humanize_seconds(seconds)


def humanize_seconds(seconds):
    """Turn a number of seconds into a short, readable span."""
    if seconds < 1:
        return "instantly"
    units = [
        ("years", 31536000), ("days", 86400), ("hours", 3600),
        ("minutes", 60), ("seconds", 1),
    ]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if name == "years" and value > 1000:
                return "centuries"
            return f"{value:.0f} {name}"
    return "instantly"


def find_weaknesses(password):
    """Return a list of obvious structural weaknesses."""
    issues = []
    lowered = password.lower()

    if lowered in COMMON_PASSWORDS:
        issues.append("This is a very common password. Never use it.")
    if re.search(r"(.)\1{2,}", password):
        issues.append("It repeats the same character three or more times.")
    if has_sequence(lowered):
        issues.append("It contains a simple sequence like 'abc' or '123'.")
    return issues


def has_sequence(text, length=3):
    """Detect a run of consecutive characters, like 'abc' or '789'."""
    for i in range(len(text) - length + 1):
        window = text[i:i + length]
        if all(
            ord(window[j + 1]) - ord(window[j]) == 1
            for j in range(len(window) - 1)
        ):
            return True
    return False


def analyze_password(password):
    """Score a password and return a full result dict."""
    checks = {
        "at least 12 characters": len(password) >= 12,
        "a lowercase letter": re.search(r"[a-z]", password) is not None,
        "an uppercase letter": re.search(r"[A-Z]", password) is not None,
        "a number": re.search(r"\d", password) is not None,
        "a symbol": re.search(SYMBOLS, password) is not None,
    }
    score = sum(checks.values())
    bits = entropy_bits(password)
    weaknesses = find_weaknesses(password)

    if weaknesses or bits < 40:
        rating = "Weak"
    elif bits < 70:
        rating = "Moderate"
    else:
        rating = "Strong"

    feedback = [f"Add {name}." for name, ok in checks.items() if not ok]

    return {
        "password_length": len(password),
        "rating": rating,
        "policy_score": score,
        "entropy_bits": round(bits, 1),
        "estimated_crack_time": estimate_crack_time(password),
        "feedback": feedback,
        "weaknesses": weaknesses,
    }


def print_report(password, result):
    print(f"\nPassword length: {result['password_length']}")
    print(f"Strength: {result['rating']} "
          f"(policy {result['policy_score']}/5, "
          f"{result['entropy_bits']} bits of entropy)")
    print(f"Estimated offline crack time: {result['estimated_crack_time']}")

    if result["weaknesses"]:
        print("Warnings:")
        for item in result["weaknesses"]:
            print(f"  - {item}")
    if result["feedback"]:
        print("How to improve:")
        for item in result["feedback"]:
            print(f"  - {item}")
    if not result["feedback"] and not result["weaknesses"]:
        print("This password meets every check.")


def parse_args():
    parser = argparse.ArgumentParser(
        description="Check password strength, entropy, and crack time."
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-p", "--password", help="A single password to check")
    group.add_argument(
        "-f", "--file", help="A file of passwords, one per line, to check in batch"
    )
    return parser.parse_args()


def main():
    args = parse_args()

    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    password = line.rstrip("\n")
                    if not password:
                        continue
                    result = analyze_password(password)
                    masked = password[0] + "*" * (len(password) - 1) if password else ""
                    print(f"{masked:<20} {result['rating']:<9} "
                          f"{result['entropy_bits']} bits  "
                          f"({result['estimated_crack_time']})")
        except OSError as error:
            sys.exit(f"Could not read file: {error}")
        return

    password = args.password or input("Enter a password to check: ")
    print_report(password, analyze_password(password))


if __name__ == "__main__":
    main()
