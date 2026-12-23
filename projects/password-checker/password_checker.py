#!/usr/bin/env python3
"""Password Strength Checker.

Rates a password, estimates how long it would take to crack, and explains how
to make it stronger. Everything runs locally. Nothing is stored or sent.

It looks at four things:
  1. Length and character variety (the policy checks).
  2. Guessable parts: common words (also with swaps like "@" for "a"), years,
     keyboard runs, sequences, and repeats.
  3. Strength in bits. A guessable part counts for only a few bits, because an
     attacker tries those first. The other characters count as random.
  4. An estimated offline crack time at a fast guess rate.

Usage:
    python3 password_checker.py
    python3 password_checker.py --password "Password2024!"
    python3 password_checker.py --file passwords.txt
"""

import argparse
import math
import re
import sys

SYMBOLS = r"[!@#$%^&*()_+\-=\[\]{};:'\",.<>/?\\|`~ ]"

# Words people often build passwords from. This is a short teaching list, not a
# full blocklist. A word that is missing here is scored as if it were random.
COMMON_WORDS = {
    "password", "passwort", "contrasena", "admin", "administrator", "root",
    "login", "guest", "user", "test", "temp", "changeme", "default", "secret",
    "welcome", "hello", "letmein", "iloveyou", "love", "trustno", "access",
    "master", "monkey", "dragon", "tiger", "eagle", "shadow", "sunshine",
    "princess", "superman", "batman", "pokemon", "starwars", "football",
    "baseball", "soccer", "hockey", "basketball", "freedom", "whatever",
    "computer", "internet", "company", "office", "summer", "winter", "spring",
    "autumn", "fall", "january", "february", "march", "april", "june", "july",
    "august", "september", "october", "november", "december", "monday",
    "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
    "michael", "jennifer", "jordan", "daniel", "ashley", "charlie", "thomas",
    "orlando", "florida",
}

# Letter swaps attackers already know. Each one is a single character, so
# positions in the password stay the same after the swap.
LEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i",
                      "0": "o", "$": "s", "5": "s", "7": "t"})

KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890")

# What each guessable part is worth, in bits. About 1,000 common words is 10
# bits, and about 100 likely years is 7 bits.
WORD_BITS = 10
YEAR_BITS = 7
RUN_BITS = 5

LENGTH_CHECK = "at least 12 characters"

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
    """Return the bits if every character were random: length * log2(pool size)."""
    pool = character_pool(password)
    if pool == 0 or not password:
        return 0.0
    return len(password) * math.log2(pool)


def find_patterns(password):
    """Return the guessable parts as a list of (start, end, kind, bits).

    Parts never overlap. Words are matched first, longest first.
    """
    lowered = password.lower()
    unswapped = lowered.translate(LEET)
    used = [False] * len(password)
    parts = []

    def claim(start, end, kind, bits):
        if not any(used[start:end]):
            used[start:end] = [True] * (end - start)
            parts.append((start, end, kind, bits))

    for word in sorted(COMMON_WORDS, key=lambda w: (-len(w), w)):
        for text in (lowered, unswapped):
            start = text.find(word)
            while start != -1:
                claim(start, start + len(word), "word", WORD_BITS)
                start = text.find(word, start + 1)

    for match in re.finditer(r"(?:19|20)\d\d", lowered):
        claim(match.start(), match.end(), "year", YEAR_BITS)
    for match in re.finditer(r"(.)\1{2,}", lowered):
        claim(match.start(), match.end(), "repeat", RUN_BITS)

    start = 0
    while start < len(lowered):
        end = start + 1
        while end < len(lowered) and is_run(lowered[start:end + 1]):
            end += 1
        if end - start >= 3:
            claim(start, end, "sequence", RUN_BITS)
        start = end if end - start >= 3 else start + 1
    return sorted(parts)


def is_run(text):
    """Return True for alphabet, number, or keyboard runs in either direction."""
    steps = {ord(b) - ord(a) for a, b in zip(text, text[1:])}
    if steps in ({1}, {-1}) and text.isalnum():
        return True
    return any(text in row or text[::-1] in row for row in KEYBOARD_ROWS)


def strength_bits(password):
    """Estimate strength in bits after counting guessable parts as cheap.

    It never returns more than entropy_bits, which assumes every character is
    random.
    """
    pool = character_pool(password)
    if pool == 0:
        return 0.0
    parts = find_patterns(password)
    covered = sum(end - start for start, end, _, _ in parts)
    bits = sum(part[3] for part in parts)
    bits += (len(password) - covered) * math.log2(pool)
    return min(bits, entropy_bits(password))


def estimate_crack_time(password):
    """Return a human-readable offline crack-time estimate."""
    bits = strength_bits(password)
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
    """Return a list of the guessable parts, in plain words."""
    messages = {
        "word": "It contains a common word, or one with simple letter swaps.",
        "year": "It contains a year.",
        "repeat": "It repeats the same character three or more times.",
        "sequence": "It contains a simple sequence like 'abc', '123', or 'qwe'.",
    }
    kinds = {part[2] for part in find_patterns(password)}
    return [text for kind, text in messages.items() if kind in kinds]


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
        LENGTH_CHECK: len(password) >= 12,
        "a lowercase letter": re.search(r"[a-z]", password) is not None,
        "an uppercase letter": re.search(r"[A-Z]", password) is not None,
        "a number": re.search(r"\d", password) is not None,
        "a symbol": re.search(SYMBOLS, password) is not None,
    }
    score = sum(checks.values())
    bits = strength_bits(password)
    weaknesses = find_weaknesses(password)

    if bits < 40:
        rating = "Weak"
    elif bits < 70 or len(password) < 12:
        rating = "Moderate"
    else:
        rating = "Strong"

    feedback = [
        "Make it at least 12 characters long." if name == LENGTH_CHECK
        else f"Add {name}."
        for name, ok in checks.items() if not ok
    ]
    if weaknesses:
        feedback.append("Replace the guessable parts with random words or characters.")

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
          f"about {result['entropy_bits']} bits)")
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
