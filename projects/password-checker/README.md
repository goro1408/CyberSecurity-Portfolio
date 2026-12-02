# Password Strength Checker

A Python tool that rates a password, estimates its crack time, and explains how
to make it stronger.

## What it does

The checker looks at four things:

1. Policy: length of at least 12 and four character classes.
2. Entropy: how many bits of randomness the password holds, based on its
   character set and length.
3. Crack time: a rough estimate of how long an offline attacker would need.
4. Weaknesses: common passwords, repeated characters, and simple sequences like
   `abc` or `123`.

It then rates the password Weak, Moderate, or Strong and lists exactly what to
fix. Everything runs on your machine. Nothing is stored or sent.

## What it shows

- Entropy math, not just a checklist.
- A realistic crack-time estimate from a guess rate.
- Pattern detection for common real-world weak passwords.
- A clean CLI with single, prompt, and batch modes.

## Features

- Entropy in bits and an offline crack-time estimate.
- Detects common passwords, repeats, and sequences.
- Batch mode: check a whole file at once, with masked output.
- Clear, per-item advice on what to add.

## Install

No external dependencies. Python 3.8 or newer.

## Usage

```sh
python3 password_checker.py
python3 password_checker.py --password "CorrectHorse9!"
python3 password_checker.py --file passwords.txt
```

## Sample output

```
Password length: 8
Strength: Weak (policy 3/5, 47.6 bits of entropy)
Estimated offline crack time: instantly
Warnings:
  - It contains a simple sequence like 'abc' or '123'.
How to improve:
  - Add at least 12 characters.
  - Add a symbol.
```

## How entropy and crack time are estimated

Entropy is `length * log2(pool size)`, where the pool is the set of character
types used (26 for lowercase, 26 for uppercase, 10 for digits, 33 for symbols).
The crack-time estimate assumes a fast offline attack at about 100 billion
guesses per second against a weak, fast hash. That number is deliberately
pessimistic, so the estimate leans toward caution.

These are rough figures, not a promise. They are meant to teach why length and
variety matter so much.

## Notes

- This checks structure, not whether a password has leaked. The best practice is
  a long, unique passphrase from a password manager.
- The built-in common-password list is a small teaching sample. For serious
  checks, compare against a full list like rockyou.txt.
