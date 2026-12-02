# Secure Password Generator

A Python tool that creates strong, random passwords and passphrases.

## What it does

The generator makes passwords that are hard to guess and hard to crack. It uses
Python's `secrets` module, which is designed for security. It never uses the
plain `random` module, which is predictable and unsafe for passwords.

Two modes:

- Password: a random mix of letters, digits, and symbols. Every one is
  guaranteed to have upper, lower, and a digit.
- Passphrase: several random words joined by a separator, like
  `river-tiger-stone-42`. Easier to remember, still strong when long enough.

This pairs with the Password Strength Checker in this portfolio. Generate one
here, then test it there.

## What it shows

- Correct use of `secrets` instead of `random` for security.
- Password policy enforced in code.
- Both random-string and passphrase approaches.

## Features

- Adjustable length and count.
- Option to drop symbols for systems that reject them.
- Option to avoid confusing characters like `O`, `0`, `l`, `1`.
- Passphrase mode with an adjustable word count.

## Install

No external dependencies. Python 3.8 or newer.

## Usage

```sh
python3 password_generator.py
python3 password_generator.py --length 20 --count 5
python3 password_generator.py --no-symbols --no-ambiguous
python3 password_generator.py --passphrase --words 5
```

## Sample output

```
$ python3 password_generator.py --count 3
k8Rp!mX2vQ@7nLzF
T4w#eBn9sKd-Rh2A
P6y$Jc3mZ!qV8rtN

$ python3 password_generator.py --passphrase --words 4
cobalt-willow-ember-73
```

## Why secrets, not random

The `random` module is built for speed and reproducibility, not security. Its
output can be predicted if an attacker learns the internal state. The `secrets`
module draws from the operating system's secure random source, which is the
right choice for passwords, tokens, and keys.

## Note on passphrases

The built-in word list is small, which keeps passphrases easy to type but lowers
their strength. For real use, more words or a larger list, such as the EFF word
list, gives much stronger passphrases.
