# Secure Password Generator

A Python tool that creates strong, random passwords and passphrases.

## What it does

The generator makes passwords that are hard to guess and hard to crack. It uses
Python's `secrets` module, which is designed for security. It never uses the
plain `random` module, which is predictable and unsafe for passwords.

Two modes:

- Password: a random mix of letters, digits, and symbols. Every one is
  guaranteed to have upper, lower, and a digit.
- Passphrase: six random words from the EFF large word list, joined by a
  separator and ending in a number. It prints the strength in bits too.

This pairs with the Password Strength Checker in this portfolio. The
checker scores random characters well, but it rates passphrases too high because
it does not know this word list. For passphrases, use the number printed here.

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
python3 password_generator.py --passphrase --words 7
```

## Sample output

```
$ python3 password_generator.py --count 3
a&2tFVRHy4%**HHY
^Cvx?XIK45#jWGPD
jNKxyh5H?C0T9Ygb

$ python3 password_generator.py --passphrase
About 84 bits: 6 words from a list of 7776, plus a number.
hunchback-reborn-trembling-playset-heat-relation-71
```

Do not use these exact examples as real passwords.

## Why secrets, not random

The `random` module is built for speed and reproducibility, not security. Its
output can be predicted if an attacker learns the internal state. The `secrets`
module draws from the operating system's secure random source, which is the
right choice for passwords, tokens, and keys.

## Note on passphrases

Strength comes from the size of the list and the number of words. Each word from
a list of 7,776 adds about 12.9 bits. Four words from a list of 30 give under 20
bits, which is why this tool uses a long list and six words by default.

## Credit

`eff_large_wordlist.txt` is the
[EFF large word list](https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases)
by the Electronic Frontier Foundation, licensed under
[CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/). The dice numbers
are removed.
