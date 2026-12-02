# Hash Identifier and Cracker

A Python tool that identifies a hash type and cracks unsalted hashes with a
wordlist.

## What it does

Two jobs in one tool:

- Identify: guesses the hash type from its length and shape. For example, a
  32-character hex string is likely MD5 or NTLM.
- Crack: recovers the plaintext behind an unsalted hash. It hashes every word in
  a wordlist and compares to the target. It supports MD5, SHA-1, SHA-256, and
  SHA-512.

This teaches how password hashes work, and why fast, unsalted hashes are weak
storage for passwords.

## What it shows

- Use of `hashlib` and how digests are compared.
- Hash fingerprinting by length.
- The core idea behind tools like hashcat and John the Ripper.

## Features

- Identify common hash types by length.
- Crack MD5, SHA-1, SHA-256, and SHA-512 with a wordlist.
- Reports the plaintext and how many words were tried.

## Install

No external dependencies. Python 3.8 or newer. A tiny `words.txt` is included.

## Usage

```sh
# Identify
python3 hash_tool.py --identify 5f4dcc3b5aa765d61d8327deb882cf99

# Crack an MD5 (the hash above is "password")
python3 hash_tool.py --crack 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist words.txt

# Crack a SHA-256
python3 hash_tool.py --crack <sha256-hash> --wordlist words.txt --algo sha256
```

## Sample output

```
Length 32 hex. Likely: MD5, NTLM, MD4

Cracking md5 hash against words.txt...
Found: password  (after 2 tries)
```

## Why it matters

Passwords should never be stored as plain MD5 or SHA-256. Those hashes are fast,
so an attacker can test billions per second. This tool shows that in practice: a
common password falls in a handful of tries. Real systems defend against this
with slow, salted hashes like bcrypt, scrypt, or Argon2.

## Limits

Identification is by length, so a 32-character hash is reported as MD5, NTLM, or
MD4. Cracking supports the MD5 and SHA families only (MD5, SHA-1, SHA-256,
SHA-512). NTLM and MD4 are flagged for awareness but are not cracked by this
tool. For those, use a dedicated tool like hashcat.

## Authorized use only

Crack only hashes you own or are allowed to test, such as your own data or a CTF
challenge.
