# ZIP Password Recovery

A multi-threaded Python tool that recovers the password of a ZIP file you own
but can no longer open.

## What it does

The tool tries candidate passwords until one opens the archive. It has two modes:

- Wordlist mode tries each line of a password list, such as rockyou.txt. It runs
  across several threads and shows live progress with a guess rate and an ETA.
- Brute force mode tries every combination up to a set length. This only works
  for very short passwords, because the number of combinations grows fast.

## What it shows

- Working with the zipfile module and archive internals.
- The difference between wordlist and brute force attacks.
- Multi-threading with a shared stop signal and a lock.
- Progress reporting and careful error handling.

## Features

- Threaded wordlist mode with live progress and ETA.
- Brute force mode with an adjustable max length.
- Reports the password found, the count tried, and the time taken.

## Install

The zipfile module is part of the standard library, so no install is needed on
modern Python. The requirements file lists a backport only for old versions.

## Usage

```sh
python3 zip_cracker.py secret.zip --wordlist rockyou.txt
python3 zip_cracker.py secret.zip --wordlist rockyou.txt --threads 8
python3 zip_cracker.py secret.zip --brute --max-length 4
```

## Sample output

A run on the practice ZIP in this repo:

```
$ python3 zip_cracker.py ../../tests/data/locked.zip -w ../hash-identifier/words.txt
Trying passwords from ../hash-identifier/words.txt on 4 thread(s)...

Password found: dragon
Tried 4 candidate(s) in 0.0s.
```

The count can change by a few between runs, because the threads work at the same
time and stop when one of them finds the password.

## Why it matters

Password cracking shows why weak ZIP passwords are not real protection. A short
or common password falls in seconds. Standard ZIP encryption (ZipCrypto) is also
weak by design. This is the same reason strong, unique passwords and modern
encryption matter everywhere.

## Notes and limits

- Python's zipfile only opens ZipCrypto archives. It cannot open AES-encrypted
  ZIPs, which need a library like pyzipper.
- Threads help because the work is I/O and CPU bound per attempt, but Python's
  GIL limits the gain. For serious cracking, real tools like John the Ripper or
  hashcat are far faster.

## Authorized use only

Use this only on archives you own or are allowed to test, such as recovering
your own file or solving a CTF challenge. Cracking files you do not own is
illegal.
