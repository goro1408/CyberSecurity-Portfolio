# Password Strength Checker

A Python tool that rates a password, estimates its crack time, and explains how
to make it stronger.

## What it does

The checker looks at four things:

1. Policy: length of at least 12 and four character classes.
2. Guessable parts: common words, letter swaps like `@` for `a`, years,
   keyboard runs like `qwerty`, sequences like `123`, and repeats.
3. Strength in bits, with guessable parts counted as cheap.
4. Crack time: a rough estimate for an offline attack.

It then rates the password Weak, Moderate, or Strong and says what to fix.
A password under 12 characters is never rated Strong. Everything runs on your
machine. Nothing is stored or sent.

## What it shows

- Why `Password2024!` is weak even though it passes every policy check.
- How attackers guess: common words, years, and patterns first.
- Entropy math applied only to the parts that look random.
- A CLI with single, prompt, and batch modes.

## Features

- Strength in bits and an offline crack-time estimate.
- Finds words, letter swaps, years, keyboard runs, sequences, and repeats.
- Batch mode: check a whole file at once, with masked output.
- Clear advice on what to change.

## Install

No external dependencies. Python 3.8 or newer.

## Usage

```sh
python3 password_checker.py
python3 password_checker.py --password "Password2024!"
python3 password_checker.py --file passwords.txt
```

## Sample output

```
$ python3 password_checker.py --password "Password2024!"

Password length: 13
Strength: Weak (policy 5/5, about 23.6 bits)
Estimated offline crack time: instantly
Warnings:
  - It contains a common word, or one with simple letter swaps.
  - It contains a year.
How to improve:
  - Replace the guessable parts with random words or characters.
```

## How entropy and crack time are estimated

A character that looks random is worth `log2(pool size)` bits. The pool is the
set of character types used: 26 for lowercase, 26 for uppercase, 10 for digits,
and 33 for symbols.

A guessable part is worth much less, because an attacker tries it early:

| Part | Bits | Reason |
|---|---|---|
| Common word | 10 | About 1,000 likely words |
| Year | 7 | About 100 likely years |
| Keyboard run, sequence, or repeat | 5 | About 32 likely patterns |

`Password2024!` is one word (10), one year (7), and one symbol (6.6), so it
scores 23.6 bits. If you treat all 13 characters as random, it scores 85.4,
which is far too high.

The crack time assumes 100 billion guesses per second against a fast hash. The
numbers are rough. They are there to teach, not to promise.

## Notes

- The word list is short and built in. A word that is not on it scores as random,
  so `Tr0ub4dor&3` still rates higher than it should.
- For the same reason, it rates random-word passphrases too high. The password
  generator prints the correct number for those.
- It does not check whether a password has leaked.
- The best practice is a long, unique password from a password manager.
