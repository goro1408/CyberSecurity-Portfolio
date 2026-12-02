# Contributing and Quality Standards

These are the standards for this repository. Every change, mine or a
contributor's, should meet them. They keep the portfolio clean, honest, and
defensible.

## Code

- Each tool is a single, runnable Python script with a clear `--help`.
- Use the standard library first. Add a dependency only when it earns its place.
- Handle errors on purpose. Catch the specific exceptions you expect, not a bare
  `except`.
- Validate and bound user input (ports, lengths, file paths).
- Add a docstring at the top of every tool: what it does, usage, and an
  authorized-use note where it applies.

## Tests

- Every tool's core logic has at least one unit test in `tests/`.
- Tests use only local data. No test may touch a live network or a real target.
- Run the suite before every commit:
  ```sh
  python3 tests/test_tools.py
  ```
- CI runs the suite on every push. A red build is fixed before anything else.

## Documentation

- Each project has a README: what it does, what it shows, usage, sample output,
  limits, and an authorized-use note.
- Reports cite primary sources (NVD, CISA, vendor advisories). No claim without a
  source.
- Write in plain English. Short sentences. Exact technical terms and numbers.

## Security and ethics

- Every offensive tool states that it is for authorized testing only.
- Never commit secrets, real target data, or live payloads.
- Defang indicators in reports (for example `attacker[.]com`).

## Git

- Small, focused commits with a clear message in the imperative mood.
- One topic per commit. Do not mix a feature and a refactor.
- Work on a branch, open a pull request, and squash-merge to `main`.

## Definition of done

A change is done when:

1. It runs and does what it claims.
2. Its logic is covered by a test, and the suite is green.
3. Its docs are updated.
4. I can explain every line of it.
