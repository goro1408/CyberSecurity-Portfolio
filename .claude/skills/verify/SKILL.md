---
name: verify
description: Decide how much to test a change in this portfolio, run it once, and show the evidence. Use before a commit or before you say a change works.
---

# Verify a change

Match the testing to the change. Do not test more than the row says.

| What changed | What to run |
|---|---|
| Wording, typos, or links in a `.md` file | `bash scripts/check.sh` once, at the end |
| Sample output in a README | Run that one command, paste the real output, then `check.sh` once |
| One tool under `projects/` | The unit tests for that tool, then its two commands below, then `check.sh` once |
| Input parsing, or more than one tool | As above for each tool. Add a test for the new case first |
| `scripts/`, `.claude/`, `.github/`, `tests/acceptance/` | Protected. Stop and say what looks wrong |

Do not benchmark, compare old and new versions, or run a passing check again,
unless I ask. For a bug that is hard to reproduce, check as much as you
need to.

## Commands for one tool

Use local data only. Never target a real host or domain.

| Tool | Should work | Should fail with a clean error, no traceback |
|---|---|---|
| log-analyzer | `python3 projects/log-analyzer/log_analyzer.py projects/log-analyzer/sample_auth.log` | a missing file path |
| hash-identifier | `python3 projects/hash-identifier/hash_tool.py -c 5f4dcc3b5aa765d61d8327deb882cf99 -w projects/hash-identifier/words.txt` | `-c` without `-w` |
| port-scanner | `python3 projects/port-scanner/port_scanner.py 127.0.0.1 -p 1-100` | a port spec like `abc` |
| password-checker | `--help`, then one normal run | an empty input |
| password-generator | `python3 projects/password-generator/password_generator.py`, then the length you asked for | `-l abc` |
| zip-cracker | `--help` and its unit tests | a missing file path |
| dns-enum, network-scanner | `--help` only. They have no unit tests yet, so add one with any logic change | bad arguments |

Known gap: port-scanner still shows a traceback for a port spec like `abc`.

Unit tests for one tool: `python3 -m unittest tests.test_tools.<ClassName>`.

## Show the evidence

Paste the last line of `check.sh` and the output of any tool you ran. Fix a
failure and rerun only that part. After two fix rounds, stop and say what still
fails.
