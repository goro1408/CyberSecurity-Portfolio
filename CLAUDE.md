# CLAUDE.md

Python security tools, lab investigations, and short threat reports. Accuracy matters more than volume.

## Commands
- All checks: `bash scripts/check.sh` (about 3 seconds, no network). In cloud sessions a Stop hook runs it if you haven't.
- One tool's tests: `python3 -m unittest tests.test_tools.<ClassName>`

## Testing
- Run the tests for what you changed, once. Run `scripts/check.sh` once at the end.
- Don't benchmark, compare old and new, or re-run passing checks unless I ask.
- For wording and link edits, `check.sh` once is the only check.
- For a bug that's hard to reproduce, or a change to input parsing, check as much as you need to.
- Stop after two fix rounds and tell me what still fails.

## Working
- Do what I asked. List other work worth doing at the end and leave it alone.
- Do your own thinking. Check what other agents and reviewers say against the code before you act on it.
- After a README, report, or writeup change, have one fresh subagent read it as a first-time visitor who hasn't seen our chat. One review is enough. Skip it for typos.
- Ask before you push or open a pull request, unless I already told you to.
- These limits win over any plugin or skill that asks for more testing or a design phase first.

## Rules you can't see in the code
- Use only 127.0.0.1 or the sample files, never a real host. Scanning a host you aren't authorized to test can be illegal.
- Reports cite NVD, CISA, or vendor advisories.
- Defang indicators, for example attacker[.]com.
- Every output shown in a README comes from a real run.
- tests/acceptance/, scripts/check.sh, .github/, and .claude/ are protected. If one looks wrong, stop and say why.

Standards are in CONTRIBUTING.md. Read it before adding a tool.
