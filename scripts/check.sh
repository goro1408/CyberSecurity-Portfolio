#!/bin/bash
# scripts/check.sh
# Runs every check for this repo. Works from a fresh clone on Ubuntu with
# python3 and git, needs no network, and finishes in a few seconds.
# Exits non-zero if any check fails, and lists every failure at the end.

cd "$(dirname "$0")/.." || exit 1
PY="${PYTHON:-python3}"
export PYTHONDONTWRITEBYTECODE=1
FAILED=()

# A pass is recorded by file contents, so the Stop hook does not repeat a check
# that already passed, even after a commit.
PASSED="${CHECK_STATE_DIR:-/tmp}/portfolio-check.passed"
fingerprint() {
  git ls-files -co --exclude-standard -z | sort -z | xargs -0 sha256sum 2> /dev/null | sha256sum | cut -d' ' -f1
}
NOW=$(fingerprint)
if [ "$1" = "--already-passed" ]; then
  [ -f "$PASSED" ] && [ "$(cat "$PASSED")" = "$NOW" ]
  exit
fi

run() {
  local name="$1"; shift
  echo "==> $name"
  if "$@"; then
    echo "    pass"
  else
    echo "    FAIL"
    FAILED+=("$name")
  fi
}

# 1. Every Python file parses.
compiles() {
  local ok=0 f
  while IFS= read -r f; do
    "$PY" -c "import ast,sys; ast.parse(open(sys.argv[1], encoding='utf-8').read(), sys.argv[1])" "$f" || ok=1
  done < <(find projects tests -name '*.py')
  return $ok
}
run "compile" compiles

# 2. Unit tests.
run "unit tests" "$PY" tests/test_tools.py

# 3. Acceptance tests (outside-in, protected from edits by Claude).
run "acceptance tests" "$PY" -m unittest discover -s tests/acceptance -t . -q

# 4. Every tool has a module docstring and a working --help (CONTRIBUTING.md).
tool_contract() {
  local ok=0 f
  for f in projects/*/*.py; do
    if ! "$PY" -c "import ast,sys; sys.exit(0 if ast.get_docstring(ast.parse(open(sys.argv[1]).read())) else 1)" "$f"; then
      echo "    no module docstring: $f"; ok=1
    fi
    if ! timeout 20 "$PY" "$f" --help > /dev/null 2>&1 < /dev/null; then
      echo "    --help failed: $f"; ok=1
    fi
  done
  return $ok
}
run "tool docstrings and --help" tool_contract

# 5. Offensive tools state authorized use in their README (CONTRIBUTING.md).
OFFENSIVE="dns-enum hash-identifier network-scanner port-scanner zip-cracker"
authorized_notes() {
  local ok=0 p
  for p in $OFFENSIVE; do
    if ! grep -qi "authori" "projects/$p/README.md" 2> /dev/null; then
      echo "    missing authorized-use note: projects/$p/README.md"; ok=1
    fi
  done
  return $ok
}
run "authorized-use notes" authorized_notes

# 6. Relative links in Markdown files point to something that exists.
links_resolve() {
  "$PY" - <<'EOF'
import os, re, subprocess, sys
files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "*.md"],
                       capture_output=True, text=True).stdout.split("\n")
bad = 0
for md in filter(os.path.isfile, files):
    text = re.sub(r"```.*?```", "", open(md, encoding="utf-8").read(), flags=re.S)
    for target in re.findall(r"\]\(([^)\s]+)\)", text):
        if re.match(r"[a-z]+:|#", target):
            continue
        path = os.path.join(os.path.dirname(md), target.split("#")[0])
        if not os.path.exists(path):
            print(f"    broken link in {md}: {target}")
            bad = 1
sys.exit(bad)
EOF
}
run "markdown links" links_resolve

# 7. No secrets in tracked or new files.
no_secrets() {
  local hits
  hits=$(git grep --untracked -nIE 'BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,}' -- . ':!scripts/check.sh' 2> /dev/null)
  if [ -n "$hits" ]; then
    echo "$hits" | sed 's/^/    /'; return 1
  fi
  return 0
}
run "no secrets" no_secrets

echo
if [ ${#FAILED[@]} -eq 0 ]; then
  echo "$NOW" > "$PASSED"
  echo "All checks passed."
  exit 0
fi
echo "Failed checks (${#FAILED[@]}):"
printf '  - %s\n' "${FAILED[@]}"
exit 1
