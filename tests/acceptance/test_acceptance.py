"""Acceptance tests: run the tools from the outside, as a user would.

These call each script as a subprocess on local data and check what a user
sees. They are protected by a deny rule, so Claude cannot edit them to make a
change pass. No test here touches a network.

Run with:  python3 -m unittest discover -s tests/acceptance -t .
"""
import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PROJECTS = os.path.join(ROOT, "projects")


def tool(*parts):
    return os.path.join(PROJECTS, *parts)


def run(*args, timeout=30):
    return subprocess.run(
        [sys.executable, *args],
        capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
    )


class LogAnalyzer(unittest.TestCase):
    SCRIPT = tool("log-analyzer", "log_analyzer.py")
    SAMPLE = tool("log-analyzer", "sample_auth.log")

    def test_flags_the_brute_force_ip_in_the_sample(self):
        result = run(self.SCRIPT, self.SAMPLE)
        self.assertEqual(result.returncode, 0, result.stderr)
        suspects = result.stdout.split("Brute-force suspects", 1)[1]
        self.assertIn("203.0.113.9", suspects)

    def test_json_report_matches_the_log(self):
        with open(self.SAMPLE, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        expected_failed = sum("Failed password for" in line for line in lines)
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "report.json")
            result = run(self.SCRIPT, self.SAMPLE, "--json", out)
            self.assertEqual(result.returncode, 0, result.stderr)
            with open(out, encoding="utf-8") as handle:
                report = json.load(handle)
        self.assertEqual(report["total_failed"], expected_failed)
        self.assertEqual(sum(report["failed_by_ip"].values()), expected_failed)
        self.assertIn("203.0.113.9", [ip for ip, _ in report["bruteforce_suspects"]])

    def test_missing_file_fails_cleanly(self):
        result = run(self.SCRIPT, os.path.join(ROOT, "no-such-file.log"))
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("Traceback", result.stderr)


class HashTool(unittest.TestCase):
    SCRIPT = tool("hash-identifier", "hash_tool.py")
    WORDS = tool("hash-identifier", "words.txt")

    def _first_word(self):
        with open(self.WORDS, encoding="utf-8") as handle:
            return next(line.strip() for line in handle if line.strip())

    def test_cracks_a_hash_of_a_word_in_the_list(self):
        word = self._first_word()
        digest = hashlib.md5(word.encode()).hexdigest()
        result = run(self.SCRIPT, "-c", digest, "-w", self.WORDS)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"Found: {word}", result.stdout)

    def test_does_not_claim_a_crack_for_an_unknown_hash(self):
        digest = hashlib.md5(b"not-in-any-list-7f3a9c").hexdigest()
        result = run(self.SCRIPT, "-c", digest, "-w", self.WORDS)
        self.assertNotIn("Found:", result.stdout)

    def test_identifies_sha256_length(self):
        digest = hashlib.sha256(b"x").hexdigest()
        result = run(self.SCRIPT, "-i", digest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("SHA-256", result.stdout.upper().replace("SHA256", "SHA-256"))

    def test_crack_without_wordlist_fails(self):
        result = run(self.SCRIPT, "-c", "5f4dcc3b5aa765d61d8327deb882cf99")
        self.assertNotEqual(result.returncode, 0)


class PortParsingProperties(unittest.TestCase):
    """Property test: random specs never produce an invalid or unsorted list."""

    def test_random_specs(self):
        sys.path.insert(0, tool("port-scanner"))
        import port_scanner

        rng = random.Random(1408)
        for _ in range(500):
            parts = []
            for _ in range(rng.randint(1, 5)):
                a, b = rng.randint(-5, 70000), rng.randint(-5, 70000)
                parts.append(f"{a}" if rng.random() < 0.5 else f"{min(a, b)}-{max(a, b)}")
            spec = ",".join(parts)
            try:
                ports = port_scanner.parse_ports(spec)
            except (ValueError, SystemExit):
                continue
            self.assertEqual(ports, sorted(set(ports)), spec)
            self.assertTrue(all(1 <= p <= 65535 for p in ports), spec)


if __name__ == "__main__":
    unittest.main()
