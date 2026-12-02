"""Unit tests for the portfolio tools.

Run with:  python3 -m pytest -q   (or)   python3 tests/test_tools.py
These cover the pure logic of the tools, not the network-facing parts.
"""
import hashlib
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for sub in ("port-scanner", "password-checker", "hash-identifier",
            "log-analyzer", "password-generator"):
    sys.path.insert(0, os.path.join(ROOT, "projects", sub))

import port_scanner
import password_checker
import hash_tool
import log_analyzer
import password_generator


class TestPortParsing(unittest.TestCase):
    def test_range(self):
        self.assertEqual(port_scanner.parse_ports("20-22"), [20, 21, 22])

    def test_mixed_list_and_range(self):
        self.assertEqual(port_scanner.parse_ports("80,20-22"), [20, 21, 22, 80])

    def test_dedupe_and_bounds(self):
        self.assertEqual(port_scanner.parse_ports("80,80,99999,0"), [80])


class TestPasswordChecker(unittest.TestCase):
    def test_common_password_is_weak(self):
        self.assertEqual(password_checker.analyze_password("password")["rating"], "Weak")

    def test_strong_password(self):
        result = password_checker.analyze_password("7xQ!pLm2#rVz9Kd")
        self.assertEqual(result["rating"], "Strong")

    def test_entropy_increases_with_length(self):
        short = password_checker.entropy_bits("Ab1!")
        longer = password_checker.entropy_bits("Ab1!Ab1!Ab1!")
        self.assertGreater(longer, short)

    def test_sequence_detection(self):
        self.assertTrue(password_checker.has_sequence("abc"))
        self.assertFalse(password_checker.has_sequence("acb"))


class TestHashTool(unittest.TestCase):
    def test_identify_md5(self):
        self.assertIn("MD5", hash_tool.identify("5f4dcc3b5aa765d61d8327deb882cf99"))

    def test_identify_sha256(self):
        digest = hashlib.sha256(b"x").hexdigest()
        self.assertIn("SHA-256", hash_tool.identify(digest))

    def test_identify_rejects_nonhex(self):
        self.assertEqual(hash_tool.identify("not-a-hash"), [])

    def test_crack_finds_word(self):
        # Write a tiny wordlist, then crack the md5 of one entry.
        path = os.path.join(ROOT, "tests", "_tmp_words.txt")
        with open(path, "w") as handle:
            handle.write("alpha\nbravo\nsecret\n")
        try:
            target = hashlib.md5(b"secret").hexdigest()
            word, _ = hash_tool.crack(target, path, "md5")
            self.assertEqual(word, "secret")
        finally:
            os.remove(path)


class TestLogAnalyzer(unittest.TestCase):
    def test_counts_failed_and_accepted(self):
        lines = [
            "Failed password for root from 203.0.113.9 port 1 ssh2",
            "Failed password for root from 203.0.113.9 port 2 ssh2",
            "Accepted password for orlando from 192.168.1.5 port 3 ssh2",
        ]
        summary = log_analyzer.analyze(lines)
        self.assertEqual(summary["total_failed"], 2)
        self.assertEqual(summary["total_accepted"], 1)
        self.assertEqual(summary["failed_by_ip"]["203.0.113.9"], 2)

    def test_bruteforce_threshold(self):
        counts = log_analyzer.Counter({"1.1.1.1": 6, "2.2.2.2": 2})
        suspects = log_analyzer.find_bruteforce(counts, threshold=5)
        self.assertEqual(suspects, [("1.1.1.1", 6)])


class TestPasswordGenerator(unittest.TestCase):
    def test_length(self):
        self.assertEqual(len(password_generator.generate_password(20)), 20)

    def test_meets_policy(self):
        pw = password_generator.generate_password(16)
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))

    def test_avoid_ambiguous(self):
        pool = password_generator.build_charset(avoid_ambiguous=True)
        self.assertNotIn("0", pool)
        self.assertNotIn("O", pool)


if __name__ == "__main__":
    unittest.main(verbosity=2)
