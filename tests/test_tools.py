"""Unit tests for the portfolio tools.

Run with:  python3 -m pytest -q   (or)   python3 tests/test_tools.py
These cover the pure logic: port parsing, password analysis, and entropy.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "projects", "port-scanner"))
sys.path.insert(0, os.path.join(ROOT, "projects", "password-checker"))

import port_scanner
import password_checker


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


if __name__ == "__main__":
    unittest.main(verbosity=2)
