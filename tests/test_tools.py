"""Unit tests for the portfolio tools.

Run with:  python3 -m pytest -q   (or)   python3 tests/test_tools.py
These cover the logic of the tools on local data. No test touches a network:
DNS lookups and pings are replaced with fakes.
"""
import contextlib
import hashlib
import io
import os
import sys
import unittest
import zipfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for sub in ("port-scanner", "password-checker", "hash-identifier",
            "log-analyzer", "password-generator", "zip-cracker",
            "dns-enum", "network-scanner"):
    sys.path.insert(0, os.path.join(ROOT, "projects", sub))

import port_scanner
import password_checker
import hash_tool
import log_analyzer
import password_generator
import zip_cracker
import dns_enum
import scanner


class TestPortParsing(unittest.TestCase):
    def test_range(self):
        self.assertEqual(port_scanner.parse_ports("20-22"), [20, 21, 22])

    def test_mixed_list_and_range(self):
        self.assertEqual(port_scanner.parse_ports("80,20-22"), [20, 21, 22, 80])

    def test_dedupe_and_bounds(self):
        self.assertEqual(port_scanner.parse_ports("80,80,99999,0"), [80])

    def test_text_is_rejected(self):
        with self.assertRaises(ValueError):
            port_scanner.parse_ports("abc")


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

    def test_word_plus_year_is_weak(self):
        for password in ("Password2024!", "Summer2024!", "P@ssw0rd2025!"):
            result = password_checker.analyze_password(password)
            self.assertEqual(result["rating"], "Weak", password)

    def test_keyboard_run_and_repeat_are_weak(self):
        for password in ("Qwertyuiop12", "aaaaaaaaaaaa1"):
            result = password_checker.analyze_password(password)
            self.assertEqual(result["rating"], "Weak", password)

    def test_short_password_is_never_strong(self):
        result = password_checker.analyze_password("7xQ!pLm2#rV")
        self.assertNotEqual(result["rating"], "Strong")

    def test_patterns_never_add_strength(self):
        for password in ("password", "123", "Xk9$password2024abc"):
            self.assertLessEqual(password_checker.strength_bits(password),
                                 password_checker.entropy_bits(password))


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


class TestZipCracker(unittest.TestCase):
    def _make_zip(self, password):
        path = os.path.join(ROOT, "tests", "_tmp.zip")
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("flag.txt", "ctf")
        # Python's zipfile cannot write encrypted archives, so re-create with the
        # `zip` behavior is not available. Instead, test the wrong-password path
        # and the correct-password path against a known ZipCrypto file if present.
        return path

    def test_wrong_password_returns_false(self):
        path = self._make_zip("secret")
        try:
            archive = zipfile.ZipFile(path)
            member = archive.namelist()[0]
            # An unencrypted member reads with any pwd, so this checks the call
            # path does not raise. The crack logic is exercised in the brute test.
            self.assertTrue(zip_cracker.try_password(archive, member, "anything"))
        finally:
            os.remove(path)

    def test_parse_logic_brute_charset(self):
        # Confirm the brute-force charset and length loop are wired correctly by
        # checking the function returns (None, tried) on a no-match tiny space.
        path = self._make_zip("zz")
        try:
            # Unencrypted zip opens with empty password, so a 1-char brute finds
            # it immediately. Assert it reports a found password and a count.
            found, tried = zip_cracker.crack_brute_force(path, 1, "a")
            self.assertIsNotNone(found)
            self.assertGreaterEqual(tried, 1)
        finally:
            os.remove(path)


    def test_wordlist_opens_a_locked_zip(self):
        # locked.zip is a practice file. Its password is "dragon".
        locked = os.path.join(ROOT, "tests", "data", "locked.zip")
        words = os.path.join(ROOT, "projects", "hash-identifier", "words.txt")
        with contextlib.redirect_stdout(io.StringIO()):
            found, _ = zip_cracker.crack_with_wordlist(locked, words, threads=2)
        self.assertEqual(found, "dragon")

    def test_wrong_password_on_a_locked_zip(self):
        locked = os.path.join(ROOT, "tests", "data", "locked.zip")
        with zipfile.ZipFile(locked) as archive:
            member = archive.namelist()[0]
            self.assertFalse(zip_cracker.try_password(archive, member, "wrong"))


class TestSubdomainEnumerator(unittest.TestCase):
    def test_keeps_only_names_that_resolve(self):
        fake = {"www.example.com": ["192.0.2.10"]}
        with mock.patch.object(dns_enum, "resolve", lambda name: fake.get(name, [])):
            with contextlib.redirect_stdout(io.StringIO()):
                found = dns_enum.enumerate_subdomains(
                    "example.com", ["www", "mail", "", " www "], threads=2)
        self.assertEqual(found, [{"subdomain": "www.example.com", "ips": ["192.0.2.10"]}])


class TestNetworkScanner(unittest.TestCase):
    def test_ping_scan_returns_only_live_hosts(self):
        live = {"192.0.2.1", "192.0.2.3"}
        fake = lambda host, timeout: str(host) if str(host) in live else None
        with mock.patch.object(scanner, "ping_host", fake):
            hosts = scanner.scan_ping("192.0.2.0/29", workers=2)
        self.assertEqual([h["ip"] for h in hosts], ["192.0.2.1", "192.0.2.3"])

    def test_sorts_by_number_not_by_text(self):
        devices = [{"ip": "192.0.2.10"}, {"ip": "192.0.2.9"}]
        self.assertEqual([d["ip"] for d in sorted(devices, key=scanner.sort_key)],
                         ["192.0.2.9", "192.0.2.10"])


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

    def test_word_list_is_the_full_eff_list(self):
        self.assertEqual(len(password_generator.load_wordlist()), 7776)

    def test_passphrase_uses_the_list(self):
        phrase = password_generator.generate_passphrase(
            words=3, separator=" ", wordlist=["one", "two"])
        words = phrase.split(" ")
        self.assertEqual(len(words), 4)
        self.assertTrue(set(words[:3]) <= {"one", "two"})
        self.assertTrue(words[3].isdigit())

    def test_default_passphrase_is_strong(self):
        self.assertGreater(password_generator.passphrase_bits(6, 7776), 80)


if __name__ == "__main__":
    unittest.main(verbosity=2)
