"""Tests for hash_identifier. Run: python3 -m pytest -q  (or unittest)."""

import unittest

from hash_identifier import identify


class TestIdentify(unittest.TestCase):
    def test_md5(self):
        self.assertIn("MD5", identify("5d41402abc4b2a76b9719d911017c592"))

    def test_sha1(self):
        self.assertIn("SHA-1", identify("a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"))

    def test_sha256(self):
        h = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        self.assertIn("SHA-256", identify(h))

    def test_sha512(self):
        self.assertIn("SHA-512", identify("a" * 128))

    def test_bcrypt(self):
        h = "$2b$12$abcdefghijklmnopqrstuuVzvXJqJqJqJqJqJqJqJqJqJqJqJq"
        self.assertEqual(identify(h), ["bcrypt"])

    def test_argon2(self):
        self.assertEqual(identify("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ"),
                         ["Argon2"])

    def test_unknown(self):
        self.assertEqual(identify("not a hash!!"), [])
        self.assertEqual(identify(""), [])


if __name__ == "__main__":
    unittest.main()
