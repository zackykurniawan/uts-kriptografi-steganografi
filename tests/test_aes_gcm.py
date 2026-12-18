import secrets
import unittest
from cryptography.exceptions import InvalidTag
from src import aes_gcm as a


class TestAESGCM(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.nonce = secrets.token_bytes(12)
        self.plain = b"nilai dummy: 85"
        self.ct = a.enkripsi(self.plain, self.key, self.nonce, a.AAD)

    def test_round_trip(self):
        self.assertEqual(a.dekripsi(self.ct, self.key, self.nonce, a.AAD), self.plain)
        self.assertEqual(len(self.ct), len(self.plain) + 16)

    def test_wrong_key_nonce_aad(self):
        for key, nonce, aad in [(secrets.token_bytes(32), self.nonce, a.AAD),
                                (self.key, secrets.token_bytes(12), a.AAD),
                                (self.key, self.nonce, b"context lain")]:
            with self.subTest(), self.assertRaises(InvalidTag):
                a.dekripsi(self.ct, key, nonce, aad)

    def test_tampered_ciphertext_tag_truncation(self):
        tampered = bytes([self.ct[0] ^ 1]) + self.ct[1:]
        bad_tag = self.ct[:-1] + bytes([self.ct[-1] ^ 1])
        for bad in (tampered, bad_tag, self.ct[:-1]):
            with self.subTest(), self.assertRaises(InvalidTag):
                a.dekripsi(bad, self.key, self.nonce, a.AAD)

    def test_file_parser(self):
        self.assertEqual(a.buka_berkas(a.bungkus_berkas(self.nonce, self.ct)), (self.nonce, self.ct))
        for raw in (b"", b"AESG", b"BAD!" + bytes(40), b"AESG\x02\x0c" + bytes(40),
                    b"AESG\x01\x01" + bytes(40), b"AESG\x01\x0c" + bytes(27)):
            with self.subTest(raw=raw[:6]), self.assertRaises(ValueError):
                a.buka_berkas(raw)

    def test_nonce_reuse_dummy_only(self):
        # Kunci khusus test yang tidak dipakai untuk data normal.
        key, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
        p1, p2 = b"nilai 85", b"nilai 95"
        c1, c2 = [a.enkripsi(p, key, nonce, b"demo")[:-16] for p in (p1, p2)]
        self.assertEqual(a.xor(c1, c2), a.xor(p1, p2))
