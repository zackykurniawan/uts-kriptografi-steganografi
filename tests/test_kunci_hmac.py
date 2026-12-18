import copy
import secrets
import unittest
from unittest.mock import patch
from src import kunci_hmac as k


class TestHMAC(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password = secrets.token_urlsafe(32)
        cls.plain = b"data nilai dummy"
        cls.package = k.enkripsi_paket(cls.plain, cls.password)

    def test_roundtrip_and_randomness(self):
        self.assertEqual(k.buka_paket(self.package, self.password), self.plain)
        other = k.enkripsi_paket(self.plain, self.password)
        self.assertNotEqual(other["salt"], self.package["salt"])
        self.assertNotEqual(other["iv"], self.package["iv"])

    def test_metadata_reject(self):
        changes = {"format": "PKG1", "kdf": "bad", "cipher": "bad", "mac": "bad",
                   "konteks": "bad", "kid": "0"*16, "dibuat": "2099-01-01T00:00:00+00:00"}
        for field, value in changes.items():
            with self.subTest(field=field), self.assertRaises(k.IntegritasGagal):
                k.buka_paket({**self.package, field: value}, self.password)

    def test_binary_tampering(self):
        for field in ("salt", "iv", "ciphertext", "tag"):
            raw = bytearray(k._unb64(self.package[field]))
            raw[0] ^= 1
            with self.subTest(field=field), self.assertRaises(k.IntegritasGagal):
                k.buka_paket({**self.package, field: k._b64(raw)}, self.password)

    def test_parameter_validation_before_kdf(self):
        invalids = (0, -1, True, "600000", 600000.9, k.ITERASI_MAX + 1)
        with patch.object(k, "turunkan_kunci", side_effect=AssertionError("KDF tidak boleh dipanggil")):
            for val in invalids:
                with self.subTest(val=val), self.assertRaises(k.IntegritasGagal):
                    k.buka_paket({**self.package, "iterasi": val}, self.password)

    def test_malformed_fields(self):
        invalid = [{**self.package, "extra": "x"}, {**self.package, "salt": "!"}, 
                   {**self.package, "iv": k._b64(bytes(15))}, {**self.package, "tag": k._b64(bytes(8))},
                   {**self.package, "ciphertext": k._b64(b"x")}, {**self.package, "dibuat": "not-date"}]
        missing = copy.deepcopy(self.package)
        del missing["tag"]
        invalid.append(missing)
        with patch.object(k, "turunkan_kunci", side_effect=AssertionError("KDF tidak boleh dipanggil")):
            for pkg in invalid:
                with self.subTest(), self.assertRaises(k.IntegritasGagal):
                    k.buka_paket(pkg, self.password)

    def test_wrong_password_and_rotation(self):
        new_password = secrets.token_urlsafe(32)
        with self.assertRaises(k.IntegritasGagal):
            k.buka_paket(self.package, new_password)
        rotated = k.rotasi_paket(self.package, self.password, new_password)
        self.assertNotEqual(rotated["kid"], self.package["kid"])
        self.assertEqual(k.buka_paket(rotated, new_password), self.plain)
        with self.assertRaises(k.IntegritasGagal):
            k.buka_paket(rotated, self.password)
        with self.assertRaises(ValueError):
            k.rotasi_paket(self.package, self.password, self.password)

    def test_replay_limitation(self):
        # Autentikasi pesan tidak sama dengan anti-replay.
        self.assertEqual(k.buka_paket(self.package, self.password), self.plain)
        self.assertEqual(k.buka_paket(self.package, self.password), self.plain)
