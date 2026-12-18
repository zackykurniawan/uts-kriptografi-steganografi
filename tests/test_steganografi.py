import hashlib
import unittest
import numpy as np
from src import steganografi as s


class TestSteganografi(unittest.TestCase):
    def setUp(self):
        self.img = np.random.default_rng(1).integers(0, 256, (32, 32, 3), dtype=np.uint8)

    def test_round_trip_and_mse(self):
        payload = b"Nilai dummy 85"
        stego = s.sisipkan(self.img, payload)
        self.assertEqual(s.ekstrak(stego)["pesan"], payload)
        self.assertLessEqual(np.abs(stego.astype(int) - self.img.astype(int)).max(), 1)
        mse, psnr = s.mse_psnr(self.img, stego)
        self.assertGreater(mse, 0)
        self.assertGreater(psnr, 40)
        self.assertEqual(s.ber(s.ekstrak_paksa(stego, len(s.buat_paket(payload))), s.buat_paket(payload)), 0)

    def test_capacity_and_tiny_image(self):
        payload = bytes(s.kapasitas_byte(self.img))
        self.assertEqual(s.ekstrak(s.sisipkan(self.img, payload))["pesan"], payload)
        with self.assertRaises(ValueError):
            s.sisipkan(self.img, payload + b"x")
        self.assertIsNone(s.ekstrak(np.zeros((1, 1, 3), dtype=np.uint8))["pesan"])

    def test_tampering(self):
        stego = s.sisipkan(self.img, b"data dummy")
        stego.reshape(-1)[s.HEADER * 8] ^= 1
        self.assertFalse(s.ekstrak(stego)["sha_ok"])

    def test_forged_truncated_length(self):
        payload = bytes(s.kapasitas_byte(self.img))
        # Header menyatakan payload lebih panjang dari kapasitas; hash mencakup payload terpotong.
        header = s.MAGIC + (len(payload) + 1).to_bytes(4, "big") + hashlib.sha256(payload).digest()
        bad = self.img.copy()
        bits = s.byte_ke_bit(header + payload)
        bad.reshape(-1)[:len(bits)] = (bad.reshape(-1)[:len(bits)] & 254) | bits
        self.assertIsNone(s.ekstrak(bad)["pesan"])

    def test_ber_not_measurable(self):
        self.assertIsNone(s.ber(b"", b"x"))
        self.assertIsNone(s.ber(b"a", b"ab"))
        self.assertEqual(s.ber(b"\x00", b"\xff"), 1.0)
        self.assertEqual(s.ber(b"\x01", b"\x00"), 0.125)

    def test_chi_square_score_bounds(self):
        self.assertTrue(0 <= s.chi_square_p(self.img[..., 0]) <= 1)
