import unittest
from src import vigenere as v
from src.siapkan_data import buat_korpus


class TestVigenere(unittest.TestCase):
    def test_known_vector(self):
        self.assertEqual(v.enkripsi("ATTACKATDAWN", "LEMON"), "LXFOPVEFRNHR")
        self.assertEqual(v.dekripsi("LXFOPVEFRNHR", "LEMON"), "ATTACKATDAWN")

    def test_unicode_round_trip_and_frequency(self):
        teks = "Halo café — Nilai 85!"
        encrypted = v.enkripsi(teks, "KAMPUS")
        self.assertIn("é", encrypted)
        self.assertEqual(v.dekripsi(encrypted, "KAMPUS"), teks)
        self.assertAlmostEqual(sum(v.frekuensi(teks).values()), 100)

    def test_invalid_key(self):
        with self.assertRaises(ValueError):
            v.enkripsi("Data", "123")

    def test_ciphertext_only_recovery(self):
        plaintext = buat_korpus()
        cipher = v.enkripsi(plaintext, v.KUNCI_ASLI)
        p, _ = v.pilih_panjang_kunci(v.tebak_panjang_kunci(cipher))
        recovered = v.sederhanakan_kunci(v.pecahkan_kunci(cipher, p)[0])
        self.assertEqual(recovered.upper(), v.KUNCI_ASLI)
        self.assertEqual(v.dekripsi(cipher, recovered), plaintext)

    def test_known_plaintext(self):
        plaintext = buat_korpus()
        ciphertext = v.enkripsi(plaintext, "KAMPUS")
        self.assertEqual(v.serangan_known_plaintext(plaintext, ciphertext).upper(), "KAMPUS")
