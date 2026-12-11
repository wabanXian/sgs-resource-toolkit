import argparse
import unittest

from unpack_sgs import credentials, decrypt, expand_key
from tests.make_samples import IV, KEY


class CryptoTests(unittest.TestCase):
    def test_independent_generated_vector(self):
        # Recorded from Node crypto.createCipheriv("aes-128-cfb", KEY, IV).
        # The fourth complete block and the three-byte tail exercise feedback.
        ciphertext = bytes.fromhex(
            "c689660116717f0c098e323ca6457281885bc8089e80c5a913afc686db80c8d3"
            "cb3f3f89044971180233073dd48d3a31d6750c67fb87aafd9eb88a3adefda40f2407a9"
        )
        plaintext = bytes((7 * i + 9) % 256 for i in range(67))
        for size in (0, 1, 15, 16, 17, 32, 64, 67):
            with self.subTest(size=size):
                self.assertEqual(decrypt(ciphertext[:size], expand_key(KEY), IV), plaintext[:size])

    def test_reject_invalid_credentials(self):
        for key, iv in [(KEY.hex(), None), (None, IV.hex()), ("x" * 32, IV.hex()),
                        ("00" * 15, IV.hex())]:
            with self.subTest(key=key, iv=iv), self.assertRaises(ValueError):
                credentials(argparse.Namespace(key=key, iv=iv, config=None))
