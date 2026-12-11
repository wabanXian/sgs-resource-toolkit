import contextlib
import gzip
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZIP_STORED

import unpack_sgs as sgs
from tests.make_samples import IV, KEY, JSON_DATA, archive, encrypt, make_samples


class UnpackTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.output = self.root / "out"

    def extract(self, path, *credentials):
        with contextlib.redirect_stdout(io.StringIO()):
            sgs.run(path, self.output, *credentials)

    def test_plain_zip_without_credentials(self):
        path = self.root / "plain.sgs"
        original = archive({"doc.json": JSON_DATA})
        path.write_bytes(original)
        self.extract(path)
        self.assertEqual((self.output / "plain.sgs.unpacked/doc.json").read_bytes(), JSON_DATA)
        self.assertEqual(original, path.read_bytes())
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.extract(path)

    def test_batch_nested_encryption_and_chunk_boundary(self):
        samples = self.root / "samples"
        make_samples(samples)
        with patch.object(sgs, "CHUNK", 32):
            self.extract(samples, KEY, IV)
        for parent in ["bundle.sgs.unpacked", "wrapped.inner.sgs.unpacked"]:
            self.assertEqual((self.output / parent / "units/settings.json").read_bytes(), JSON_DATA)
            self.assertTrue((self.output / parent / "units/settings.sgs").is_file())
        records = json.loads((self.output / sgs.MANIFEST).read_bytes())
        self.assertEqual(len(records), 6)
        self.assertEqual(sum(r["aes_cfb128"] for r in records), 3)

    def test_wrong_key_and_no_key(self):
        path = self.root / "sealed.sgs"
        path.write_bytes(encrypt(gzip.compress(JSON_DATA)))
        for args in [(), (bytes(16), IV)]:
            with self.assertRaisesRegex(ValueError, "unknown container"):
                self.extract(path, *args)
            self.assertFalse(self.output.exists())

    def test_gzip_crc_and_size(self):
        for index in (-8, -4):
            content = bytearray(gzip.compress(JSON_DATA))
            content[index] ^= 128
            path = self.root / "bad.sgs"
            path.write_bytes(content)
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.extract(path)
            self.assertFalse(self.output.exists())

    def test_zip_crc_traversal_and_json(self):
        clean = archive({"later.txt": b"unique payload"}, ZIP_STORED)
        damaged = clean.replace(b"unique payload", b"broken payload")
        for data in [damaged, archive({"../outside": b"x"}), archive({"bad.json": b"{"}),
                     gzip.compress(b'{"broken":NaN}')]:
            path = self.root / "bad.sgs"
            path.write_bytes(data)
            with self.assertRaises(ValueError):
                self.extract(path)
            self.assertFalse(self.output.exists())
        self.assertFalse((self.root / "outside").exists())

    def test_multimember_gzip_and_large_binary(self):
        path = self.root / "large.sgs"
        data = bytes(range(256)) * 8192
        path.write_bytes(gzip.compress(data) + gzip.compress(data))
        self.extract(path)
        self.assertEqual((self.output / "large.bin").read_bytes(), data + data)
