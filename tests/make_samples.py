"""Generate the synthetic archives used in the READMEs and tests."""
import argparse
import gzip
import io
import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from unpack_sgs import aes_block, expand_key


# Synthetic example credentials, chosen independently of any client.
KEY = bytes(range(16, 32))
IV = bytes(reversed(KEY))
JSON_DATA = b'{"cards": [1, 2], "origin": "generated"}\n'


def encrypt(data):
    schedule, feedback = expand_key(KEY), IV
    out = bytearray()
    for pos in range(0, len(data), 16):
        block = data[pos:pos + 16]
        feedback = bytes(x ^ y for x, y in zip(block, aes_block(feedback, schedule)))
        out.extend(feedback)
    return bytes(out)


def archive(members, compression=ZIP_DEFLATED):
    output = io.BytesIO()
    with ZipFile(output, "w", compression=compression) as z:
        for name, content in members.items():
            z.writestr(name, content)
    return output.getvalue()


def make_samples(root):
    root.mkdir()
    compressed = gzip.compress(JSON_DATA, mtime=0)
    nested = archive({"units/settings.sgs": encrypt(compressed)})
    (root / "plain.sgs").write_bytes(archive({"info.txt": b"generated\n"}))
    (root / "bundle.sgs").write_bytes(encrypt(nested))
    (root / "wrapped.sgs").write_bytes(gzip.compress(nested, mtime=0))
    (root / "sgs-key.local.json").write_text(json.dumps({"key": KEY.hex(), "iv": IV.hex()}),
                                             encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    make_samples(parser.parse_args().directory)
