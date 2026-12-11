"""Extract and verify local SGS resource archives (Python 3.10+)."""

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import uuid
import zipfile
import zlib
from contextlib import ExitStack
from pathlib import Path
from struct import Struct


BLOCK = Struct(">4I")
SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
)


def double(byte):
    return (byte << 1) ^ (0x11B if byte & 128 else 0)


def aes_tables():
    # A column of MixColumns after SubBytes, rotated for the four row positions.
    first = [int.from_bytes(bytes((double(v), v, v, double(v) ^ v)), "big") for v in SBOX]
    return [first] + [[(w >> n | w << (32 - n)) & 0xFFFFFFFF for w in first]
                      for n in (8, 16, 24)]


def expand_key(key):
    words = list(BLOCK.unpack(key))
    rcon = 1
    for _ in range(10):
        last = words[-1].to_bytes(4, "big")
        word = int.from_bytes((last[1:] + last[:1]).translate(SBOX), "big") ^ (rcon << 24)
        for _ in range(4):
            word ^= words[-4]
            words.append(word)
        rcon = double(rcon)
    return [words[i:i + 4] for i in range(0, 44, 4)]


TABLES = aes_tables()
CHUNK = 1024 * 1024  # a multiple of the CFB128 feedback size


def aes_block(block, round_keys):
    t0, t1, t2, t3 = TABLES
    a, b, c, d = (x ^ k for x, k in zip(BLOCK.unpack(block), round_keys[0]))
    for ka, kb, kc, kd in round_keys[1:-1]:
        a, b, c, d = (
            ka ^ t0[a >> 24] ^ t1[b >> 16 & 255] ^ t2[c >> 8 & 255] ^ t3[d & 255],
            kb ^ t0[b >> 24] ^ t1[c >> 16 & 255] ^ t2[d >> 8 & 255] ^ t3[a & 255],
            kc ^ t0[c >> 24] ^ t1[d >> 16 & 255] ^ t2[a >> 8 & 255] ^ t3[b & 255],
            kd ^ t0[d >> 24] ^ t1[a >> 16 & 255] ^ t2[b >> 8 & 255] ^ t3[c & 255],
        )
    state = BLOCK.pack(a, b, c, d).translate(SBOX)
    shifted = bytes(state[i] for i in (0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11))
    return bytes(x ^ k for x, k in zip(shifted, BLOCK.pack(*round_keys[-1])))


def decrypt(data, round_keys, feedback):
    result = bytearray()
    for start in range(0, len(data), 16):
        ciphertext = data[start:start + 16]
        result.extend(x ^ k for x, k in zip(ciphertext, aes_block(feedback, round_keys)))
        feedback = ciphertext
    return bytes(result)


def container(data):
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if data.startswith(b"\x1f\x8b\x08"):
        return "gzip"
    return None


def identify(data, round_keys, iv):
    kind = container(data)
    if kind:
        return kind, False
    if round_keys is None:
        return None, False
    return container(decrypt(data[:4], round_keys, iv)), True


def safe_member(name):
    parts = name.removesuffix("/").split("/")
    if any(not part or part in (".", "..") or part.endswith((" ", "."))
           or re.search(r'[<>:"\\|?*\x00-\x1f]', part)
           or re.fullmatch(r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³]",
                           part.partition(".")[0].rstrip(), re.I) for part in parts):
        raise ValueError(f"unsafe ZIP member name: {name!r}")
    return Path(*parts)


def write_file(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def payload_extension(stream):
    stream.seek(0)
    prefix = stream.read(8192)
    head = prefix.removeprefix(b"\xef\xbb\xbf").lstrip()
    while not head:
        chunk = stream.read(CHUNK)
        if not chunk:
            break
        head = chunk.lstrip()
    if head.startswith((b"{", b"[")):
        stream.seek(0)
        validate_json(stream)
        return ".json"
    if re.search(rb'(?m)^\s*syntax\s*=\s*["\']proto[23]["\']\s*;', prefix):
        import codecs
        decoder = codecs.getincrementaldecoder("utf-8")()
        stream.seek(0)
        for chunk in iter(lambda: stream.read(CHUNK), b""):
            decoder.decode(chunk)
        decoder.decode(b"", final=True)
        return ".proto"
    return ".bin"


def validate_json(stream):
    def invalid_constant(value):
        raise ValueError(f"invalid JSON constant: {value}")
    json.load(stream, parse_constant=invalid_constant)


def transfer(source, dest=None):
    """Read to EOF for integrity checks; return byte length and digest."""
    size, digest = 0, hashlib.sha256()
    for chunk in iter(lambda: source.read(CHUNK), b""):
        if dest is not None:
            dest.write(chunk)
        size += len(chunk)
        digest.update(chunk)
    return size, digest.hexdigest()


MANIFEST = "sgs-manifest.json"


class Extractor:
    def __init__(self, root, key=None, iv=None):
        self.root = root
        self.records = []
        if (key is None) != (iv is None) or (key is not None and (len(key) != 16 or len(iv) != 16)):
            raise ValueError("supply both a 16-byte AES key and a 16-byte IV")
        self.round_keys = expand_key(key) if key is not None else None
        self.iv = iv

    def extract(self, path, relative):
        try:
            with ExitStack() as stack:
                stream = stack.enter_context(path.open("rb"))
                kind, encrypted = identify(stream.read(4), self.round_keys, self.iv)
                if not kind:
                    raise ValueError("unknown container; encrypted SGS requires the correct --key and --iv or --config")
                stream.seek(0)
                size, digest = transfer(stream)
                record = {"source": relative.as_posix(), "bytes": size, "sha256": digest,
                          "container": kind, "aes_cfb128": encrypted, "container_sha256": digest}
                self.records.append(record)
                stream.seek(0)
                if encrypted:
                    plain = stack.enter_context(tempfile.TemporaryFile(dir=self.root))
                    feedback = self.iv
                    container_hash = hashlib.sha256()
                    for chunk in iter(lambda: stream.read(CHUNK), b""):
                        decoded = decrypt(chunk, self.round_keys, feedback)
                        feedback = chunk[-16:]
                        plain.write(decoded)
                        container_hash.update(decoded)
                    record["container_sha256"] = container_hash.hexdigest()
                    plain.seek(0)
                    stream = plain
                if kind == "zip":
                    self.extract_zip(stream, relative, record)
                else:
                    self.extract_gzip(stream, relative, record)
        except (OSError, ValueError, EOFError, zipfile.BadZipFile, zlib.error) as exc:
            raise ValueError(f"{relative}: {exc}") from exc

    def extract_gzip(self, stream, relative, record):
        with tempfile.TemporaryFile(dir=self.root) as payload:
            with gzip.GzipFile(fileobj=stream, mode="rb") as gz:
                size, digest = transfer(gz, payload)  # checks each member's CRC32 and ISIZE
            payload.seek(0)
            nested, _ = identify(payload.read(4), self.round_keys, self.iv)
            ext = ".inner.sgs" if nested else payload_extension(payload)
            output = relative.with_suffix(ext)
            path = self.root / output
            path.parent.mkdir(parents=True, exist_ok=True)
            payload.seek(0)
            with path.open("xb") as dst:
                shutil.copyfileobj(payload, dst, CHUNK)
        record.update(output=output.as_posix(), output_bytes=size, output_sha256=digest)
        if nested:
            self.extract(path, output)

    def extract_zip(self, stream, relative, record):
        directory = relative.with_name(relative.name + ".unpacked")
        (self.root / directory).mkdir(parents=True, exist_ok=False)
        entries = []
        with zipfile.ZipFile(stream) as archive:
            for entry in archive.infolist():
                member = directory / safe_member(entry.orig_filename)
                if entry.is_dir():
                    (self.root / member).mkdir(parents=True, exist_ok=True)
                    continue
                path = self.root / member
                path.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(entry) as src, path.open("xb") as dst:
                    size, _ = transfer(src, dst)
                entries.append({"name": entry.filename, "bytes": size,
                                "crc32": f"{entry.CRC:08x}"})
                if member.suffix.lower() == ".sgs":
                    self.extract(path, member)
                elif member.suffix.lower() == ".json":
                    with path.open("rb") as src:
                        validate_json(src)
        record.update(output=directory.as_posix(), members=entries)


def run(source, output, key=None, iv=None):
    source, output = source.resolve(), output.resolve()
    if output.exists():
        raise ValueError(f"output already exists: {output}; select a new directory with -o")
    if source.is_dir():
        inputs = []
        for folder, subdirs, files in os.walk(source):
            if MANIFEST in files:
                subdirs.clear()
                continue
            inputs.extend(Path(folder) / name for name in files if name.lower().endswith(".sgs"))
        inputs.sort()
    else:
        inputs = [source] if source.is_file() else []
    if not inputs:
        raise ValueError(f"no input files at {source}")
    output.parent.mkdir(parents=True, exist_ok=True)
    # Inherit the parent's ACL on Windows, including after the final rename.
    stage = output.parent / (".sgs-" + uuid.uuid4().hex)
    stage.mkdir()
    try:
        extractor = Extractor(stage, key, iv)
        for path in inputs:
            relative = path.relative_to(source) if source.is_dir() else Path(path.name)
            extractor.extract(path, relative)
        write_file(stage / MANIFEST, json.dumps(extractor.records, indent=2,
                                                ensure_ascii=False).encode("utf-8"))
        stage.rename(output)
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    print(f"{len(inputs)} input(s), {len(extractor.records)} verified containers -> {output}")


def credentials(args):
    key, iv = args.key, args.iv
    if args.config:
        if key is not None or iv is not None:
            raise ValueError("use either --config or --key and --iv")
        config = json.loads(args.config.read_bytes())
        if not isinstance(config, dict) or set(config) != {"key", "iv"}:
            raise ValueError("config must contain the two fields key and iv")
        key, iv = config["key"], config["iv"]
    elif key is None and iv is None:
        return None, None
    if not all(isinstance(v, str) and re.fullmatch("[0-9a-fA-F]{32}", v) for v in (key, iv)):
        raise ValueError("key and iv must each contain exactly 32 hexadecimal digits")
    return bytes.fromhex(key), bytes.fromhex(iv)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, nargs="?", default=Path("."))
    parser.add_argument("-o", "--output", type=Path, default=Path("dump"))
    parser.add_argument("--key", help="AES-128 key, 32 hex digits")
    parser.add_argument("--iv", help="initial feedback block, 32 hex digits")
    parser.add_argument("--config", type=Path, help="local JSON file with hex key and iv fields")
    args = parser.parse_args()
    try:
        run(args.source, args.output, *credentials(args))
    except (ValueError, OSError, RuntimeError) as error:
        sys.exit(str(error))
