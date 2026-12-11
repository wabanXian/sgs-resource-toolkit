# SGS Resource Toolkit

[简体中文](README.zh-CN.md)

An offline Python extractor for SGS resource archives. It recognizes ZIP and GZIP from their bytes, optionally removes an AES-128-CFB128 wrapper, and recursively unpacks SGS members. Each encrypted container starts with the key and IV you supply. The tool runs independently of the game, WebAssembly and Wasmtime.

## Quick start

Python 3.10 or later is required. The requirements file documents the standard-library-only environment. From a fresh checkout, run the following commands with the same Python interpreter. They generate a small synthetic dataset and exercise plain, encrypted and batch extraction.

```sh
python -m pip install --no-index -r requirements.txt
python -m unittest discover -s tests -v
python -m tests.make_samples samples
python unpack_sgs.py samples/plain.sgs -o plain-out
python unpack_sgs.py samples/bundle.sgs --config samples/sgs-key.local.json -o bundle-out
python unpack_sgs.py samples --config samples/sgs-key.local.json -o batch-out
```

For your own files, pass a local JSON object with the fields `key` and `iv`, each containing exactly 32 hexadecimal digits, or pass both as command-line arguments. This example uses only the generated sample's credentials.

```sh
python unpack_sgs.py samples/bundle.sgs --key 101112131415161718191a1b1c1d1e1f --iv 1f1e1d1c1b1a19181716151413121110 -o hex-out
```

Plain containers can be opened without credentials. A directory input selects `*.sgs` recursively. Use a new output path for each run. Previously generated output trees containing `sgs-manifest.json` are skipped during discovery.

## Output and verification

```text
bundle-out/
  bundle.sgs.unpacked/
    units/
      settings.sgs
      settings.json
  sgs-manifest.json
```

Raw ZIP members are preserved. A GZIP payload containing another archive is saved as `.inner.sgs` and processed again. GZIP JSON objects and arrays are parsed before receiving a `.json` suffix. Named ZIP `.json` members are also validated. UTF-8 protocol source with a proto2/proto3 declaration is saved as `.proto`; other payloads are saved as `.bin`.

Every extracted ZIP file member is read to EOF for CRC validation. GZIP checks CRC32 and ISIZE for each member. The manifest records paths, sizes and hashes. Results are published only after the run succeeds; inputs are opened read-only. Archive data is processed in 1 MiB chunks with temporary disk space for decrypted archives and expanded GZIP data. Python's JSON parser still needs memory proportional to the individual JSON document.

An independent comparison on a local client build matched all 172 decrypted containers against the original WASM. This extractor was regression-tested against the resulting manifest. Public tests generate their own data and cover a separate CFB128 reference vector, recursion, corrupt archives and JSON validation. [Format and verification notes](docs/crypto-analysis.md)

The repository contains no game keys or client files. Code is available under the [MIT license](LICENSE).
