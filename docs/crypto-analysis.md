# SGS resource format and verification

The SGS extension in the examined desktop build describes several containers. The engine bundle is an ordinary ZIP of JavaScript files. The main script bundle is a whole encrypted ZIP. The standalone client configuration is an encrypted GZIP. The two configuration and protocol collections have ordinary ZIP central directories; their individual SGS entries are independently encrypted GZIP streams.

## Known-plaintext observation

The first ten bytes of the main bundle were compared with a plausible deflated ZIP local-file header. XOR gives the following candidate prefix.

```text
main bundle     DC 29 4C B9 9F 9B 14 79 DA 0B
assumed ZIP     50 4B 03 04 0A 00 00 00 08 00
XOR             8C 62 4F BD 95 9B 14 79 D2 0B

client config   93 E9 47 BD 95 9B 14 79 D2 01
XOR result      1F 8B 08 00 00 00 00 00 00 0A
```

The second result is a plausible GZIP header. Subsequent implementation tracing and whole-file checks established that these ten bytes belong to the first 16-byte CFB mask. The full first mask in the examined build was `8C 62 4F BD 95 9B 14 79 D2 0B 39 69 5E C7 42 BC`. A header match alone cannot distinguish feedback modes or validate the remaining bytes.

## Feedback and reset

The script loader reads the main bundle as bytes, invokes the client's `Ofb_Dec` wrapper, unzips the result and decodes the scripts as UTF-8. Configuration and protocol collections take a different path: unzip the outer archive, transform each SGS entry, gunzip it, then parse the JSON or protocol text.

Despite the wrapper name, the underlying routine encrypts the feedback block with AES-128, XORs that result with input bytes and saves the **original ciphertext** in the feedback register. This selects CFB with a 128-bit segment size. For block zero the register contains the IV; for each subsequent block it contains the previous 16 bytes of ciphertext. Only the matching prefix of the mask is used for a short final block.

```text
feedback = IV
mask     = AES128_encrypt(key, feedback)
plain    = cipher XOR mask[0:len(cipher)]
feedback = cipher
```

The examined build initialized the same key and IV for each selected resource or nested encrypted entry. The wrapper padded its work buffer to the next block boundary, including one extra block for aligned input, reset the context after the call and returned only the original length. Decrypting the exact stored length produces the same output. The transform covers the ZIP directory and end record or the GZIP CRC32 and ISIZE trailer. The Python extractor carries feedback across its I/O chunks and restarts it at container boundaries.

## Whole-file evidence

The earlier local verification compared complete decrypted container digests from the independent Python implementation and the original WASM. All **172 ciphertexts** matched: one ZIP script bundle and 171 GZIP streams (one standalone configuration, 153 configuration members and 17 protocol members). Including three plain ZIPs, the five disk inputs contained 175 verified containers and 187 ZIP file members.

All 187 ZIP member CRCs and all 171 GZIP trailers passed. Content checks parsed 154 JSON objects, compiled the 17 extracted scripts for syntax, and resolved all 17 protocol sources together. The main script expanded to 29,828,904 bytes with CRC32 `c2a56604`. The repository's Python extractor was checked against that manifest on the original local inputs; the script compiler, protocol parser and reference WASM served only in the earlier validation.

The public tests use synthetic archives and a synthetic CFB128 vector computed independently with Node's crypto module. Running the extractor and these tests requires only Python. Neither the game credentials nor the original samples are distributed.
