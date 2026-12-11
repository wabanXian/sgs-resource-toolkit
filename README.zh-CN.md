# SGS 资源解包工具

[English](README.md)

离线读取 SGS 资源包，按字节自动识别 ZIP、GZIP 及带 AES-128-CFB128 外层的容器，可递归解包其中的 SGS 成员。每份密文都使用调用者提供的 key 和 IV 重新开始解密。Python 实现可以独立运行，无需客户端、原版 WASM 或 Wasmtime。

## 快速开始

使用 Python 3.10 或更高版本。工具和测试均只用标准库。在全新检出目录中用同一个 Python 依次运行以下命令，即可生成演示数据并验证单文件及批量解包。

```sh
python -m pip install --no-index -r requirements.txt
python -m unittest discover -s tests -v
python -m tests.make_samples samples
python unpack_sgs.py samples/plain.sgs -o plain-out
python unpack_sgs.py samples/bundle.sgs --config samples/sgs-key.local.json -o bundle-out
python unpack_sgs.py samples --config samples/sgs-key.local.json -o batch-out
```

处理自己的文件时，传入一个本地 JSON 对象，字段名为 `key` 和 `iv`，每个值恰好 32 个十六进制字符。也可以同时传入两个命令行参数。下例使用演示数据的自制参数。

```sh
python unpack_sgs.py samples/bundle.sgs --key 101112131415161718191a1b1c1d1e1f --iv 1f1e1d1c1b1a19181716151413121110 -o hex-out
```

明文包可省略密钥。传入目录时递归查找 `*.sgs`，并跳过带有 `sgs-manifest.json` 的已生成目录。每次运行使用新的输出目录。

## 输出及校验

```text
bundle-out/
  bundle.sgs.unpacked/
    units/
      settings.sgs
      settings.json
  sgs-manifest.json
```

工具保留 ZIP 内的原始成员。若 GZIP 内仍是归档，会保存为 `.inner.sgs` 并继续解包。GZIP 中的 JSON 对象、数组解析成功后输出为 `.json`，ZIP 内以 `.json` 命名的成员也会校验。带 proto2/proto3 声明的 UTF-8 协议文本保存为 `.proto`，其他载荷保存为 `.bin`。

工具读完整个 ZIP 成员以校验 CRC，对每个 GZIP 成员校验 CRC32 和 ISIZE，并在清单中记录路径、大小和摘要。输入文件以只读方式打开，整次成功后才发布输出。解密和归档读写按 1 MiB 分块，解密后的容器及展开的 GZIP 临时占用磁盘空间。JSON 校验仍需容纳单份文档及其解析对象的内存。

此前在一个本地构建上，独立实现与原版 WASM 对 172 份密文产生相同的完整结果；本工具已对照该次验收清单完成真实文件回归。公开测试均用自制数据，覆盖独立的 CFB128 参考向量、嵌套解包、损坏包及 JSON 校验。[格式与验证记录](docs/crypto-analysis.md)

仓库不附带游戏密钥或客户端文件。代码采用 [MIT 许可证](LICENSE)。
