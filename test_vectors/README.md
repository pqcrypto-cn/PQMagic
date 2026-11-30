# KAT

按算法找目录，按文件名选哈希和参数。例如 ML-KEM-768：

```text
ml-kem/
├── sm3-768.txt
└── fips202-768.txt
```

| 位置 | 对应内容 |
| --- | --- |
| `<算法>/sm3-<参数>.txt` | SM3 版本 |
| `<算法>/fips202-<参数>.txt` | SHA3 / SHAKE 版本 |
| `slh-dsa/{keygen,siggen,sigver}.txt.gz` | SLH-DSA 密钥生成、签名、验签；每个文件包含 SHA2 / SHAKE simple 全部 12 个参数 |
| `sphincs-a/<参数>.rsp.gz` | 如 `shake-128f-simple.rsp.gz`，覆盖 SHA2 / SHAKE simple 全部 12 个参数 |
| `ngcc/<算法>/` | NGCC 算法的当前 KAT，保留原文件名；修订项见下文，参数对应 `--list` |

前两行适用于 `ml-kem`、`kyber`、`aigis-enc`、`ml-dsa`、`dilithium`、`aigis-sig`。程序按构建选项自动读取 SM3 或 FIPS202 文件。NGCC 包含 `aigis-enc-plus`、`aigis-sig-plus`、`nev`、`nev-ake`、`resolved-alpha`、`qimen-pike`，使用各自提交的哈希配置。

```sh
./build-cli/pqmagic_test --list
./build-cli/pqmagic_test --alg ml-kem --param 768 --kind kat
./build-cli/pqmagic_test --kind kat
```

不加 `--kind` 时运行全部检查。安装后自动读取 `share/pqmagic/test_vectors/`，也可用 `--vectors DIR` 指定本目录的位置。

`.gz` 为无损压缩，所有文件统一由根 `SHA256SUMS` 校验。原始来源：

- SM3 / FIPS202：`PQMagic-adv/test_vec_file/`；原文件名为 `<算法>_<参数>_test_vectors.txt`（算法名用下划线）。
- NGCC：`append/` 内各算法提交的 `Test_Vectors`。Aigis+、NEV、NEV-AKE 的 ICCS 向量使用 SM3；`manifest.tsv` 供测试程序查找原文件。
- SLH-DSA：OpenSSL 3.5.9 收录的 NIST ACVP FIPS 205 v53；原文件名为 `evppkey_slh_dsa_{keygen,siggen,sigver}.txt`，许可证见 `slh-dsa/LICENSE.txt`。
- SPHINCS-A：[NIST SPHINCS-ALPHA 提交包](https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-1/submission-pkg/SPHINCS-ALPHA-submission.zip) 的 `KAT/sphincs-a-<哈希>-<参数>/PQCsignKAT_*.rsp`。

SLH-DSA 的外部 ACVP 用例直接把原消息、context 传给公开接口，内部用例使用 `_internal`；测试侧不再代替公开接口添加前缀。SPHINCS-A 原提交没有 context 封装，其原始 KAT 使用 `_internal` 核对，新增封装由 context 测试验证。

SLH-DSA、SPHINCS-A 的 SM3 / robust 变体尚未找到原始 KAT，其核心回归数据放在 [tests/regression/](../tests/regression/README.md)。全部 56 个变体都有公开 context 接口检查，显示在 `SECURITY` 列。

## NGCC 向量修订

下列文件是 PQMagic 修复后的预期输出，不是原提交的官方向量。未列出的文件仍保持原始内容；全部原始文件保留在提交 `6e92df4` 的 Git 历史中。

| 文件 | 修复与变化原因 |
| --- | --- |
| `ngcc/aigis-sig-plus/KAT_SIG_Aigis-sig{1,2,3}.txt` | `sign-01-5`：I/II 挑战逐位使用独立正负符号，单独改变签名及实际长度。`sign-01-7`：三组 ICCS 扩展改为固定 SM3-counter XOF，改变公私钥、签名及实际长度。保留原种子、消息及公私钥长度；原摘要长度不变。 |
| `ngcc/aigis-enc-plus/KAT_KEM_Aigis-enc{1,2,3}.txt` | `kem-01-3`：ICCS 矩阵扩展从外部 DRNG 改为固定 SM3-counter XOF，公私钥、密文及共享密钥改变；种子和长度不变，SHAKE 生产路径不变。 |
