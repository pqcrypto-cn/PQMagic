# PQMagic

## 1.0.0 release preparation

[Release notes](CHANGELOG.md) · [API guide](docs/API.md) ·
[Test report](reports/1.0.0/README.md) · [Third-party notices](NOTICE) ·
[Release process](docs/RELEASE_PROCESS.md)

Release preparation is in progress; no 1.0.0 tag has been published.

[PQMagic](https://pqcrypto.dev/)（Post-Quantum Magic）是**国内首个**支持 [FIPS 203 204 205 标准](https://csrc.nist.gov/news/2024/postquantum-cryptography-fips-approved) 的**高性能安全后量子密码算法库**，并支持性能更高效的**国产自研** PQC 算法 **Aigis-Enc、Aigis-Sig**（[PKC 2020]((https://eprint.iacr.org/2019/510))）和 **SPHINCS-Alpha**（[CRYPTO 2023](https://eprint.iacr.org/2022/059)）。同时 PQMagic 对所有算法的底层哈希函数进行国密改造，更好地满足国内标准需求，同时也与国际标准无缝衔接，做到了完全自主可控。该项目由郁昱教授团队（[上海交通大学](https://crypto.sjtu.edu.cn/lab/)
、[上海期智研究院](https://sqz.ac.cn/password-48)
）和李卷孺研究员团队（[华东师范大学](https://faculty.ecnu.edu.cn/_s54/ljr2/main.psp)）共同开发维护，旨在提供自主、可控、安全、高性能的 PQC 算法，以及为后量子密码迁移工作提供解决方案。

[PQMagic](https://pqcrypto.dev/) (Post-Quantum Magic) is the first **high-performance post-quantum cryptographic algorithm library** that supports both the [FIPS 203 204 205](https://csrc.nist.gov/news/2024/postquantum-cryptography-fips-approved) standards in China, and it supports the higher performance PQC algorithms designed by us: **Aigis-Enc、Aigis-Sig** ([PKC 2020]((https://eprint.iacr.org/2019/510))) and **SPHINCS-Alpha** ([CRYPTO 2023](https://eprint.iacr.org/2022/059)). PQMagic has implemented cryptographic modifications to the **Hash Function Components** of all algorithms, better aligning with Chinese standards while seamlessly integrating with international standards.

This project was jointly developed and maintained by Professor Yu Yu's team ([Shanghai Jiao Tong University](https://crypto.sjtu.edu.cn/lab/), [Shanghai Qi Zhi Institute]((https://sqz.ac.cn/password-48))) and Researcher Li Juanru's team ([East China Normal University](https://faculty.ecnu.edu.cn/_s54/ljr2/main.psp)). It aims to provide secure and **high-performance** PQC algorithms, offers solutions for post-quantum cryptography migration in various scenarios.

## 构建与运行 / Build and run

```sh
cmake -S . -B build-cli -DUSE_SHAKE=ON
cmake --build build-cli -j
./build-cli/pqmagic_test
./build-cli/pqmagic_bench --alg ml-kem
```

可执行程序仅 `pqmagic_test`、`pqmagic_bench`；测试分为正确性和 KAT，默认全部运行。使用 `--alg` 选择算法、`--param` 选择参数集。两个程序的 `--list` 都会列出已编入的算法及其完整参数名称，长列表自动换行。

Bench 默认对每个参数的每项操作计时 3 秒，显示实际测量次数、平均耗时、吞吐量和 `cycles/op`；使用 `--duration` 调整秒数（支持小数），或用 `--iterations` 指定固定次数。每项先预热一次，不计入结果。Cycles 来源显示在首行：x86（含 Intel Mac）直接读取 TSC，Apple Silicon 使用系统 PMU 统计；计数器不可用时显示 `N/A`。

```sh
./build-cli/pqmagic_test --list
./build-cli/pqmagic_test --alg ml-kem --list
./build-cli/pqmagic_test --alg ml-kem --param 768
./build-cli/pqmagic_bench --alg ml-kem --param 768 --duration 5
```

默认构建的 `--list` 输出节选：

```text
ALGORITHM         PARAMETERS
ml-dsa            44, 65, 87
ml-kem            512, 768, 1024
```

依赖与更多用法见 [中文文档](README_CN.md#使用cmake) / [English](README_EN.md#use-cmake)。

KAT 按算法放在 `test_vectors/`，例如 `ml-kem/sm3-768.txt`、`ml-kem/fips202-768.txt`。PQMagic 自生成 KAT 使用 `pqmagic-<参数>.txt` 命名，文件内注明生成版本；NGCC 当前向量放在 `test_vectors/ngcc/`。文件名、来源与修订原因见 [KAT 说明](test_vectors/README.md)。

库、`pqmagic_test` 和 `pqmagic_bench` 均使用 C11 编译。SLH-DSA 与 SPHINCS-Alpha 的公开签名接口自动处理 `0x00 || context长度 || context || 消息`；原有函数使用空 context，新增 `_ctx` 函数支持最多 255 字节的 context。Alpha 的这层封装是 PQMagic 扩展。密钥格式不变，旧的原始消息签名需使用显式 `_internal` 接口验证。用法见[中文文档](README_CN.md#签名上下文接口)。

## 性能（Performance）

PQMagic 性能领先于当前最优开源实现 liboqs，**提高2倍**左右。

PQMagic outperforms the current leading open-source implementation, liboqs, with approximately a **2x improvement** in performance.

### 测试平台（Platform）
  
  | Platform | CPU               | OS        |
  |:--------:|:-----------------:|:---------:|
  | X86      | AMD Ryzen 5 9600x  | Debian 12 |

### ML-DSA-87

  ![ML-DSA-87](figure/PQMagic-performance-ml-dsa-87.png)
  
### ML-KEM-1024

  ![ML-KEM-1024](figure/PQMagic-performance-ml-kem-1024.png)

PQMagic-std 和 PQMagic-adv 版本的其余详细测试数据请见官网 https://pqcrypto.dev/benchmarkings/pqmagic/

Please refer to our website (https://pqcrypto.dev/benchmarking/) to see more details about performance of PQMagic-std and PQMagic-adv.

## 文档介绍（Doc）

[官网 (Our website)](https://pqcrypto.dev/)

[中文文档](./README_CN.md)

[English doc](./README_EN.md)

> 备用网址：https://pqcrypto.cn/
