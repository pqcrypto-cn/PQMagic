# PQMagic

简体中文 | [English](docs/README_EN.md)

**当前版本：v1.1.0** · [发布说明](CHANGELOG.md) · [API 指南](docs/API.md) · [测试报告](reports/1.1.0/README.md) · [第三方声明](NOTICE) · [发布流程](docs/RELEASE_PROCESS.md)

[PQMagic](https://pqcrypto.dev/)（Post-Quantum Magic）是**国内首个**支持 [FIPS 203 204 205 标准](https://csrc.nist.gov/news/2024/postquantum-cryptography-fips-approved) 的**高性能安全后量子密码算法库**，并支持性能更高效的**国产自研** PQC 算法 **Aigis-Enc、Aigis-Sig**（[PKC 2020](https://eprint.iacr.org/2019/510)）和 **SPHINCS-Alpha**（[CRYPTO 2023](https://eprint.iacr.org/2022/059)），同时提供 **Aigis-Enc+、Aigis-Sig+、NEV、NEV-AKE、QIMEN-PIKE、ReSolveD-alpha** 等算法的参考实现。PQMagic 对基础算法的底层哈希函数进行了国密改造，既满足国内标准需求，又与国际标准无缝衔接，做到了完全自主可控。该项目由郁昱教授团队（[上海交通大学](https://crypto.sjtu.edu.cn/)、[上海期智研究院](https://www.sqz.ac.cn/)）和李卷孺研究员团队（[华东师范大学](https://faculty.ecnu.edu.cn/_s54/ljr2/main.psp)）共同开发和维护，旨在提供自主、可控、安全、高性能的 PQC 算法，以及为后量子密码迁移工作提供解决方案。

## PQMagic 版本

| 版本 | PQMagic-std | PQMagic-adv |
| :--: | :---------: | :---------: |
| ML-KEM (FIPS 203) | ✅ | ✅ |
| Kyber | ✅ | ✅ |
| Aigis-enc | ✅ | ✅ |
| Aigis-Enc+（Reference） | ✅ | — |
| NEV（Reference） | ✅ | — |
| QIMEN-PIKE（Reference） | ✅ | — |
| NEV-AKE（Reference，密钥交换） | ✅ | — |
| ML-DSA (FIPS 204) | ✅ | ✅ |
| SLH-DSA (FIPS 205) | ✅ | ✅ |
| Dilithium | ✅ | ✅ |
| Aigis-sig | ✅ | ✅ |
| Aigis-Sig+（Reference） | ✅ | — |
| ReSolveD-alpha（Reference） | ✅ | — |
| SPHINCS-Alpha | ✅ | ✅ |
| 特性 | 跨平台/架构 高度兼容 | 针对x64（海光）、ARM（飞腾）等定制高性能优化版本 |
| 源码 | 开源于 [PQMagic 开源社区](https://gitee.com/pqc-open-source-community/pqmagic) 及 [GitHub](https://github.com/pqcrypto-cn/PQMagic) | 请[联系我们](#联系我们)获取进阶版支持 |

- 全部算法均支持国密 SM3 哈希模式（符合国密标准）与 SHAKE / SHA3 哈希模式（与国际标准无缝衔接）。
- Kyber 和 Dilithium 算法基于 [pq-crystals](https://github.com/pq-crystals) 和 [liboqs](https://github.com/open-quantum-safe/liboqs) 开发。
- SLH-DSA 算法基于 [SPHINCS+](https://github.com/sphincs/sphincsplus) 开发。

## 性能测试

PQMagic 性能领先于当前最优开源实现 liboqs，**提高 2 倍**左右。

### 测试平台

| Platform | CPU | OS |
| :------: | :-: | :-: |
| X86 | AMD Ryzen 5 9600x | Debian 12 |

### ML-DSA-87

![ML-DSA-87](figure/PQMagic-performance-ml-dsa-87.png)

### ML-KEM-1024

![ML-KEM-1024](figure/PQMagic-performance-ml-kem-1024.png)

PQMagic-std 和 PQMagic-adv 版本的其余详细测试数据请见官网 https://pqcrypto.dev/benchmarkings/pqmagic/

## 编译使用

本项目使用 CMake 构建，默认同时编译动态库、静态库，以及 `pqmagic_test` 和 `pqmagic_bench` 两个可执行程序（均为纯 C11，无需 C++ 编译器或 C++ 运行库）。

### 环境依赖

| 使用场景 | 所需依赖 | 说明 |
| --- | --- | --- |
| 基础构建（仅库） | CMake 3.16+、C11 编译器 | macOS 静态库构建另需 `gar`（Homebrew `binutils`） |
| `QIMEN-PIKE`（默认开启） | GMP 开发库 | 关闭 `-DENABLE_QIMEN_PIKE=OFF` 后无需 GMP |
| 测试 / 基准程序 | Python 3.9+ | 仅 CMake 配置阶段用于生成 C 注册表，运行程序时无需 Python |
| KAT 向量检查（默认开启） | OpenSSL、zlib 开发库 | 仅 `ENABLE_KAT=ON` 时需要 |

> 若仅需构建库文件，可同时关闭 `-DENABLE_TEST=OFF -DENABLE_KAT=OFF -DENABLE_BENCH=OFF`，此时无需 Python、OpenSSL 与 zlib。

### 快速构建与运行

```sh
# 1. 配置并编译（默认使用 SHAKE / SHA3；如需国密 SM3 可添加 -DUSE_SM3=ON）
cmake -S . -B build-cli
cmake --build build-cli -j

# 2. 运行测试与性能基准
./build-cli/pqmagic_test
./build-cli/pqmagic_bench
```

### CMake 配置选项

#### 1. 切换底层 Hash 函数

`USE_SHAKE` / `USE_SM3` 统一控制除 SLH-DSA 与 SPHINCS-Alpha 外全部算法（含 6 个 Reference 参考实现）的底层哈希/XOF 后端；SLH-DSA 与 SPHINCS-Alpha 通过各自的 `*_MODES` 选择 SM3 / SHA2 / SHAKE 变体。

- **SHAKE / SHA3（默认，兼容 FIPS 203 / 204 等国际标准）**：

  ```sh
  cmake -S . -B build-cli
  # 或显式指定：
  cmake -S . -B build-cli -DUSE_SHAKE=ON
  ```

- **SM3（国密模式）**：

  ```sh
  cmake -S . -B build-cli -DUSE_SM3=ON
  ```

#### 2. 构建目标开关

| 选项 | 默认值 | 说明 |
| --- | --- | --- |
| `ENABLE_TEST` | `ON` | 将正确性测试编入 `pqmagic_test` |
| `ENABLE_KAT` | `ON` | 将 KAT 已知答案向量检查编入 `pqmagic_test` |
| `ENABLE_BENCH` | `ON` | 编译性能基准程序 `pqmagic_bench` |

#### 3. 算法开关与指定参数

可通过 `ENABLE_*` 开关禁用整个算法，或通过 `*_MODES` 参数裁剪编译的参数集（多个值用 `;` 分隔，在 shell 中请加引号）：

```sh
cmake -S . -B build-cli -DML_KEM_MODES="512;768" -DNEV_MODES="512_769_c;1024_1409" -DENABLE_QIMEN_PIKE=OFF
```

| 算法 | 类型 | 算法开关（默认 `ON`） | 模式参数 | 可选值（默认全选） |
| --- | --- | --- | --- | --- |
| ML-KEM | KEM | `ENABLE_ML_KEM` | `ML_KEM_MODES` | `512`、`768`、`1024` |
| Kyber | KEM | `ENABLE_KYBER` | `KYBER_MODES` | `2`、`3`、`4` |
| Aigis-Enc | KEM | `ENABLE_AIGIS_ENC` | `AIGIS_ENC_MODES` | `1`、`2`、`3`、`4` |
| Aigis-Enc+ (Reference) | KEM | `ENABLE_AIGIS_ENC_PLUS` | `AIGIS_ENC_PLUS_MODES` | `1`、`2`、`3` |
| NEV (Reference) | KEM | `ENABLE_NEV` | `NEV_MODES` | `512_769_c`、`1024_769_c`、`2048_769_c`、`512_1409`、`1024_1409`、`2048_1409`、`512_3329`、`1024_3329`、`2048_3329`、`512_769`、`1024_769`、`2048_769` |
| QIMEN-PIKE (Reference) | KEM | `ENABLE_QIMEN_PIKE` | `QIMEN_PIKE_MODES` | `ngcc-1`、`ngcc-2`、`ngcc-3` |
| NEV-AKE (Reference) | KEX | `ENABLE_NEV_AKE` | `NEV_AKE_MODES` | `512_769_c`、`1024_769_c`、`2048_769_c`、`512_1409`、`1024_1409`、`2048_1409`、`512_769`、`1024_769`、`2048_769` |
| ML-DSA | SIG | `ENABLE_ML_DSA` | `ML_DSA_MODES` | `44`、`65`、`87` |
| Dilithium | SIG | `ENABLE_DILITHIUM` | `DILITHIUM_MODES` | `2`、`3`、`5` |
| Aigis-Sig | SIG | `ENABLE_AIGIS_SIG` | `AIGIS_SIG_MODES` | `1`、`2`、`3` |
| Aigis-Sig+ (Reference) | SIG | `ENABLE_AIGIS_SIG_PLUS` | `AIGIS_SIG_PLUS_MODES` | `1`、`2`、`3` |
| ReSolveD-alpha (Reference) | SIG | `ENABLE_RESOLVED_ALPHA` | `RESOLVED_ALPHA_MODES` | `160f`、`160s`、`256f`、`256s`、`384f`、`384s`、`512f`、`512s` |
| SLH-DSA | SIG | `ENABLE_SLH_DSA` | `SLH_DSA_MODES` | `slh-dsa-sm3-{128f,128s}`、`slh-dsa-{sha2,shake}-{128,192,256}{f,s}` |
| SPHINCS-Alpha | SIG | `ENABLE_SPHINCS_A` | `SPHINCS_A_MODES` | `sphincs-a-sm3-{128f,128s}`、`sphincs-a-{sha2,shake}-{128,192,256}{f,s}` |

补充说明：
- **参考实现模式匹配**：6 个 Reference 算法（`AIGIS_ENC_PLUS_MODES`、`NEV_MODES`、`QIMEN_PIKE_MODES`、`NEV_AKE_MODES`、`AIGIS_SIG_PLUS_MODES`、`RESOLVED_ALPHA_MODES`）不区分大小写，且 `-` 与 `_` 等价（可直接传入 `--list` 输出的名称，如 `512-769-c` 或 `ngcc_1`）。
- **哈希树变体**：SLH-DSA 与 SPHINCS-Alpha 另支持通过 `SLH_DSA_THASH`、`SPHINCS_A_THASH` 选择 `robust` 或 `simple`（默认均包含）。
- **源码位置**：`NEV-AKE` 认证密钥交换协议位于 `kex/nev-ake/std`，`QIMEN-PIKE` 位于 `kem/qimen-pike/std`，其余 KEM 位于 `kem/`，签名算法位于 `sig/`。

### 测试与基准工具

> 完整的 `v1.1.0` 构建、双哈希切换、113 组参数 KAT/正确性、性能基准、兼容性核查、侧信道汇编/时序及 ASan/UBSan 扫描结果见 [v1.1.0 测试与兼容性报告](reports/1.1.0/README.md)（[English](reports/1.1.0/README_EN.md)）。

#### 1. 正确性与 KAT 测试（`pqmagic_test`）

```sh
./build-cli/pqmagic_test --list                                  # 查看已编入的算法及参数
./build-cli/pqmagic_test --alg slh-dsa --list                    # 查看指定算法的参数
./build-cli/pqmagic_test --alg ml-kem                            # 运行指定算法的全部测试
./build-cli/pqmagic_test --alg ml-kem --param 768 --kind kat     # 仅运行指定参数的 KAT
ctest --test-dir build-cli --output-on-failure -j 4              # 使用 CTest 并行自动化测试
```

- **测试模式**：默认同时运行正确性与 KAT，分别显示在 `CORRECT`、`KAT` 两列，仅失败时展开诊断；可用 `--kind correctness` 或 `--kind kat` 单独运行。
- **筛选与退出码**：算法名不区分大小写（`aigis-sig+` 与 `aigis-sig-plus` 均可）；`--list` 仅显示当前构建启用的参数，长列表自动换行，列出的名称可直接传给 `--param`。未知选项、无匹配项或测试失败均返回非零状态码。
- **KAT 测试向量**：按算法存放在 `test_vectors/`，文件名区分哈希与参数（如 `ml-kem/sm3-768.txt`、`ml-kem/fips202-768.txt`）；NGCC 当前向量位于 `test_vectors/ngcc/`；SLH-DSA 与 SPHINCS-A 的 SM3 / robust 变体使用 PQMagic 自生成的 `pqmagic-<参数>.txt`（文件内注明生成版本与预期输出格式）。移动向量目录后可通过 `--vectors DIR` 指定位置。详见 [KAT 向量说明](test_vectors/README.md)。

#### 2. 性能基准测试（`pqmagic_bench`）

```sh
./build-cli/pqmagic_bench --list
./build-cli/pqmagic_bench --alg ml-kem --param 768 --duration 5
./build-cli/pqmagic_bench --alg ml-kem --param 768 --iterations 1000
```

- **输出与计时**：显示实际测量次数、平均耗时 `us/op`、吞吐量 `ops/s` 与 `cycles/op`。默认对每个参数的每项操作计时至少 3 秒（例如 ML-KEM 的 keygen、encaps、decaps 各 3 秒，单参数合计约 9 秒，另加预热），签名消息长度为 32 字节。每项操作先预热 1 次且不计入统计；达到时长后待当前批次完成再停止，单次操作较慢时可能超过指定时长。
- **控制参数**：`--duration` 指定每项操作的秒数（支持小数），`--iterations` 指定固定次数，两者互斥。
- **`cycles/op` 计数来源**：为测量区间内的计数器增量除以实际测量次数（与耗时统计同一组操作，排除预热），输出首行标明计数来源；计数器不可用时显示 `N/A`，不按 CPU 标称频率估算。不同来源统计范围不同，对比时应使用相同来源：

| 来源 | 计数方式 |
| --- | --- |
| `TSC` | x86（含 Intel Mac）：直接执行 `LFENCE; RDTSC; LFENCE`，报告 TSC 参考周期，不等同于随睿频变化的核心周期。见 [Intel 指令手册](https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf)。 |
| `PMU` | Apple Silicon：通过 `proc_pid_rusage` 读取进程累计 CPU 周期（含用户态与内核态），避免未开放的直接 PMU 读取及跨核寄存器差值。见 [Apple Recount](https://github.com/apple-oss-distributions/xnu/blob/main/doc/observability/recount.md)。 |
| `perf` | 其他 Linux 架构：通过 `perf_event_open` 读取当前线程的用户态 CPU 周期，要求系统允许访问硬件计数器。见 [Linux 接口说明](https://man7.org/linux/man-pages/man2/perf_event_open.2.html)。 |

### 安装

首次配置新构建目录时通过 `-DCMAKE_INSTALL_PREFIX` 指定安装路径，编译后执行安装：

```sh
cmake -S . -B build-cli -DCMAKE_INSTALL_PREFIX=/path/to/install
cmake --build build-cli -j
cmake --install build-cli
```

安装目录结构如下（运行已安装程序无需 Python；若移动了测试向量目录，可用 `pqmagic_test --vectors DIR` 指定）：

| 目录 | 安装内容 |
| --- | --- |
| `bin/` | `pqmagic_test`、`pqmagic_bench` |
| `lib/` | 动态库、静态库及版本软链接 |
| `include/` | 公共头文件（`pqmagic_api.h` 及各算法头文件） |
| `share/pqmagic/test_vectors/` | KAT 测试向量 |

## 签名上下文接口

SLH-DSA 的 SHA2 / SHAKE simple 公开接口按 FIPS 205 Pure SLH-DSA 编码消息：`0x00 || 单字节context长度 || context || 消息`。SPHINCS-Alpha、SLH-DSA 的 SM3 / robust 变体采用相同封装，属于 PQMagic 扩展。

现有 `..._sign_signature`、`..._sign_verify`、`..._sign`、`..._sign_open` 函数的参数不变，默认使用空 context，仍会添加 `00 00`。带 context 的调用示例：

```c
const unsigned char context[] = "my-protocol";
int rc = pqmagic_slh_dsa_shake_128f_simple_std_sign_signature_ctx(
    sig, &siglen, message, message_len, context, sizeof(context) - 1, sk);
if (rc == 0) {
    rc = pqmagic_slh_dsa_shake_128f_simple_std_sign_verify_ctx(
        sig, siglen, message, message_len, context, sizeof(context) - 1, pk);
}
```

SPHINCS-Alpha 使用相同参数顺序，将前缀替换为 `pqmagic_sphincs_a_shake_128f_simple_std_`。`..._sign_ctx` 和 `..._sign_open_ctx` 提供带消息的签名与恢复接口。签名和验签必须使用完全相同的 context；长度上限为 255 字节，空 context 可用 `NULL, 0`。成功返回 `0`，错误或验签失败返回 `-1`。

密钥、签名长度及核心运算不变，原密钥可继续使用。公开接口的签名语义已改变：旧版本直接对原消息生成的签名，需要显式调用 `..._sign_verify_internal` 验证；公开接口不自动回退到旧格式。`..._sign_signature_internal` 直接使用传入的消息字节，不自动添加前缀；`optrand` 长度为公钥一半，传 `NULL` 时使用确定性的 `PK.seed`。它用于原始 KAT 和明确管理消息编码的调用方。SPHINCS-Alpha 原提交 KAT 继续验证原核心接口，context 扩展由独立测试用例覆盖。

## 联系我们

- Email:
  - 合作联系：yuyu [at] yuyu.hk
  - 技术联系：yituohe [at] 163.com
