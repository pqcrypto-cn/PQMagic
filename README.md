# PQMagic

简体中文 | [English](docs/README_EN.md)

**当前版本：v1.1.0** · [发布说明](CHANGELOG.md) · [API 指南](docs/API.md) · [测试报告](reports/1.1.0/README.md) · [第三方声明](NOTICE) · [发布流程](docs/RELEASE_PROCESS.md)

[PQMagic](https://pqcrypto.dev/)（Post-Quantum Magic）是**国内首个**支持 [FIPS 203 204 205 标准](https://csrc.nist.gov/news/2024/postquantum-cryptography-fips-approved) 的**高性能安全后量子密码算法库**，并支持性能更高效的**国产自研** PQC 算法 **Aigis-Enc、Aigis-Sig**（[PKC 2020](https://eprint.iacr.org/2019/510)）和 **SPHINCS-Alpha**（[CRYPTO 2023](https://eprint.iacr.org/2022/059)），同时提供 **Aigis-Enc+、Aigis-Sig+、NEV、NEV-AKE、QIMEN-PIKE、ReSolveD-alpha** 等算法的参考实现。PQMagic 对基础算法的底层哈希函数进行了国密改造，既满足国内标准需求，又与国际标准无缝衔接，做到了完全自主可控。该项目由郁昱教授团队（[上海交通大学](https://crypto.sjtu.edu.cn/lab/)、[上海期智研究院](https://sqz.ac.cn/password-48)）和李卷孺研究员团队（[华东师范大学](https://faculty.ecnu.edu.cn/_s54/ljr2/main.psp)）共同开发和维护，旨在提供自主、可控、安全、高性能的 PQC 算法，以及为后量子密码迁移工作提供解决方案。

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
| 源码 | 开源于本仓库及 [Gitee](https://gitee.com/pqcrypto/pqmagic) | 请[联系我们](#联系我们)获取进阶版支持 |

- 标准实现算法均支持国密 SM3 哈希模式（符合国密标准）与 SHAKE 哈希模式（与国际标准无缝衔接）；各 Reference 算法按各自提交规范配置哈希组件。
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

### 使用 CMake

需要 CMake 3.16+、支持 C11 的 C 编译器、Python 3.9+（仅用于配置生成 C 注册表）。库与两个可执行程序均不需要 C++ 编译器或 C++ 运行库。默认启用的 QIMEN-PIKE 需要 GMP，KAT 需要 OpenSSL 和 zlib 开发库。macOS 静态库构建还需 `gar`（Homebrew `binutils`）。

```sh
cmake -S . -B build-cli -DUSE_SHAKE=ON
cmake --build build-cli -j
./build-cli/pqmagic_test
./build-cli/pqmagic_bench
```

只生成两个可执行程序，动态库和静态库照常生成。`pqmagic_test` 默认运行正确性和 KAT，分别显示在 `CORRECT`、`KAT` 两列；仅失败时展开诊断。可用 `--kind correctness` 或 `--kind kat` 单独运行。`pqmagic_bench` 显示实际测量次数、平均耗时 `us/op` 与吞吐量 `ops/s`，默认对每个参数的每项操作计时至少 3 秒，签名消息为 32 字节。每项先预热一次，不计入结果；达到时长后完成当前批次再停止，单次操作较慢时会超过指定时长。

`--duration` 指定每项操作的秒数，支持小数；`--iterations` 则使用固定次数，两者不能同时指定。例如 ML-KEM 的 keygen、encaps、decaps 默认各计时 3 秒，每个参数合计约 9 秒，另加预热时间。

`cycles/op` 为测量区间的计数器增量除以实际次数，与耗时使用同一组操作，排除预热。首行标明计数来源；不可用时显示 `N/A`，不按 CPU 标称频率估算。

| 来源 | 计数方式 |
| --- | --- |
| `TSC` | x86（含 Intel Mac）：直接执行 `LFENCE; RDTSC; LFENCE`，报告 TSC 参考周期，不等同于随睿频变化的核心周期。见 [Intel 指令手册](https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf)。 |
| `PMU` | Apple Silicon：通过 `proc_pid_rusage` 读取进程累计 CPU 周期，包含用户态和内核态；避免未开放的直接 PMU 读取及跨核寄存器差值。见 [Apple Recount](https://github.com/apple-oss-distributions/xnu/blob/main/doc/observability/recount.md)。 |
| `perf` | 其他 Linux 架构：通过 `perf_event_open` 读取当前线程的用户态 CPU 周期；要求系统允许使用硬件计数器。见 [Linux 接口说明](https://man7.org/linux/man-pages/man2/perf_event_open.2.html)。 |

不同计数来源的统计范围不同，比较结果时应使用相同来源。

```sh
./build-cli/pqmagic_test --alg ml-kem
./build-cli/pqmagic_test --alg ml-kem --param 768 --kind kat
./build-cli/pqmagic_bench --alg ml-kem --param 768 --duration 5
./build-cli/pqmagic_test --list
./build-cli/pqmagic_test --alg slh-dsa --list
```

算法名不区分大小写，`aigis-sig+` 和 `aigis-sig-plus` 均可。两个程序的 `--list` 都会直接列出已编入的算法及其完整参数名称，例如 `ml-kem` 对应 `512, 768, 1024`；长列表自动换行。配合 `--alg` 只查看指定算法的参数，列出的名称可直接传给 `--param`。裁剪构建只列出实际启用的参数。未知选项或没有匹配项返回非零状态；测试失败也返回非零状态。

`ENABLE_TEST` 控制正确性测试，`ENABLE_KAT` 控制向量检查，`ENABLE_BENCH` 控制性能程序，默认均开启。三项均关闭时仅构建库，无需 Python、OpenSSL 或 zlib 测试依赖。

需要安装时，在首次配置新构建目录时添加 `-DCMAKE_INSTALL_PREFIX=/path/to/install`，然后执行 `cmake --install build-cli`。程序位于安装目录的 `bin/`，库和头文件位于 `lib/`、`include/`，向量位于 `share/pqmagic/test_vectors/`。运行两个程序均不需要 Python；移动向量后可用 `pqmagic_test --vectors DIR` 指定位置。

KAT 按算法放在 `test_vectors/`，文件名区分哈希与参数，例如 `ml-kem/sm3-768.txt`、`ml-kem/fips202-768.txt`；NGCC 当前向量放在 `ngcc/`。SLH-DSA、SPHINCS-A 的 SM3 / robust 变体使用 PQMagic 自生成的 `pqmagic-<参数>.txt`，统一计入 KAT，文件内注明生成版本和预期输出格式。来源与修订原因见 [KAT 说明](test_vectors/README.md)。

- 切换底层 Hash 函数

  - 默认选择的是 SM3，或者可以显式选择：

    ```bash
    cmake -S . -B build-cli -DUSE_SM3=ON
    ```

  - 切换为 SHAKE：

    ```bash
    cmake -S . -B build-cli -DUSE_SHAKE=ON
    ```

- 指定算法参数：

  ```bash
  cmake -S . -B build-cli -DML_KEM_MODES=768 -DNEV_MODES="512_769_c;1024_1409" -DENABLE_QIMEN_PIKE=OFF
  ```

  使用 CMake cache 参数选择要编译的算法模式；默认包含下表所有模式。多个值用分号分隔，例如 `-DML_KEM_MODES="512;768"`（在 shell 中请给含分号的参数加引号）。

  | 算法 | 类型 | 参数 | 可选值 / 默认值 |
  | --- | --- | --- | --- |
  | ML-KEM | KEM | `ML_KEM_MODES` | `512`、`768`、`1024` |
  | Kyber | KEM | `KYBER_MODES` | `2`、`3`、`4` |
  | Aigis-Enc | KEM | `AIGIS_ENC_MODES` | `1`、`2`、`3`、`4` |
  | Aigis-Enc+ (Reference) | KEM | `AIGIS_ENC_PLUS_MODES` | `1`、`2`、`3` |
  | NEV (Reference) | KEM | `NEV_MODES` | `512_769_c`、`1024_769_c`、`2048_769_c`、`512_1409`、`1024_1409`、`2048_1409`、`512_3329`、`1024_3329`、`2048_3329`、`512_769`、`1024_769`、`2048_769` |
  | QIMEN-PIKE (Reference) | KEM | `QIMEN_PIKE_MODES` | `ngcc-1`、`ngcc-2`、`ngcc-3` |
  | NEV-AKE (Reference) | KEX | `NEV_AKE_MODES` | `512_769_c`、`1024_769_c`、`2048_769_c`、`512_1409`、`1024_1409`、`2048_1409`、`512_769`、`1024_769`、`2048_769` |
  | ML-DSA | SIG | `ML_DSA_MODES` | `44`、`65`、`87` |
  | Dilithium | SIG | `DILITHIUM_MODES` | `2`、`3`、`5` |
  | Aigis-Sig | SIG | `AIGIS_SIG_MODES` | `1`、`2`、`3` |
  | Aigis-Sig+ (Reference) | SIG | `AIGIS_SIG_PLUS_MODES` | `1`、`2`、`3` |
  | ReSolveD-alpha (Reference) | SIG | `RESOLVED_ALPHA_MODES` | `160f`、`160s`、`256f`、`256s`、`384f`、`384s`、`512f`、`512s` |
  | SLH-DSA | SIG | `SLH_DSA_MODES` | `slh-dsa-sm3-{128f,128s}`、`slh-dsa-{sha2,shake}-{128,192,256}{f,s}` |
  | SPHINCS-Alpha | SIG | `SPHINCS_A_MODES` | `sphincs-a-sm3-{128f,128s}`、`sphincs-a-{sha2,shake}-{128,192,256}{f,s}` |

  上述 6 个参考实现（`AIGIS_ENC_PLUS_MODES`、`NEV_MODES`、`QIMEN_PIKE_MODES`、`NEV_AKE_MODES`、`AIGIS_SIG_PLUS_MODES`、`RESOLVED_ALPHA_MODES`）的参数匹配不区分大小写，且 `-` 与 `_` 等价（例如可直接传入 `--list` 输出的 `512-769-c` 或 `ngcc_1`）。

  SLH-DSA 与 SPHINCS-Alpha 还可用 `SLH_DSA_THASH`、`SPHINCS_A_THASH` 选择 `robust` 或 `simple`（默认均包含）。

  每个算法可用对应的 `ENABLE_...` CMake 选项关闭，默认均为 `ON`：`ENABLE_ML_KEM`、`ENABLE_KYBER`、`ENABLE_AIGIS_ENC`、`ENABLE_AIGIS_ENC_PLUS`、`ENABLE_NEV`、`ENABLE_QIMEN_PIKE`、`ENABLE_NEV_AKE`、`ENABLE_ML_DSA`、`ENABLE_SLH_DSA`、`ENABLE_DILITHIUM`、`ENABLE_AIGIS_SIG`、`ENABLE_AIGIS_SIG_PLUS`、`ENABLE_RESOLVED_ALPHA`、`ENABLE_SPHINCS_A`。

  `NEV-AKE` 是认证密钥交换协议，源码位于 `kex/nev-ake/std`；QIMEN-PIKE 是 KEM，源码位于 `kem/qimen-pike/std`。其余新增 KEM 位于 `kem/`，新增签名算法位于 `sig/`。各算法实际编入的参数集以构建生成的 `--list` 输出为准。

  - KAT 来源与覆盖边界见 [向量说明](test_vectors/README.md)。自动化可用 `ctest --test-dir build-cli --output-on-failure -j 4`，所有算法检查均调用同一个 `pqmagic_test`。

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

密钥、签名长度及核心运算不变，原密钥可继续使用。公开接口的签名语义已改变：旧版本直接对原消息生成的签名，需要显式调用 `..._sign_verify_internal` 验证；公开接口不自动回退到旧格式。`..._sign_signature_internal` 直接使用传入的消息字节，不自动添加前缀；`optrand` 长度为公钥一半，传 `NULL` 时使用确定性的 `PK.seed`。它用于原始 KAT 和明确管理消息编码的调用方。Alpha 原提交 KAT 继续验证原核心，不将 PQMagic 的 context 扩展标为 NIST 标准。

## 联系我们

- Email:
  - 合作联系：yuyu [at] yuyu.hk
  - 技术联系：yituohe [at] 163.com
- Website: https://pqcrypto.dev/
- Backup Website: https://pqcrypto.cn/
