# PQMagic

[简体中文](../README.md) | English

**Current version: v1.1.0** · [Release Notes](../CHANGELOG.md) · [API Guide](API.md) · [Test Report](../reports/1.1.0/README_EN.md) · [Third-party Notices](../NOTICE) · [Release Process](RELEASE_PROCESS.md)

[PQMagic](https://pqcrypto.dev/) (Post-Quantum Magic) is the first **high-performance post-quantum cryptographic algorithm library** in China that supports the [FIPS 203 204 205](https://csrc.nist.gov/news/2024/postquantum-cryptography-fips-approved) standards, alongside the higher-performance PQC algorithms designed by our team: **Aigis-Enc, Aigis-Sig** ([PKC 2020](https://eprint.iacr.org/2019/510)) and **SPHINCS-Alpha** ([CRYPTO 2023](https://eprint.iacr.org/2022/059)), as well as reference implementations of **Aigis-Enc+, Aigis-Sig+, NEV, NEV-AKE, QIMEN-PIKE, and ReSolveD-alpha**. PQMagic adapts the underlying **Hash Function Components** of standard algorithms to support Chinese commercial cryptography standards while seamlessly integrating with international standards.

This project is developed and maintained by Professor Yu Yu's team from [Shanghai Jiao Tong University](https://crypto.sjtu.edu.cn/) and [Shanghai Qi Zhi Institute](https://www.sqz.ac.cn/), together with Professor Juanru Li's team from [East China Normal University](https://faculty.ecnu.edu.cn/_s54/ljr2/main.psp). It aims to provide secure, **high-performance** PQC algorithms and solutions for post-quantum cryptography migration in various scenarios.

## Version Support

| Version | PQMagic-std | PQMagic-adv |
| :-----: | :---------: | :---------: |
| ML-KEM (FIPS 203) | ✅ | ✅ |
| Kyber | ✅ | ✅ |
| Aigis-enc | ✅ | ✅ |
| Aigis-Enc+ (Reference) | ✅ | — |
| NEV (Reference) | ✅ | — |
| QIMEN-PIKE (Reference) | ✅ | — |
| NEV-AKE (Reference, key exchange) | ✅ | — |
| ML-DSA (FIPS 204) | ✅ | ✅ |
| SLH-DSA (FIPS 205) | ✅ | ✅ |
| Dilithium | ✅ | ✅ |
| Aigis-sig | ✅ | ✅ |
| Aigis-Sig+ (Reference) | ✅ | — |
| ReSolveD-alpha (Reference) | ✅ | — |
| SPHINCS-Alpha | ✅ | ✅ |
| Feature | Cross platform/arch, high compatibility | Customized optimization for x64 (Hygon), ARM (FeiTeng), etc. |
| Source Code | Open-sourced on [PQMagic Open Source Community](https://gitee.com/pqc-open-source-community/pqmagic) and [GitHub](https://github.com/pqcrypto-cn/PQMagic) | Please [contact us](#contact-us) for advanced support |

- All algorithms support both SM3 and SHAKE / SHA3 hash modes.
- Kyber and Dilithium are based on [pq-crystals](https://github.com/pq-crystals) and [liboqs](https://github.com/open-quantum-safe/liboqs).
- SLH-DSA is based on [SPHINCS+](https://github.com/sphincs/sphincsplus).

## Benchmark

PQMagic outperforms the current leading open-source implementation, liboqs, with approximately a **2x improvement** in performance.

### Platform

| Platform | CPU | OS |
| :------: | :-: | :-: |
| X86 | AMD Ryzen 5 9600x | Debian 12 |

### ML-DSA-87

![ML-DSA-87](../figure/PQMagic-performance-ml-dsa-87.png)

### ML-KEM-1024

![ML-KEM-1024](../figure/PQMagic-performance-ml-kem-1024.png)

Please refer to our website (https://pqcrypto.dev/benchmarking/) to see more details about the performance of PQMagic-std and PQMagic-adv.

## Build and Usage

PQMagic uses CMake and builds the shared and static libraries along with two executables, `pqmagic_test` and `pqmagic_bench`. Both the library and the executables are pure C11 and require neither a C++ compiler nor a C++ runtime.

### Prerequisites

| Scenario | Requirements | Notes |
| --- | --- | --- |
| Base build (library only) | CMake 3.16+, C11 compiler | macOS static-library builds also require `gar` (Homebrew `binutils`) |
| `QIMEN-PIKE` (enabled by default) | GMP development library | Not required if `-DENABLE_QIMEN_PIKE=OFF` |
| Test / benchmark CLI | Python 3.9+ | Used only at CMake configure time to generate C registries; not needed at runtime |
| KAT verification (enabled by default) | OpenSSL and zlib development libraries | Required only when `ENABLE_KAT=ON` |

> For a library-only build without Python, OpenSSL, or zlib, turn off all three CLI options: `-DENABLE_TEST=OFF -DENABLE_KAT=OFF -DENABLE_BENCH=OFF`.

### Quick Start

```sh
# 1. Configure and build (defaults to SHAKE / SHA3; pass -DUSE_SM3=ON for SM3)
cmake -S . -B build-cli
cmake --build build-cli -j

# 2. Run tests and benchmarks
./build-cli/pqmagic_test
./build-cli/pqmagic_bench
```

### CMake Configuration Options

#### 1. Select Hash Function

`USE_SHAKE` and `USE_SM3` control the underlying hash / XOF backend for all algorithms (including the six reference implementations) except SLH-DSA and SPHINCS-Alpha, which select SM3 / SHA2 / SHAKE via `SLH_DSA_MODES` and `SPHINCS_A_MODES`.

- **SHAKE / SHA3 (default, interoperable with FIPS 203 / 204)**:

  ```sh
  cmake -S . -B build-cli
  # Or explicitly:
  cmake -S . -B build-cli -DUSE_SHAKE=ON
  ```

- **SM3**:

  ```sh
  cmake -S . -B build-cli -DUSE_SM3=ON
  ```

#### 2. Build Target Toggles

| Option | Default | Description |
| --- | --- | --- |
| `ENABLE_TEST` | `ON` | Include correctness tests in `pqmagic_test` |
| `ENABLE_KAT` | `ON` | Include saved KAT checks in `pqmagic_test` |
| `ENABLE_BENCH` | `ON` | Build the `pqmagic_bench` benchmark executable |

#### 3. Algorithm Toggles and Parameter Selection

Disable whole algorithms with `ENABLE_*`, or select specific parameter sets with `*_MODES` (separate multiple values with semicolons and quote the argument in shells that treat `;` specially):

```sh
cmake -S . -B build-cli -DML_KEM_MODES="512;768" -DNEV_MODES="512_769_c;1024_1409" -DENABLE_QIMEN_PIKE=OFF
```

| Algorithm | Type | Toggle (default `ON`) | Mode Variable | Available Values (all selected by default) |
| --- | --- | --- | --- | --- |
| ML-KEM | KEM | `ENABLE_ML_KEM` | `ML_KEM_MODES` | `512`, `768`, `1024` |
| Kyber | KEM | `ENABLE_KYBER` | `KYBER_MODES` | `2`, `3`, `4` |
| Aigis-Enc | KEM | `ENABLE_AIGIS_ENC` | `AIGIS_ENC_MODES` | `1`, `2`, `3`, `4` |
| Aigis-Enc+ (Reference) | KEM | `ENABLE_AIGIS_ENC_PLUS` | `AIGIS_ENC_PLUS_MODES` | `1`, `2`, `3` |
| NEV (Reference) | KEM | `ENABLE_NEV` | `NEV_MODES` | `512_769_c`, `1024_769_c`, `2048_769_c`, `512_1409`, `1024_1409`, `2048_1409`, `512_3329`, `1024_3329`, `2048_3329`, `512_769`, `1024_769`, `2048_769` |
| QIMEN-PIKE (Reference) | KEM | `ENABLE_QIMEN_PIKE` | `QIMEN_PIKE_MODES` | `ngcc-1`, `ngcc-2`, `ngcc-3` |
| NEV-AKE (Reference) | KEX | `ENABLE_NEV_AKE` | `NEV_AKE_MODES` | `512_769_c`, `1024_769_c`, `2048_769_c`, `512_1409`, `1024_1409`, `2048_1409`, `512_769`, `1024_769`, `2048_769` |
| ML-DSA | SIG | `ENABLE_ML_DSA` | `ML_DSA_MODES` | `44`, `65`, `87` |
| Dilithium | SIG | `ENABLE_DILITHIUM` | `DILITHIUM_MODES` | `2`, `3`, `5` |
| Aigis-Sig | SIG | `ENABLE_AIGIS_SIG` | `AIGIS_SIG_MODES` | `1`, `2`, `3` |
| Aigis-Sig+ (Reference) | SIG | `ENABLE_AIGIS_SIG_PLUS` | `AIGIS_SIG_PLUS_MODES` | `1`, `2`, `3` |
| ReSolveD-alpha (Reference) | SIG | `ENABLE_RESOLVED_ALPHA` | `RESOLVED_ALPHA_MODES` | `160f`, `160s`, `256f`, `256s`, `384f`, `384s`, `512f`, `512s` |
| SLH-DSA | SIG | `ENABLE_SLH_DSA` | `SLH_DSA_MODES` | `slh-dsa-sm3-{128f,128s}`, `slh-dsa-{sha2,shake}-{128,192,256}{f,s}` |
| SPHINCS-Alpha | SIG | `ENABLE_SPHINCS_A` | `SPHINCS_A_MODES` | `sphincs-a-sm3-{128f,128s}`, `sphincs-a-{sha2,shake}-{128,192,256}{f,s}` |

Additional notes:
- **Reference mode matching**: Mode matching for the six reference implementations (`AIGIS_ENC_PLUS_MODES`, `NEV_MODES`, `QIMEN_PIKE_MODES`, `NEV_AKE_MODES`, `AIGIS_SIG_PLUS_MODES`, `RESOLVED_ALPHA_MODES`) is case-insensitive and treats `-` and `_` interchangeably (names shown by `--list`, such as `512-769-c` or `ngcc_1`, are accepted).
- **Hash-tree variants**: `SLH_DSA_THASH` and `SPHINCS_A_THASH` select `robust` or `simple` (both included by default).
- **Source layout**: `NEV-AKE` (authenticated key exchange) lives in `kex/nev-ake/std`, `QIMEN-PIKE` in `kem/qimen-pike/std`, other KEMs under `kem/`, and signature schemes under `sig/`.

### Testing and Benchmarking

> For the full `v1.1.0` build, dual-hash verification, 113-parameter KAT/correctness suite, benchmark measurements, compatibility audit, side-channel checks, and ASan/UBSan results, see the [v1.1.0 Test and Compatibility Report](../reports/1.1.0/README_EN.md) ([简体中文](../reports/1.1.0/README.md)).

#### 1. Correctness and KAT Tests (`pqmagic_test`)

```sh
./build-cli/pqmagic_test --list                                  # List compiled algorithms and parameters
./build-cli/pqmagic_test --alg slh-dsa --list                    # List parameters for one algorithm
./build-cli/pqmagic_test --alg ml-kem                            # Run all tests for one algorithm
./build-cli/pqmagic_test --alg ml-kem --param 768 --kind kat     # Run KAT only for a specific parameter set
ctest --test-dir build-cli --output-on-failure -j 4              # Run automated checks via CTest
```

- **Test kinds**: Runs both correctness tests and KATs by default, shown in the `CORRECT` and `KAT` columns, with detailed diagnostics printed only on failure. Pass `--kind correctness` or `--kind kat` to run either category alone.
- **Selection and exit codes**: Algorithm names are case-insensitive (both `aigis-sig+` and `aigis-sig-plus` work). `--list` shows only the parameter sets enabled in the current build (wrapping long lists onto additional lines), and any listed name can be passed to `--param`. Unknown options, unmatched filters, and failed tests return nonzero exit codes.
- **KAT test vectors**: Grouped by algorithm under `test_vectors/`, with hash and parameter in the filename (e.g., `ml-kem/sm3-768.txt`, `ml-kem/fips202-768.txt`). Current NGCC vectors stay under `test_vectors/ngcc/`. SM3 and robust variants of SLH-DSA and SPHINCS-A use PQMagic-generated `pqmagic-<parameter>.txt` files identifying the source commit and expected-output format. Use `--vectors DIR` if vectors are moved. See the [KAT guide](../test_vectors/README.md) for sources, coverage, and revisions.

#### 2. Performance Benchmarks (`pqmagic_bench`)

```sh
./build-cli/pqmagic_bench --list
./build-cli/pqmagic_bench --alg ml-kem --param 768 --duration 5
./build-cli/pqmagic_bench --alg ml-kem --param 768 --iterations 1000
```

- **Metrics and timing**: Reports the measured operation count, average `us/op`, throughput `ops/s`, and `cycles/op`. By default, each operation of each parameter set runs for at least 3 seconds (for example, ML-KEM keygen, encaps, and decaps take about 9 seconds total per parameter set, plus warmup), using 32-byte messages for signatures. One warmup operation is excluded from results; timing stops after the current batch completes, so slow operations may exceed the target duration.
- **Run controls**: Use `--duration` to set seconds per operation (fractional seconds supported) or `--iterations` for a fixed count; the two options are mutually exclusive.
- **`cycles/op` counter sources**: Computed as the counter delta divided by the measured operation count over the same operations as timing, excluding warmup. The first line identifies the counter source; unavailable counters display `N/A` and are never estimated from nominal CPU frequency. Compare results only within the same source:

| Source | Measurement |
| --- | --- |
| `TSC` | x86, including Intel Macs: direct `LFENCE; RDTSC; LFENCE`. Reports reference cycles rather than core cycles at the current turbo frequency. See the [Intel instruction manual](https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf). |
| `PMU` | Apple Silicon: accumulated process CPU cycles from `proc_pid_rusage`, including user and kernel execution. This avoids unavailable direct PMU access and differences between per-core counters. See [Apple Recount](https://github.com/apple-oss-distributions/xnu/blob/main/doc/observability/recount.md). |
| `perf` | Other Linux architectures: current-thread user-space CPU cycles from `perf_event_open`, subject to hardware-counter permissions. See the [Linux interface documentation](https://man7.org/linux/man-pages/man2/perf_event_open.2.html). |

### Installation

Pass `-DCMAKE_INSTALL_PREFIX` when configuring a new build directory, then install after building:

```sh
cmake -S . -B build-cli -DCMAKE_INSTALL_PREFIX=/path/to/install
cmake --build build-cli -j
cmake --install build-cli
```

Installed directory layout (neither executable requires Python at runtime; use `pqmagic_test --vectors DIR` if vectors are relocated):

| Directory | Installed Files |
| --- | --- |
| `bin/` | `pqmagic_test`, `pqmagic_bench` |
| `lib/` | Shared and static libraries with versioned symlinks |
| `include/` | Public headers (`pqmagic_api.h` and algorithm headers) |
| `share/pqmagic/test_vectors/` | KAT test vectors |

## Signature contexts

The public SLH-DSA SHA2 / SHAKE simple API implements FIPS 205 Pure message encoding: `0x00 || one-byte context length || context || message`. SPHINCS-Alpha and the SM3 / robust variants use the same wrapper as a PQMagic extension.

Existing `..._sign_signature`, `..._sign_verify`, `..._sign`, and `..._sign_open` signatures are unchanged and use an empty context, including the required `00 00` prefix. The new `..._sign_signature_ctx` and `..._sign_verify_ctx` take `context, context_len` immediately before the key argument; `..._sign_ctx` and `..._sign_open_ctx` do the same for attached signatures. Contexts must match exactly and are limited to 255 bytes; use `NULL, 0` for an empty context. Success returns `0`; errors and invalid signatures return `-1`.

Keys, signature sizes, and the core algorithms are unchanged. Existing keys remain usable. Old raw-message signatures must be verified explicitly with `..._sign_verify_internal`; public verification does not fall back to the old encoding. The internal signing API uses the supplied message bytes without adding a prefix and takes an `optrand` of half the public-key size; `NULL` selects deterministic `PK.seed`. Original Alpha KATs continue to exercise the raw internal API, while separate tests cover the context extension.

## Contact Us

- Email:
  - Primary Contact: yuyu [at] yuyu.hk
  - Tech. Contact: yituohe [at] 163.com
