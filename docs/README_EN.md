# PQMagic

[简体中文](../README.md) | English

**Current version: v1.1.0** · [Release Notes](../CHANGELOG.md) · [API Guide](API.md) · [Test Report](../reports/1.1.0/README.md) · [Third-party Notices](../NOTICE) · [Release Process](RELEASE_PROCESS.md)

[PQMagic](https://pqcrypto.dev/) (Post-Quantum Magic) is the first **high-performance post-quantum cryptographic algorithm library** in China that supports the [FIPS 203 204 205](https://csrc.nist.gov/news/2024/postquantum-cryptography-fips-approved) standards, alongside the higher-performance PQC algorithms designed by our team: **Aigis-Enc, Aigis-Sig** ([PKC 2020](https://eprint.iacr.org/2019/510)) and **SPHINCS-Alpha** ([CRYPTO 2023](https://eprint.iacr.org/2022/059)), as well as reference implementations of **Aigis-Enc+, Aigis-Sig+, NEV, NEV-AKE, QIMEN-PIKE, and ReSolveD-alpha**. PQMagic adapts the underlying **Hash Function Components** of standard algorithms to support Chinese commercial cryptography standards while seamlessly integrating with international standards.

This project is developed and maintained by Professor Yu Yu's team from [Shanghai Jiao Tong University](https://crypto.sjtu.edu.cn/lab/) and [Shanghai Qi Zhi Institute](https://sqz.ac.cn/password-48), together with Professor Juanru Li's team from [East China Normal University](https://faculty.ecnu.edu.cn/_s54/ljr2/main.psp). It aims to provide secure, **high-performance** PQC algorithms and solutions for post-quantum cryptography migration in various scenarios.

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
| Source Code | Open-sourced in this repo and [Gitee](https://gitee.com/pqcrypto/pqmagic) | Please [contact us](#contact-us) for advanced support |

- Standard implementations support both SM3 and SHAKE hash modes; Reference implementations use their respective submission hash configurations.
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

## Usage

### Use CMake

Requires CMake 3.16+, a C11 compiler, and Python 3.9+ to generate C registries at configuration time. The library and both executables require neither a C++ compiler nor a C++ runtime. QIMEN-PIKE requires GMP; KAT support requires OpenSSL and zlib development libraries. macOS also needs `gar` (Homebrew `binutils`) for the existing static-library build.

```sh
cmake -S . -B build-cli -DUSE_SHAKE=ON
cmake --build build-cli -j
./build-cli/pqmagic_test
./build-cli/pqmagic_bench
```

The build produces two executables alongside the shared and static libraries. `pqmagic_test` runs correctness tests and KATs by default, shown in the `CORRECT` and `KAT` columns. Use `--kind correctness` or `--kind kat` to run either category separately; detailed diagnostics appear only on failure. `pqmagic_bench` reports the measured operation count, average `us/op` and throughput `ops/s`. By default, each operation of each parameter set is measured for at least 3 seconds, using 32-byte signature messages. One warmup operation is excluded from the result. Timing stops after the current batch completes, so a slow operation can exceed the requested duration.

Use `--duration` to set seconds per operation, including fractional seconds, or `--iterations` for a fixed count; the options are mutually exclusive. For example, ML-KEM measures keygen, encaps and decaps for 3 seconds each by default: about 9 seconds per parameter set, plus warmup.

`cycles/op` divides the counter delta by the measured operation count, excluding warmup. The first line identifies the counter source. Unavailable counters display `N/A`; cycles are never estimated from nominal CPU frequency.

| Source | Measurement |
| --- | --- |
| `TSC` | x86, including Intel Macs: direct `LFENCE; RDTSC; LFENCE`. Reports reference cycles rather than core cycles at the current turbo frequency. See the [Intel instruction manual](https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf). |
| `PMU` | Apple Silicon: accumulated process CPU cycles from `proc_pid_rusage`, including user and kernel execution. This avoids unavailable direct PMU access and differences between per-core counters. See [Apple Recount](https://github.com/apple-oss-distributions/xnu/blob/main/doc/observability/recount.md). |
| `perf` | Other Linux architectures: current-thread user-space CPU cycles from `perf_event_open`, subject to hardware-counter permissions. See the [Linux interface documentation](https://man7.org/linux/man-pages/man2/perf_event_open.2.html). |

These sources have different accounting scopes; compare results using the same source.

```sh
./build-cli/pqmagic_test --alg ml-kem
./build-cli/pqmagic_test --alg ml-kem --param 768 --kind kat
./build-cli/pqmagic_bench --alg ml-kem --param 768 --duration 5
./build-cli/pqmagic_test --list
./build-cli/pqmagic_test --alg slh-dsa --list
```

Algorithm names are case-insensitive; both `aigis-sig+` and `aigis-sig-plus` work. In both programs, `--list` shows each enabled algorithm and its full parameter names, such as `512, 768, 1024` for `ml-kem`, wrapping long lists onto additional lines. Add `--alg` to show only that algorithm's parameters. Use any listed name with `--param`; trimmed builds list only enabled parameters. Invalid selections and failed tests return nonzero exit codes.

`ENABLE_TEST`, `ENABLE_KAT` and `ENABLE_BENCH` are on by default. Turn all three off for a library-only build without Python, OpenSSL or zlib test dependencies.

To install, set `-DCMAKE_INSTALL_PREFIX=/path/to/install` when first configuring a new build directory, then run `cmake --install build-cli`. Programs go in `bin/`, libraries in `lib/`, headers in `include/`, and vectors in `share/pqmagic/test_vectors/`. Neither program needs Python at runtime. Use `pqmagic_test --vectors DIR` to select another vector location.

KAT files are grouped by algorithm under `test_vectors/`, with hash and parameter in the filename, such as `ml-kem/sm3-768.txt` and `ml-kem/fips202-768.txt`. Current NGCC vectors stay under `ngcc/`. SM3 / robust variants of SLH-DSA and SPHINCS-A use PQMagic-generated `pqmagic-<parameter>.txt` files, included in the KAT results. Each file identifies the source commit and expected-output format. The [KAT guide](../test_vectors/README.md) documents sources and revisions.

- Select hash function

  - Default uses SM3, or select it explicitly:

    ```bash
    cmake -S . -B build-cli -DUSE_SM3=ON
    ```

  - Choose SHAKE with:

    ```bash
    cmake -S . -B build-cli -DUSE_SHAKE=ON
    ```

- Specify the parameters of algorithms:

  ```bash
  cmake -S . -B build-cli -DML_KEM_MODES=768 -DNEV_MODES="512_769_c;1024_1409" -DENABLE_QIMEN_PIKE=OFF
  ```

  CMake cache variables select algorithm modes; all listed modes are built by default. Separate multiple values with semicolons (quote the argument in shells that treat semicolons specially).

  | Algorithm | Type | Variable | Available values / default |
  | --- | --- | --- | --- |
  | ML-KEM | KEM | `ML_KEM_MODES` | `512`, `768`, `1024` |
  | Kyber | KEM | `KYBER_MODES` | `2`, `3`, `4` |
  | Aigis-Enc | KEM | `AIGIS_ENC_MODES` | `1`, `2`, `3`, `4` |
  | Aigis-Enc+ (Reference) | KEM | `AIGIS_ENC_PLUS_MODES` | `1`, `2`, `3` |
  | NEV (Reference) | KEM | `NEV_MODES` | `512_769_c`, `1024_769_c`, `2048_769_c`, `512_1409`, `1024_1409`, `2048_1409`, `512_3329`, `1024_3329`, `2048_3329`, `512_769`, `1024_769`, `2048_769` |
  | QIMEN-PIKE (Reference) | KEM | `QIMEN_PIKE_MODES` | `ngcc-1`, `ngcc-2`, `ngcc-3` |
  | NEV-AKE (Reference) | KEX | `NEV_AKE_MODES` | `512_769_c`, `1024_769_c`, `2048_769_c`, `512_1409`, `1024_1409`, `2048_1409`, `512_769`, `1024_769`, `2048_769` |
  | ML-DSA | SIG | `ML_DSA_MODES` | `44`, `65`, `87` |
  | Dilithium | SIG | `DILITHIUM_MODES` | `2`, `3`, `5` |
  | Aigis-Sig | SIG | `AIGIS_SIG_MODES` | `1`, `2`, `3` |
  | Aigis-Sig+ (Reference) | SIG | `AIGIS_SIG_PLUS_MODES` | `1`, `2`, `3` |
  | ReSolveD-alpha (Reference) | SIG | `RESOLVED_ALPHA_MODES` | `160f`, `160s`, `256f`, `256s`, `384f`, `384s`, `512f`, `512s` |
  | SLH-DSA | SIG | `SLH_DSA_MODES` | `slh-dsa-sm3-{128f,128s}`, `slh-dsa-{sha2,shake}-{128,192,256}{f,s}` |
  | SPHINCS-Alpha | SIG | `SPHINCS_A_MODES` | `sphincs-a-sm3-{128f,128s}`, `sphincs-a-{sha2,shake}-{128,192,256}{f,s}` |

  Mode matching for the six reference implementations (`AIGIS_ENC_PLUS_MODES`, `NEV_MODES`, `QIMEN_PIKE_MODES`, `NEV_AKE_MODES`, `AIGIS_SIG_PLUS_MODES`, `RESOLVED_ALPHA_MODES`) is case-insensitive and treats `-` and `_` interchangeably (so names shown by `--list`, such as `512-769-c` or `ngcc_1`, are also accepted).

  `SLH_DSA_THASH` and `SPHINCS_A_THASH` select `robust` or `simple` (both included by default). Disable each algorithm using its corresponding `ENABLE_...` option; all default to `ON`: `ENABLE_ML_KEM`, `ENABLE_KYBER`, `ENABLE_AIGIS_ENC`, `ENABLE_AIGIS_ENC_PLUS`, `ENABLE_NEV`, `ENABLE_QIMEN_PIKE`, `ENABLE_NEV_AKE`, `ENABLE_ML_DSA`, `ENABLE_SLH_DSA`, `ENABLE_DILITHIUM`, `ENABLE_AIGIS_SIG`, `ENABLE_AIGIS_SIG_PLUS`, `ENABLE_RESOLVED_ALPHA`, and `ENABLE_SPHINCS_A`.

  `NEV-AKE` is an authenticated key-exchange protocol in `kex/nev-ake/std`; QIMEN-PIKE is a KEM in `kem/qimen-pike/std`. Other added KEMs are under `kem/`, and signature algorithms are under `sig/`. The generated `--list` output shows the algorithms and parameter sets available in a build.

  - See [vector sources and coverage](../test_vectors/README.md). For automation, run `ctest --test-dir build-cli --output-on-failure -j 4`; every algorithm check uses the same `pqmagic_test` executable.

## Signature contexts

The public SLH-DSA SHA2 / SHAKE simple API implements FIPS 205 Pure message encoding: `0x00 || one-byte context length || context || message`. SPHINCS-Alpha and the SM3 / robust variants use the same wrapper as a PQMagic extension.

Existing `..._sign_signature`, `..._sign_verify`, `..._sign`, and `..._sign_open` signatures are unchanged and use an empty context, including the required `00 00` prefix. The new `..._sign_signature_ctx` and `..._sign_verify_ctx` take `context, context_len` immediately before the key argument; `..._sign_ctx` and `..._sign_open_ctx` do the same for attached signatures. Contexts must match exactly and are limited to 255 bytes; use `NULL, 0` for an empty context. Success returns `0`; errors and invalid signatures return `-1`.

Keys, signature sizes, and the core algorithms are unchanged. Existing keys remain usable. Old raw-message signatures must be verified explicitly with `..._sign_verify_internal`; public verification does not fall back to the old encoding. The internal signing API uses the supplied message bytes without adding a prefix and takes an `optrand` of half the public-key size; `NULL` selects deterministic `PK.seed`. Original Alpha KATs continue to exercise the raw internal API, while separate tests cover the context extension.

## Contact Us

- Email:
  - Primary Contact: yuyu [at] yuyu.hk
  - Tech. Contact: yituohe [at] 163.com
- Website: https://pqcrypto.dev/
- Backup Website: https://pqcrypto.cn/
