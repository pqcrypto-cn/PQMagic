# PQMagic

[PQMagic](https://pqcrypto.dev/) (Post-Quantum Magic) is the first **high-performance post-quantum cryptographic algorithm library** that supports both the [FIPS 203 204 205](https://csrc.nist.gov/news/2024/postquantum-cryptography-fips-approved) standards in China, and it supports the higher performance PQC algorithms designed by us: **Aigis-Enc、Aigis-Sig** ([PKC 2020]((https://eprint.iacr.org/2019/510))) and **SPHINCS-Alpha** ([CRYPTO 2023](https://eprint.iacr.org/2022/059)). PQMagic has implemented cryptographic modifications to the **Hash Function Components** of all algorithms, better aligning with Chinese standards while seamlessly integrating with international standards.

This project is developed and maintained by Professor Yu Yu's team from the [Shanghai Jiao Tong University](https://crypto.sjtu.edu.cn/lab/) and the [Shanghai Qi Zhi Institute](https://sqz.ac.cn/password-48) and Professor Juanru Li's team from the [East China Normal University](https://faculty.ecnu.edu.cn/_s54/ljr2/main.psp). It aims to provide secure and **high-performance** PQC algorithms, offers solutions for post-quantum cryptography migration in various scenarios.

## Version Support

| Version     | PQMagic-std  | PQMagic-adv |
| :---------: | :----------: | :---------: |
| ML-KEM (FIPS 203)    |  ✅          |  ✅                  |
| Kyber       |  ✅          |  ✅                  |
| Aigis-enc |  ✅          |  ✅                  |
| Aigis-Enc+ (Reference) | ✅ | — |
| NEV (Reference) | ✅ | — |
| QIMEN-PIKE (Reference) | ✅ | — |
| NEV-AKE (Reference, key exchange) | ✅ | — |
| ML-DSA (FIPS 204)    |  ✅          |  ✅                  |
| SLH-DSA (FIPS 205)   |  ✅          |  ✅                  |
| Dilithium   |  ✅          |  ✅                  |
| Aigis-sig   |  ✅          |  ✅                  |
| Aigis-Sig+ (Reference) | ✅ | — |
| ReSolveD-alpha (Reference) | ✅ | — |
| SPHINCS-Alpha |  ✅          |  ✅                  |
| Feature     | Cross platform/arch, high compatibility | Customized optimization for x64 (Hygon), ARM (FeiTeng), etc. |
| Source Code |  Open-sourced in this repo and [gitee](https://gitee.com/pqcrypto/pqmagic) | Please [contact us](#contact-us) for advanced support |

- All algorithms support both SM3 hash mode and SHAKE hash mode.
- Kyber and Dilithium are based on [pq-crystals](https://github.com/pq-crystals) and [liboqs](https://github.com/open-quantum-safe/liboqs) project.
- SLH-DSA is based on [SPHINCS+](https://github.com/sphincs/sphincsplus)

## Benchmark

PQMagic outperforms the current leading open-source implementation, liboqs, with approximately a **2x improvement** in performance.

### Platform
  
  | Platform | CPU               | OS        |
  |:--------:|:-----------------:|:---------:|
  | X86      | AMD Ryzen 5 9600x  | Debian 12 |

### ML-DSA-87

  ![ML-DSA-87](figure/PQMagic-performance-ml-dsa-87.png)
  
### ML-KEM-1024

  ![ML-KEM-1024](figure/PQMagic-performance-ml-kem-1024.png)

Please refer to our website (https://pqcrypto.dev/benchmarking/) to see more details about performance of PQMagic-std and PQMagic-adv.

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

KAT files are grouped by algorithm under `test_vectors/`, with hash and parameter in the filename, such as `ml-kem/sm3-768.txt` and `ml-kem/fips202-768.txt`. Current NGCC vectors stay under `ngcc/`. SM3 / robust variants of SLH-DSA and SPHINCS-A use PQMagic-generated `pqmagic-<parameter>.txt` files, included in the KAT results. Each file identifies the source commit and expected-output format. The [KAT guide](test_vectors/README.md) documents sources and revisions.

- Select hash function

  - Default use SM3 or using:

    ```bash
    cmake -S . -B build-cli -DUSE_SM3=ON
    ```

  - Choose SHAKE by using following command:
  
    ```bash
    cmake -S . -B build-cli -DUSE_SHAKE=ON
    ```

- Specify the parameters of algorithms:

  ```bash
  cmake -S . -B build-cli -DSOME_PARAM=2 -DOTHER_PARAM=OFF
  ```
  
  - One can specify the parameters using `cmake`
  - ML-KEM: One can set `ML_KEM_MODES` as `512,768,1024` (default set all) to change different ML-KEM parameters.
  - Kyber: One can set `KYBER_MODES` as `2,3,4` (default set all) to change different Kyber parameters.
  - Aigis-enc: One can set `AIGIS_ENC_MODES` as `1,2,3,4` (default set all) to change different Aigis-enc parameters.
  - ML-DSA: One can set `ML_DSA_MODES` as `44,65,87` (default set all) to change different ML-DSA parameters.
  - SLH-DSA: One can set `SLH_DSA_MODES` as `[128|192|256][f|s]` mode with SHA2/SHAKE and `128f/s` with SM3
  - Dilithium: One can set `DILITHIUM_MODES` as `2,3,5` (default set all) to change different Dilithium parameters.
  - Aigis-sig: One can set `AIGIS_SIG_MODES` as `1,2,3` (default set all) to change different Aigis-sig parameters.
  - SPHINCS-Alpha: One can set `SPHINCS_A_MODES` as `[128|192|256][f|s]` mode with SHA2/SHAKE and `128f/s` with SM3
  - Set `ENABLE_ML_KEM`、`ENABLE_KYBER`、`ENABLE_AIGIS_ENC`、`ENABLE_ML_DSA`、`ENABLE_SLH_DSA`、`ENABLE_DILITHIUM`、`ENABLE_AIGIS_SIG` or `ENABLE_SPHINCS_A` as `OFF` to remove related algorithm out of the compiled binaries and libraries (default `ON`).
  - The new reference implementations can be controlled with `ENABLE_AIGIS_ENC_PLUS`, `ENABLE_NEV`, `ENABLE_QIMEN_PIKE`, `ENABLE_NEV_AKE`, `ENABLE_AIGIS_SIG_PLUS`, and `ENABLE_RESOLVED_ALPHA` (all default to `ON`).
  - `NEV-AKE` is an authenticated key-exchange protocol rather than a KEM, so it is located under `kex/nev-ake/std`; QIMEN-PIKE is a KEM under `kem/qimen-pike/std`; the other additions live under `kem` or `sig`.
  - See [vector sources and coverage](test_vectors/README.md). For automation, run `ctest --test-dir build-cli --output-on-failure -j 4`; every algorithm check uses the same `pqmagic_test` executable.

### Use Makefile

These are legacy per-algorithm development entry points. Use the two unified programs above for routine testing and benchmarking.

- PQMagic-std could also be compiled via provided Makefile.

#### Hygon

- For ML-KEM, Kyber, ML-DSA, SLH-DSA, Dilithium, Aigis-sig and SPHINCS-Alpha.
  - goto algorithm's directory.
  - Use command `TARGET_HYGON=1 make all`.
  - The `test` folder contains test binary files and speed bench files.

#### Unix-like

- ML-KEM
  - Goto ML-KEM directory.
  - Use command `make all`, or optionally compile with command `make test` and `make speed`.
  - Then `test` folder contains test binary files and speed test file for ML-KEM.
- Kyber
  - Goto Kyber directory.
  - Use command `make all`, or optionally compile with command `make test` and `make speed`.
  - Then `test` folder contains test binary files and speed test file for Kyber.
- Aigis-enc
  - Goto Aigis-enc directory.
  - Use command `make all`, or optionally compile with command `make test` and `make speed`.
  - Then `test` folder contains test binary files and speed test file for Aigis-enc.
- ML-DSA
  - Goto ML-DSA directory.
  - Use command `make all`, or optionally compile with command `make test` and `make speed`.
  - Then `test` folder contains test binary files and speed test file for ML-DSA.
- SLH-DSA
  - Goto SLH-DSA directory.
  - Use command `make all`, or optionally compile with command `make test` and `make speed`.
  - Then `test` folder contains test binary files and speed test file for SLH-DSA.
- Dilithium
  - Goto Dilithium directory.
  - Use command `make all`, or optionally compile with command `make test` and `make speed`.
  - Then `test` folder contains test binary files and speed test file for Dilithium.
- Aigis-sig
  - Goto Aigis-sig directory.
  - Use command `make all`, or optionally compile with command `make test` and `make speed`.
  - Then `test` folder contains test binary files and speed test file for Aigis-sig.
- SPHINCS-Alpha
  - Goto SPHINCS-Alpha directory.
  - Use command `make all`, or optionally compile with command `make test` and `make speed`.
  - Then `test` folder contains test binary files and speed test file for SPHINCS-Alpha.

#### Windows

- For Visual Studio.
  - Put all source code into Visual Studio.
  - For **ML-KEM**, set `test_ml_kem.c` as main file and compile, you can get ML-KEM-512 test binary.
    - Note that: files in test folder should be excluded.
    - If you want to run ML-KEM-768/1024, then goto `params.h` and change `ML_KEM_MODE` as 768/1024.
  - For **Kyber**, set `PQCgenKAT_kem.c` as main file and compile, you can get Kyber2 test binary.
    - Note that: files in test folder should be excluded.
    - If you want to run Kyber3/4, then goto `params.h` and change `KYBER_K` as 3/4.
  - For **Aigis-enc**, set `test/test_aigis_enc.c` as main file and compile, you can get Aigis-enc-2 test binary.
    - Note that: files in test folder should be excluded.
    - If you want to run Aigis-enc-1/3/4, then goto `config.h` and change `AIGIS_ENC_MODE` as 1/3/4.
  - For **ML-DSA**, set `test/test_ml_dsa.c` as main file and compile, you can get ML-DSA-44 test binary.
    - Note that: files in test folder should be excluded.
    - If you want to run ML-DSA-65/87, then goto `params.h` and change `ML_DSA_MODE` as 65/87.
  - For **SLH-DSA**, set `test/test_spx.c` as main file and compile, you can get test binary.
    - Note that: files in test folder should be excluded.
    - If you want to run with other modes, then goto `Makefile` and change `SLH_DSA_MODE`.
  - For **Dilithium**, set `test/test_dilithium.c` as main file and compile, you can get Dilithium2 test binary.
    - Note that: files in test folder should be excluded.
    - If you want to run Dilithium3/5, then goto `params.h` and change `DILITHIUM_MODE` as 3/5.
  - For **Aigis-sig**, set `test/test_aigis.c` as main file and compile, you can get Aigis-sig2 test binary.
    - Note that: files in test folder should be excluded.
    - If you want to run Aigis-sig1/3, then goto `params.h` and change `PARAMS` as 1/3.
  - For **SPHINCS-Alpha**, set `test/test_spx_a.c` as main file and compile, you can get test binary.
    - Note that: files in test folder should be excluded.
    - If you want to run with other modes, then goto `Makefile` and change `SPHINCS_A_MODE`.
  - For **ML-KEM, Kyber, Aigis-enc, ML-DSA, SLH-DSA, Dilithium,  Aigis-sig and SPHINCS-Alpha**, set `test/test_speed.c` as main file and compile, you can get corresponding speed test binary.
    - If you want to run other security level algorithm, then also change the macro in `config.h/params.h/Makefile` as mentioned above.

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
