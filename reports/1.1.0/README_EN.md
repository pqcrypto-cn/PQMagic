# PQMagic v1.1.0 Test and Compatibility Report

[简体中文](README.md) | English

> **Note**: This report records the build, parameter-trimming, dual hash-backend switching, full 14-algorithm (113 parameter sets) KAT and correctness testing, macOS benchmark measurements, `v1.0.0` → `1.1.0` API compatibility audit, side-channel assembly/timing checks, and static analysis / compiler warning / ASan+UBSan scan results executed for `v1.1.0`. Every item marked `PASS` was compiled and executed end-to-end.

---

## 1. Test Baseline and Environment

| Item | Details |
| --- | --- |
| Target version | `v1.1.0` |
| Tested commits | GitHub `main` (`2288eb0`) / Gitee `master` (`6c9ce83`) (identical Git tree hash: `fadc357`) |
| Compatibility baseline | `v1.0.0` (GitHub `0e24e67`, source-identical to Gitee `ba173ce`) |
| Test dates | 2026-12-18 (12-algorithm SHAKE full run & dual-hash verification), 2026-12-21 (`SLH-DSA` / `SPHINCS-Alpha`, original 6 lattice algorithms SM3 full KAT, Apple M4 Max benchmark, side-channel assembly/timing, static analysis & full ASan/UBSan) |
| Hardware / OS | Apple M4 Max (`arm64` / macOS) |
| Compiler | AppleClang `16.0.0.16000026` (2026-12-18) / AppleClang `21.0.0.21000503` (2026-12-21), C11 / Release |
| Build & test tools | CMake `3.31.5`, Python `3.14.7`, OpenSSL `4.0.3`, zlib `1.2.12`, GMP |

### Summary

| Test Area | Scope | Result | Duration |
| --- | --- | --- | --- |
| CMake version & shared-library chain | `CMakeLists.txt`, `pqmagic_config.h`, `libpqmagic_std.1.1.0.dylib` | **PASS** | — |
| 6 new reference algorithms `*_MODES` trimming | Non-default / mixed-separator subset across all 6 reference schemes (11 parameter sets + fixtures) | **23 / 23 PASS** | 34.27 s |
| CMake edge cases & invalid-input checks | Standalone `QIMEN-PIKE`; invalid/empty modes & invalid hash configuration rejection | **PASS** | — |
| 6 reference algorithms dual hash (`USE_SM3=ON`) | All 38 reference parameter sets + `ML-KEM-768` + `COMPILE_COMPONENT_LIBRARY=ON` | **79 / 79 PASS** | 160.32 s |
| 6 reference algorithms dual hash (`USE_SHAKE=ON`) | All 38 reference parameter sets + `ML-KEM-768` + `COMPILE_COMPONENT_LIBRARY=ON` | **79 / 79 PASS** | 160.58 s |
| Default `USE_SHAKE=ON` zero-flag build | No hash flags passed + `ML-KEM-768` / `Aigis-Enc+-1` / `ReSolveD-alpha-160f` | **7 / 7 PASS** | 1.67 s |
| 12 hash-controlled algorithms full KAT (default `USE_SHAKE=ON`) | 12 algorithms, 57 parameter sets + `kat_fixture_integrity` | **58 / 58 PASS** | 78.85 s (real) |
| 12 hash-controlled algorithms full correctness (default `USE_SHAKE=ON`) | 12 algorithms, 57 parameter sets | **57 / 57 PASS** | 7.97 s (real) |
| `SLH-DSA` / `SPHINCS-Alpha` full KAT | All 56 parameter sets + `kat_fixture_integrity` | **57 / 57 PASS** | 79.06 s (real) |
| `SLH-DSA` / `SPHINCS-Alpha` full correctness | All 56 parameter sets | **56 / 56 PASS** | 3.72 s (real) |
| Original 6 lattice algorithms SM3 full KAT (`-DUSE_SM3=ON`) | All 19 `sm3-*.txt` vectors (`ML-KEM`/`Kyber`/`Aigis-Enc`/`ML-DSA`/`Dilithium`/`Aigis-Sig`) + fixtures | **20 / 20 PASS** | 0.10 s (real) |
| Original 6 lattice algorithms SM3 full correctness (`-DUSE_SM3=ON`) | All 19 parameter sets across the 6 lattice algorithms | **19 / 19 PASS** | 1.92 s (real) |
| macOS benchmark (`pqmagic_bench --duration 0.5`) | All 14 algorithms, 113 parameter sets (default `USE_SHAKE=ON`, Apple M4 Max `PMU`) | **113 / 113 PASS** | 4m 07s (incl. build) |
| `v1.0.0` → `1.1.0` API compatibility audit | All public headers under `include/`, CMake options & behavioral changes | **Completed (4 notable changes)** | — |
| Side-channel assembly & statistical timing check | ARM64 `-O3` asm of 8 lattice schemes (20 files) + Welch's t-test on 5 KEMs (50,000 samples/class) | **PASS (see Section 7 scope)** | ~13 s (timing) |
| Zero-warning build, Clang Static Analyzer & full ASan/UBSan | 0 warnings across all 113 parameter sets + 25 files `cc --analyze` + all 113 sets ASan/UBSan | **227 / 227 PASS (0 warnings / 0 Sanitizer errors)** | 34 s (build) + 223.46 s (12 workers) |

---

## 2. CMake Build, Versioned Library Chain, and Mode Trimming

### 1. Version Macros and Versioned Shared Libraries
- Compiled a standalone C11 program including `include/pqmagic_config.h` and verified:
  - `PQMAGIC_VERSION_MAJOR == 1`, `PQMAGIC_VERSION_MINOR == 1`, `PQMAGIC_VERSION_PATCH == 0`, `PQMAGIC_VERSION_STRING == "1.1.0"`.
- Verified versioned build artifacts and symlink chain:
  - `libpqmagic_std.1.1.0.dylib`
  - `libpqmagic_std.1.dylib -> libpqmagic_std.1.1.0.dylib`
  - `libpqmagic_std.dylib -> libpqmagic_std.1.dylib`
  - `libpqmagic_std.a`
- Full default CMake configuration generates all **113** algorithm targets (`cli/targets.txt`).

### 2. `*_MODES` Trimming Verification for the 6 New Reference Algorithms
Built a trimmed subset using non-first modes, mixed case, and mixed `-`/`_` separators:

```sh
cmake -S . -B build-trimmed \
  -DENABLE_ML_KEM=OFF -DENABLE_KYBER=OFF -DENABLE_AIGIS_ENC=OFF \
  -DENABLE_ML_DSA=OFF -DENABLE_DILITHIUM=OFF -DENABLE_AIGIS_SIG=OFF \
  -DENABLE_SLH_DSA=OFF -DENABLE_SPHINCS_A=OFF \
  -DAIGIS_ENC_PLUS_MODES="2;3" \
  -DAIGIS_SIG_PLUS_MODES="2" \
  -DNEV_MODES="1024-3329;512_769" \
  -DNEV_AKE_MODES="1024-1409;2048_769" \
  -DQIMEN_PIKE_MODES="ngcc-1;NGCC_2" \
  -DRESOLVED_ALPHA_MODES="160f;256s"
```

- `pqmagic_test --list` reported the exact requested subset (`aigis-enc-plus: 2, 3`, `aigis-sig-plus: 2`, `nev: 1024-3329, 512-769`, `nev-ake: 1024-1409, 2048-769`, `qimen-pike: ngcc-1, ngcc-2`, `resolved-alpha: 160f, 256s`).
- `pqmagic_test` passed all correctness and KAT checks: **`23 passed, 0 failed | 34.27 s`**, verifying parameter index mapping for trimmed `NEV` (`PARAMS=8, 10`) and `NEV-AKE` (`PARAMS=5, 9`) subsets.

### 3. Edge Cases and Invalid Configuration Checks

| Case | CMake Flags | Expected Behavior | Result |
| --- | --- | --- | --- |
| Standalone `QIMEN-PIKE` | All other 13 algorithms `OFF`, `-DQIMEN_PIKE_MODES=ngcc-3` | Configures cleanly (verifies `PQMagicReference.cmake` inclusion) | **PASS** |
| Invalid mode value | `-DAIGIS_ENC_PLUS_MODES=99` | Fails at configure time listing valid modes `1;2;3` | **PASS** |
| Empty mode list | `-DNEV_MODES=""` | Fails at configure time with `NEV_MODES must not be empty` | **PASS** |
| Invalid `QIMEN-PIKE` mode | `-DQIMEN_PIKE_MODES=ngcc-9` | Fails at configure time listing `ngcc-1;ngcc-2;ngcc-3` | **PASS** |
| Default hash off without SM3 | `-DUSE_SHAKE=OFF` | Fails at configure time with `Choose hash mode by -DUSE_SHAKE=ON or -DUSE_SM3=ON` | **PASS** |

---

## 3. Unified Top-Level Hash Backend Control (`USE_SM3` / `USE_SHAKE`)

### 1. Dual-Mode Full Build and Tests (with `COMPILE_COMPONENT_LIBRARY=ON`)
Built and ran `pqmagic_test` on all 38 parameter sets of the 6 reference implementations plus `ML-KEM-768` under both `-DUSE_SM3=ON` and `-DUSE_SHAKE=ON`:

| Algorithm | `USE_SM3=ON` (CORRECT / KAT) | `USE_SHAKE=ON` (CORRECT / KAT) | Result |
| --- | --- | --- | --- |
| `aigis-enc-plus` | `3/3` / `3/3` | `3/3` / `3/3` | **PASS** |
| `aigis-sig-plus` | `3/3` / `3/3` | `3/3` / `3/3` | **PASS** |
| `nev` | `12/12` / `12/12` | `12/12` / `12/12` | **PASS** |
| `nev-ake` | `9/9` / `9/9` | `9/9` / `9/9` | **PASS** |
| `qimen-pike` | `3/3` / `3/3` | `3/3` / `3/3` | **PASS** |
| `resolved-alpha` | `8/8` / `8/8` | `8/8` / `8/8` | **PASS** |
| `ml-kem` (`768` control) | `1/1` / `1/1` | `1/1` / `1/1` | **PASS** |
| `common` (fixtures) | `-` / `1/1` | `-` / `1/1` | **PASS** |
| **Total** | **79 passed, 0 failed (160.32 s)** | **79 passed, 0 failed (160.58 s)** | **PASS** |

### 2. Object-File Symbol Verification (`nm -u`)
Inspected undefined/linked symbols in compiled `.o` files across both builds to confirm actual backend switching:

| Algorithm (Object File) | Backend Linked under `USE_SM3=ON` | Backend Linked under `USE_SHAKE=ON` |
| --- | --- | --- |
| `Aigis-Enc+` (`hashkdf.c.o`) | `pseudoXOF`, `pseudohash`, `sm3hash` (`USE_NICCS_API`) | `sha3_{128,256,512,1024}`, `shake{128,256,512}*` (`USE_SHA3`) |
| `Aigis-Sig+` (`hashkdf.c.o`) | `pseudoXOF`, `pseudohash`, `sm3hash` (`USE_ICCS`) | `sha3_{256,512,1024}`, `shake{128,256,512}*` (`USE_SHA3`) |
| `NEV` (`hashkdf.c.o`) | `pseudoXOF`, `pseudohash`, `sm3hash` (`USE_ICCS`) | `sha3_{128,256,512,1024}`, `shake{128,256,512}*` (`USE_SHA3`) |
| `NEV-AKE` (`hashkdf.c.o`) | `pseudoXOF`, `pseudohash`, `sm3hash` (`USE_ICCS`) | `sha3_{128,256,512,1024}`, `shake{128,256,512}*` (`USE_SHA3`) |
| `QIMEN-PIKE` (`pike_hash.c.o`) | Inlined `sm3_compress` (`PIKE_XOF_BACKEND=2`, no SHAKE calls) | `SHAKE256`, `shake256_*` (`PIKE_XOF_BACKEND=1`) |
| `ReSolveD-alpha` (`random_oracle.c.o`) | Inlined `iccs_sm3` (`XOF_PSEUDO`, no Keccak calls) | `Keccak_Hash{Initialize,Update,Final,Squeeze}[times4]` (`WITH_KECCAK_X4`) |

### 3. Default `USE_SHAKE=ON` Verification
- Configuring without `-DUSE_*` prints `-- Hash Component: SHAKE`; building `ML-KEM-768`, `Aigis-Enc+-1`, and `ReSolveD-alpha-160f` passed `pqmagic_test`: **`7 passed, 0 failed | 1.67 s`**.
- Configuring with `-DUSE_SM3=ON` prints `-- Hash Component: SM3`.

---

## 4. Full 14-Algorithm KAT and Correctness Tests

### 1. Default `USE_SHAKE=ON` (All 14 Algorithms, 113 Parameter Sets)
Executed in two parallel batches covering all **14 algorithms, 113 parameter sets**, and `kat_fixture_integrity`:

```sh
# Batch 1: 12 hash-controlled algorithms (57 parameter sets)
cmake -S . -B build-kat-shake -DENABLE_SLH_DSA=OFF -DENABLE_SPHINCS_A=OFF
cmake --build build-kat-shake -j
ctest --test-dir build-kat-shake -L kat -j 8 --output-on-failure
ctest --test-dir build-kat-shake -L correctness -j 8 --output-on-failure

# Batch 2: SLH-DSA and SPHINCS-Alpha (56 parameter sets: SM3 / SHA2 / SHAKE x robust / simple)
cmake -S . -B build-hash-sigs \
  -DENABLE_ML_KEM=OFF -DENABLE_KYBER=OFF -DENABLE_AIGIS_ENC=OFF \
  -DENABLE_AIGIS_ENC_PLUS=OFF -DENABLE_NEV=OFF -DENABLE_QIMEN_PIKE=OFF -DENABLE_NEV_AKE=OFF \
  -DENABLE_ML_DSA=OFF -DENABLE_DILITHIUM=OFF -DENABLE_AIGIS_SIG=OFF \
  -DENABLE_AIGIS_SIG_PLUS=OFF -DENABLE_RESOLVED_ALPHA=OFF \
  -DENABLE_SLH_DSA=ON -DENABLE_SPHINCS_A=ON
cmake --build build-hash-sigs -j
ctest --test-dir build-hash-sigs -L kat -j 12 --output-on-failure
ctest --test-dir build-hash-sigs -L correctness -j 12 --output-on-failure
```

| Algorithm | Parameter Sets | KAT Vector Source | KAT (`ctest -L kat`) | Correctness (`ctest -L correctness`) |
| --- | :---: | --- | :---: | :---: |
| `ml-kem` | 3 (`512, 768, 1024`) | FIPS 202 / SHAKE (`ml-kem/fips202-*.txt`) | 3 / 3 **PASS** | 3 / 3 **PASS** |
| `kyber` | 3 (`2, 3, 4`) | FIPS 202 / SHAKE (`kyber/fips202-*.txt`) | 3 / 3 **PASS** | 3 / 3 **PASS** |
| `aigis-enc` | 4 (`1, 2, 3, 4`) | FIPS 202 / SHAKE (`aigis-enc/fips202-*.txt`) | 4 / 4 **PASS** | 4 / 4 **PASS** |
| `ml-dsa` | 3 (`44, 65, 87`) | FIPS 202 / SHAKE (`ml-dsa/fips202-*.txt`) | 3 / 3 **PASS** | 3 / 3 **PASS** |
| `dilithium` | 3 (`2, 3, 5`) | FIPS 202 / SHAKE (`dilithium/fips202-*.txt`) | 3 / 3 **PASS** | 3 / 3 **PASS** |
| `aigis-sig` | 3 (`1, 2, 3`) | FIPS 202 / SHAKE (`aigis-sig/fips202-*.txt`) | 3 / 3 **PASS** | 3 / 3 **PASS** |
| `aigis-enc-plus` | 3 (`1, 2, 3`) | NGCC SM3 KAT (isolated SM3 target) | 3 / 3 **PASS** | 3 / 3 **PASS** (SHAKE lib) |
| `aigis-sig-plus` | 3 (`1, 2, 3`) | NGCC SM3 KAT (isolated SM3 target) | 3 / 3 **PASS** | 3 / 3 **PASS** (SHAKE lib) |
| `nev` | 12 (all modes) | NGCC SM3 KAT (isolated SM3 target) | 12 / 12 **PASS** | 12 / 12 **PASS** (SHAKE lib) |
| `nev-ake` | 9 (all modes) | NGCC SM3 KAT (isolated SM3 target) | 9 / 9 **PASS** | 9 / 9 **PASS** (SHAKE lib) |
| `qimen-pike` | 3 (`ngcc-1, ngcc-2, ngcc-3`) | NGCC SM3 KAT (isolated SM3 target) | 3 / 3 **PASS** | 3 / 3 **PASS** (SHAKE lib) |
| `resolved-alpha` | 8 (`160/256/384/512` × `f/s`) | NGCC SM3 KAT (isolated SM3 target) | 8 / 8 **PASS** | 8 / 8 **PASS** (SHAKE lib) |
| `slh-dsa` | 28 (SM3 128 + SHA2/SHAKE 128/192/256 × f/s × robust/simple) | NIST ACVP FIPS 205 (12) + PQMagic SM3/robust (16) | 28 / 28 **PASS** | 28 / 28 **PASS** |
| `sphincs-a` | 28 (SM3 128 + SHA2/SHAKE 128/192/256 × f/s × robust/simple) | NIST SPHINCS-Alpha (12) + PQMagic SM3/robust (16) | 28 / 28 **PASS** | 28 / 28 **PASS** |
| `common` (`kat_fixture_integrity`) | 1 | `test_vectors/SHA256SUMS` verification | 1 / 1 **PASS** | — |
| **Total (deduplicated)** | **113 parameter sets** | — | **114 / 114 PASS** (Batch 1: 58/58 in 78.85 s; Batch 2: 57/57 in 79.06 s) | **113 / 113 PASS** (Batch 1: 57/57 in 7.97 s; Batch 2: 56/56 in 3.72 s) |

> **Note**: Saved KAT fixtures for the 6 reference implementations correspond to their NGCC SM3 submissions; under default `USE_SHAKE=ON` builds, their KAT targets compile isolated SM3 translation units to verify saved vectors while correctness tests exercise the compiled `USE_SHAKE=ON` library directly.

### 2. Original 6 Lattice Algorithms Full SM3 Regression (`-DUSE_SM3=ON`, All 19 `sm3-*.txt` Vectors)

```sh
cmake -S . -B build-lattice-sm3 -DUSE_SM3=ON \
  -DENABLE_AIGIS_ENC_PLUS=OFF -DENABLE_NEV=OFF -DENABLE_QIMEN_PIKE=OFF \
  -DENABLE_NEV_AKE=OFF -DENABLE_AIGIS_SIG_PLUS=OFF -DENABLE_RESOLVED_ALPHA=OFF \
  -DENABLE_SLH_DSA=OFF -DENABLE_SPHINCS_A=OFF
cmake --build build-lattice-sm3 -j
ctest --test-dir build-lattice-sm3 -L kat -j 12 --output-on-failure
ctest --test-dir build-lattice-sm3 -L correctness -j 12 --output-on-failure
```

| Algorithm | Parameter Sets | SM3 KAT (`sm3-*.txt`) | SM3 Correctness |
| --- | --- | :---: | :---: |
| `ml-kem` | `512, 768, 1024` | 3 / 3 **PASS** | 3 / 3 **PASS** |
| `kyber` | `2, 3, 4` | 3 / 3 **PASS** | 3 / 3 **PASS** |
| `aigis-enc` | `1, 2, 3, 4` | 4 / 4 **PASS** | 4 / 4 **PASS** |
| `ml-dsa` | `44, 65, 87` | 3 / 3 **PASS** | 3 / 3 **PASS** |
| `dilithium` | `2, 3, 5` | 3 / 3 **PASS** | 3 / 3 **PASS** |
| `aigis-sig` | `1, 2, 3` | 3 / 3 **PASS** | 3 / 3 **PASS** |
| `common` (`kat_fixture_integrity`) | `SHA256SUMS` | 1 / 1 **PASS** | — |
| **Total** | **19 parameter sets** | **20 / 20 PASS (0.10 s real / 0.50 s proc)** | **19 / 19 PASS (1.92 s real / 12.53 s proc)** |

Combined with the Section 3 `USE_SM3=ON` results (38 reference parameter sets) and full `SLH-DSA` / `SPHINCS-Alpha` tests above, **100% of saved KAT vectors and correctness tests across both SM3 and SHAKE configurations passed**.

---

## 5. macOS (Apple M4 Max) Performance Benchmark (`pqmagic_bench`)

- **Environment**: Apple M4 Max (`arm64` / macOS 27.3), AppleClang `21.0.0.21000503` (Release / `-O3 -march=native`), default `USE_SHAKE=ON`.
- **Command**: `./pqmagic_bench --duration 0.5` (single-threaded sequential run; 1 warmup excluded per operation, at least 0.5 s measurement per operation; 32-byte messages for signatures; cycle source `PMU` via `proc_pid_rusage`).
- **Result**: **113 / 113 parameter sets completed, 0 failed** (4m 07s total including build).

### 1. KEM Algorithms (28 Parameter Sets)

| Algorithm | Parameter | KeyGen | Encaps | Decaps |
| --- | --- | ---: | ---: | ---: |
| `kyber` | `512` | 13.89 us (54.0K cyc) | 16.60 us (67.3K cyc) | 19.11 us (76.8K cyc) |
| `kyber` | `768` | 22.48 us (91.5K cyc) | 26.00 us (105.0K cyc) | 29.20 us (118.1K cyc) |
| `kyber` | `1024` | 35.70 us (143.2K cyc) | 38.34 us (154.6K cyc) | 42.61 us (171.8K cyc) |
| `ml-kem` | `512` | 13.18 us (53.6K cyc) | 15.42 us (62.3K cyc) | 19.73 us (79.9K cyc) |
| `ml-kem` | `768` | 22.41 us (91.8K cyc) | 24.27 us (99.1K cyc) | 30.44 us (124.2K cyc) |
| `ml-kem` | `1024` | 34.82 us (142.2K cyc) | 36.12 us (146.8K cyc) | 43.83 us (179.4K cyc) |
| `aigis-enc` | `1` | 13.79 us (56.6K cyc) | 21.43 us (87.8K cyc) | 24.55 us (100.5K cyc) |
| `aigis-enc` | `2` | 21.32 us (87.3K cyc) | 28.88 us (118.0K cyc) | 33.13 us (135.8K cyc) |
| `aigis-enc` | `3` | 21.50 us (88.1K cyc) | 29.02 us (119.2K cyc) | 33.17 us (135.6K cyc) |
| `aigis-enc` | `4` | 33.82 us (137.2K cyc) | 43.64 us (178.3K cyc) | 48.74 us (199.9K cyc) |
| `aigis-enc-plus` | `1` | 12.52 us (51.7K cyc) | 17.50 us (71.6K cyc) | 22.82 us (93.7K cyc) |
| `aigis-enc-plus` | `2` | 23.87 us (98.3K cyc) | 36.81 us (150.4K cyc) | 50.20 us (205.5K cyc) |
| `aigis-enc-plus` | `3` | 53.02 us (218.3K cyc) | 84.25 us (344.9K cyc) | 117.85 us (482.9K cyc) |
| `nev` | `512-769-c` | 4.94 us (21.2K cyc) | 3.64 us (15.3K cyc) | 3.69 us (15.4K cyc) |
| `nev` | `1024-769-c` | 8.73 us (36.7K cyc) | 6.98 us (29.3K cyc) | 8.30 us (34.8K cyc) |
| `nev` | `2048-769-c` | 24.00 us (99.9K cyc) | 16.66 us (68.8K cyc) | 19.58 us (81.6K cyc) |
| `nev` | `512-1409` | 5.60 us (23.4K cyc) | 4.47 us (18.7K cyc) | 4.16 us (17.3K cyc) |
| `nev` | `1024-1409` | 10.94 us (45.6K cyc) | 7.73 us (31.9K cyc) | 8.76 us (36.3K cyc) |
| `nev` | `2048-1409` | 197.32 us (823.9K cyc) | 103.68 us (432.4K cyc) | 107.03 us (444.2K cyc) |
| `nev` | `512-3329` | 6.56 us (28.0K cyc) | 5.25 us (21.8K cyc) | 4.44 us (18.3K cyc) |
| `nev` | `1024-3329` | 10.34 us (43.4K cyc) | 8.28 us (34.5K cyc) | 7.94 us (32.9K cyc) |
| `nev` | `2048-3329` | 26.63 us (111.2K cyc) | 20.34 us (83.8K cyc) | 19.09 us (79.0K cyc) |
| `nev` | `512-769` | 4.93 us (21.3K cyc) | 18.87 us (80.3K cyc) | 19.07 us (81.1K cyc) |
| `nev` | `1024-769` | 8.86 us (37.1K cyc) | 43.21 us (182.5K cyc) | 45.16 us (188.5K cyc) |
| `nev` | `2048-769` | 23.97 us (99.7K cyc) | 101.37 us (425.2K cyc) | 104.93 us (441.3K cyc) |
| `qimen-pike` | `ngcc-1` | 39.19 ms (160.22M cyc) | 14.77 ms (60.26M cyc) | 23.35 ms (95.06M cyc) |
| `qimen-pike` | `ngcc-2` | 143.82 ms (583.62M cyc) | 57.46 ms (233.14M cyc) | 89.93 ms (369.01M cyc) |
| `qimen-pike` | `ngcc-3` | 1382.33 ms (5.65G cyc) | 468.48 ms (1.90G cyc) | 736.72 ms (3.00G cyc) |

### 2. KEX Algorithms (9 Parameter Sets)

| Algorithm | Parameter | KeyGen-Pair | Init | Response | Derive |
| --- | --- | ---: | ---: | ---: | ---: |
| `nev-ake` | `512-769-c` | 10.56 us (46.3K cyc) | 7.48 us (31.9K cyc) | 29.61 us (124.8K cyc) | 9.95 us (41.4K cyc) |
| `nev-ake` | `1024-769-c` | 16.31 us (69.9K cyc) | 12.78 us (54.0K cyc) | 66.24 us (279.0K cyc) | 23.94 us (99.3K cyc) |
| `nev-ake` | `2048-769-c` | 39.41 us (166.1K cyc) | 29.96 us (126.1K cyc) | 168.96 us (706.6K cyc) | 69.98 us (290.9K cyc) |
| `nev-ake` | `512-1409` | 11.36 us (49.2K cyc) | 8.48 us (36.2K cyc) | 17.31 us (71.2K cyc) | 11.14 us (45.9K cyc) |
| `nev-ake` | `1024-1409` | 20.56 us (87.8K cyc) | 15.56 us (65.7K cyc) | 34.90 us (143.1K cyc) | 25.91 us (106.0K cyc) |
| `nev-ake` | `2048-1409` | 381.68 us (1.61M cyc) | 288.63 us (1.21M cyc) | 351.51 us (1.47M cyc) | 165.04 us (688.0K cyc) |
| `nev-ake` | `512-769` | 10.88 us (46.5K cyc) | 23.40 us (96.9K cyc) | 61.45 us (256.0K cyc) | 26.26 us (109.6K cyc) |
| `nev-ake` | `1024-769` | 16.32 us (70.2K cyc) | 49.62 us (206.9K cyc) | 139.70 us (588.4K cyc) | 61.49 us (255.9K cyc) |
| `nev-ake` | `2048-769` | 39.35 us (166.0K cyc) | 114.47 us (482.7K cyc) | 343.20 us (1.44M cyc) | 159.37 us (667.2K cyc) |

### 3. Lattice and VOLEitH Signature Algorithms (20 Parameter Sets)

| Algorithm | Parameter | KeyGen | Sign | Verify |
| --- | --- | ---: | ---: | ---: |
| `dilithium` | `2` | 33.65 us (139.5K cyc) | 62.12 us (254.3K cyc) | 36.65 us (151.7K cyc) |
| `dilithium` | `3` | 65.94 us (272.5K cyc) | 322.13 us (1.34M cyc) | 59.86 us (249.5K cyc) |
| `dilithium` | `5` | 95.05 us (393.7K cyc) | 198.46 us (809.3K cyc) | 97.97 us (405.5K cyc) |
| `ml-dsa` | `44` | 33.57 us (139.8K cyc) | 86.77 us (361.3K cyc) | 36.89 us (152.4K cyc) |
| `ml-dsa` | `65` | 64.35 us (271.8K cyc) | 463.12 us (1.89M cyc) | 60.44 us (250.1K cyc) |
| `ml-dsa` | `87` | 93.88 us (390.5K cyc) | 256.22 us (1.07M cyc) | 98.53 us (405.4K cyc) |
| `aigis-sig` | `1` | 31.38 us (130.6K cyc) | 55.38 us (228.3K cyc) | 30.97 us (127.8K cyc) |
| `aigis-sig` | `2` | 50.23 us (208.0K cyc) | 756.06 us (3.14M cyc) | 45.82 us (189.4K cyc) |
| `aigis-sig` | `3` | 66.77 us (277.8K cyc) | 264.53 us (1.09M cyc) | 63.23 us (261.0K cyc) |
| `aigis-sig-plus` | `1` | 26.18 us (108.9K cyc) | 81.92 us (338.3K cyc) | 24.31 us (100.5K cyc) |
| `aigis-sig-plus` | `2` | 65.25 us (272.2K cyc) | 330.78 us (1.37M cyc) | 67.74 us (277.2K cyc) |
| `aigis-sig-plus` | `3` | 183.04 us (755.8K cyc) | 622.79 us (2.60M cyc) | 206.00 us (849.0K cyc) |
| `resolved-alpha` | `160f` | 1217.17 us (5.11M cyc) | 63.91 ms (265.06M cyc) | 59.19 ms (250.03M cyc) |
| `resolved-alpha` | `160s` | 1206.23 us (5.07M cyc) | 467.94 ms (1.96G cyc) | 462.57 ms (1.94G cyc) |
| `resolved-alpha` | `256f` | 2709.13 us (11.31M cyc) | 145.46 ms (609.09M cyc) | 139.26 ms (580.34M cyc) |
| `resolved-alpha` | `256s` | 2702.10 us (11.28M cyc) | 1335.86 ms (5.58G cyc) | 1324.38 ms (5.56G cyc) |
| `resolved-alpha` | `384f` | 7123.03 us (29.41M cyc) | 403.65 ms (1.68G cyc) | 387.50 ms (1.62G cyc) |
| `resolved-alpha` | `384s` | 7144.26 us (29.47M cyc) | 3563.91 ms (14.82G cyc) | 3564.46 ms (14.80G cyc) |
| `resolved-alpha` | `512f` | 7526.12 us (30.79M cyc) | 86.56 ms (367.09M cyc) | 75.41 ms (322.41M cyc) |
| `resolved-alpha` | `512s` | 7397.60 us (30.67M cyc) | 400.97 ms (1.68G cyc) | 380.69 ms (1.59G cyc) |

### 4. Hash-Based Signatures Summary (28 `simple` variants; all 56 incl. `robust` in raw output below)

| Algorithm | Parameter | KeyGen | Sign | Verify |
| --- | --- | ---: | ---: | ---: |
| `slh-dsa` | `sm3-128f-simple` | 785.08 us (3.32M cyc) | 19.35 ms (83.45M cyc) | 1123.73 us (4.68M cyc) |
| `slh-dsa` | `sm3-128s-simple` | 50.38 ms (216.91M cyc) | 373.89 ms (1.59G cyc) | 383.98 us (1.64M cyc) |
| `slh-dsa` | `sha2-128f-simple` | 586.07 us (2.50M cyc) | 13.79 ms (58.42M cyc) | 820.26 us (3.44M cyc) |
| `slh-dsa` | `sha2-128s-simple` | 37.34 ms (159.77M cyc) | 282.49 ms (1.21G cyc) | 290.17 us (1.24M cyc) |
| `slh-dsa` | `sha2-192f-simple` | 860.93 us (3.64M cyc) | 22.37 ms (95.40M cyc) | 1218.75 us (5.14M cyc) |
| `slh-dsa` | `sha2-192s-simple` | 55.24 ms (233.50M cyc) | 503.23 ms (2.14G cyc) | 416.30 us (1.77M cyc) |
| `slh-dsa` | `sha2-256f-simple` | 2253.66 us (9.64M cyc) | 47.59 ms (196.09M cyc) | 1209.26 us (5.14M cyc) |
| `slh-dsa` | `sha2-256s-simple` | 36.29 ms (153.53M cyc) | 449.34 ms (1.90G cyc) | 622.26 us (2.66M cyc) |
| `slh-dsa` | `shake-128f-simple` | 715.85 us (2.94M cyc) | 16.83 ms (68.59M cyc) | 992.78 us (4.06M cyc) |
| `slh-dsa` | `shake-128s-simple` | 45.93 ms (187.09M cyc) | 349.69 ms (1.42G cyc) | 338.54 us (1.38M cyc) |
| `slh-dsa` | `shake-192f-simple` | 1068.91 us (4.35M cyc) | 27.70 ms (113.05M cyc) | 1481.09 us (6.06M cyc) |
| `slh-dsa` | `shake-192s-simple` | 68.37 ms (278.66M cyc) | 614.64 ms (2.51G cyc) | 537.03 us (2.19M cyc) |
| `slh-dsa` | `shake-256f-simple` | 2859.87 us (11.66M cyc) | 57.63 ms (234.59M cyc) | 1498.24 us (6.14M cyc) |
| `slh-dsa` | `shake-256s-simple` | 46.08 ms (186.38M cyc) | 547.07 ms (2.22G cyc) | 756.61 us (3.08M cyc) |
| `sphincs-a` | `sm3-128f-simple` | 691.79 us (2.95M cyc) | 19.02 ms (80.94M cyc) | 988.38 us (4.20M cyc) |
| `sphincs-a` | `sm3-128s-simple` | 35.41 ms (149.07M cyc) | 376.45 ms (1.61G cyc) | 1317.56 us (5.64M cyc) |
| `sphincs-a` | `sha2-128f-simple` | 533.34 us (2.26M cyc) | 13.88 ms (58.03M cyc) | 717.33 us (3.04M cyc) |
| `sphincs-a` | `sha2-128s-simple` | 26.83 ms (112.85M cyc) | 277.68 ms (1.18G cyc) | 993.28 us (4.20M cyc) |
| `sphincs-a` | `sha2-192f-simple` | 1125.40 us (4.78M cyc) | 22.12 ms (94.05M cyc) | 591.90 us (2.52M cyc) |
| `sphincs-a` | `sha2-192s-simple` | 41.18 ms (174.53M cyc) | 493.85 ms (2.07G cyc) | 1519.86 us (6.43M cyc) |
| `sphincs-a` | `sha2-256f-simple` | 2216.43 us (9.44M cyc) | 45.52 ms (193.88M cyc) | 1231.13 us (5.25M cyc) |
| `sphincs-a` | `sha2-256s-simple` | 27.74 ms (116.60M cyc) | 387.20 ms (1.63G cyc) | 2469.05 us (10.45M cyc) |
| `sphincs-a` | `shake-128f-simple` | 655.42 us (2.65M cyc) | 16.64 ms (67.81M cyc) | 854.83 us (3.51M cyc) |
| `sphincs-a` | `shake-128s-simple` | 32.56 ms (133.36M cyc) | 342.23 ms (1.41G cyc) | 1198.80 us (4.89M cyc) |
| `sphincs-a` | `shake-192f-simple` | 1421.28 us (5.77M cyc) | 27.30 ms (111.03M cyc) | 718.70 us (2.91M cyc) |
| `sphincs-a` | `shake-192s-simple` | 50.99 ms (208.44M cyc) | 595.26 ms (2.43G cyc) | 1874.16 us (7.59M cyc) |
| `sphincs-a` | `shake-256f-simple` | 2814.68 us (11.49M cyc) | 56.73 ms (231.81M cyc) | 1521.60 us (6.22M cyc) |
| `sphincs-a` | `shake-256s-simple` | 35.27 ms (142.78M cyc) | 477.80 ms (1.95G cyc) | 3074.39 us (12.58M cyc) |

<details>
<summary>Expand full raw <code>pqmagic_bench --duration 0.5</code> output for all 113 parameter sets (including iterations and <code>ops/s</code>)</summary>

```text
PQMagic benchmark | 0.5 s/operation | 32-byte messages | cycles: PMU
ALGORITHM         PARAMETER                  OPERATION       ITERATIONS         us/op         ops/s       cycles/op
kyber             512                        keygen               36031        13.887       72009.7         54048.1
                                             encaps               30143        16.598       60248.0         67261.4
                                             decaps               26175        19.112       52323.2         76779.1
kyber             768                        keygen               22271        22.483       44478.0         91547.9
                                             encaps               19263        25.998       38464.4        104987.8
                                             decaps               17151        29.204       34241.4        118101.5
kyber             1024                       keygen               14015        35.702       28009.4        143209.0
                                             encaps               13055        38.344       26079.4        154626.6
                                             decaps               11743        42.612       23467.6        171832.3
ml-kem            512                        keygen               38015        13.176       75894.0         53640.9
                                             encaps               32511        15.422       64841.6         62277.4
                                             decaps               25343        19.735       50670.5         79879.7
ml-kem            768                        keygen               22335        22.413       44617.4         91751.9
                                             encaps               20607        24.265       41211.7         99127.6
                                             decaps               16447        30.438       32853.3        124180.3
ml-kem            1024                       keygen               14367        34.816       28722.5        142166.1
                                             encaps               13855        36.118       27686.7        146799.4
                                             decaps               11423        43.831       22814.7        179435.4
aigis-enc         1                          keygen               36287        13.792       72504.4         56637.0
                                             encaps               23359        21.429       46664.7         87810.0
                                             decaps               20415        24.546       40739.6        100452.7
aigis-enc         2                          keygen               23487        21.318       46909.1         87289.3
                                             encaps               17343        28.877       34629.9        117983.5
                                             decaps               15103        33.131       30183.2        135847.9
aigis-enc         3                          keygen               23295        21.499       46514.3         88115.5
                                             encaps               17279        29.018       34461.4        119185.0
                                             decaps               15103        33.173       30144.9        135575.3
aigis-enc         4                          keygen               14847        33.818       29570.0        137151.9
                                             encaps               11487        43.642       22913.7        178301.5
                                             decaps               10271        48.739       20517.5        199878.1
aigis-enc-plus    1                          keygen               40063        12.519       79879.7         51723.5
                                             encaps               28607        17.500       57142.1         71581.4
                                             decaps               21951        22.821       43820.1         93725.0
aigis-enc-plus    2                          keygen               20991        23.868       41897.9         98252.5
                                             encaps               13599        36.810       27166.3        150404.6
                                             decaps                9983        50.203       19919.3        205494.2
aigis-enc-plus    3                          keygen                9439        53.019       18861.1        218274.9
                                             encaps                5935        84.254       11868.9        344903.7
                                             decaps                4255       117.850        8485.4        482856.7
nev               512-769-c                  keygen              101375         4.939      202476.7         21232.8
                                             encaps              137727         3.636      275012.3         15299.2
                                             decaps              135679         3.686      271318.9         15427.0
nev               1024-769-c                 keygen               57343         8.728      114573.5         36662.4
                                             encaps               71679         6.980      143270.3         29305.3
                                             decaps               60287         8.299      120494.7         34819.2
nev               2048-769-c                 keygen               20863        24.005       41658.5         99858.6
                                             encaps               30079        16.661       60021.4         68787.8
                                             decaps               25599        19.579       51074.9         81578.8
nev               512-1409                   keygen               89343         5.604      178432.6         23426.6
                                             encaps              111871         4.471      223646.3         18653.4
                                             decaps              120319         4.158      240475.9         17280.5
nev               1024-1409                  keygen               45823        10.939       91415.5         45550.1
                                             encaps               64767         7.726      129428.1         31893.2
                                             decaps               57087         8.762      114135.7         36261.1
nev               2048-1409                  keygen                2535       197.316        5068.0        823873.4
                                             encaps                4831       103.682        9644.8        432412.9
                                             decaps                4687       107.031        9343.1        444216.4
nev               512-3329                   keygen               76287         6.563      152361.6         28003.1
                                             encaps               95231         5.253      190351.6         21833.0
                                             decaps              112639         4.440      225236.6         18326.7
nev               1024-3329                  keygen               48383        10.344       96676.7         43357.4
                                             encaps               60415         8.283      120727.9         34459.3
                                             decaps               63103         7.936      126011.4         32880.5
nev               2048-3329                  keygen               18815        26.634       37545.7        111167.5
                                             encaps               24639        20.341       49161.3         83788.4
                                             decaps               26239        19.092       52377.7         79044.6
nev               512-769                    keygen              101375         4.934      202666.1         21288.3
                                             encaps               26559        18.866       53006.2         80298.6
                                             decaps               26239        19.072       52432.4         81054.6
nev               1024-769                   keygen               56575         8.855      112934.7         37119.4
                                             encaps               11583        43.211       23142.3        182481.7
                                             decaps               11103        45.158       22144.7        188539.4
nev               2048-769                   keygen               20863        23.974       41711.4         99652.9
                                             encaps                4943       101.373        9864.5        425167.4
                                             decaps                4767       104.929        9530.3        441270.7
qimen-pike        ngcc-1                     keygen                  13     39192.846          25.5     160217614.2
                                             encaps                  34     14774.647          67.7      60255365.7
                                             decaps                  22     23351.909          42.8      95057566.6
qimen-pike        ngcc-2                     keygen                   4    143819.250           7.0     583623800.5
                                             encaps                   9     57462.667          17.4     233140360.6
                                             decaps                   6     89934.833          11.1     369014197.2
qimen-pike        ngcc-3                     keygen                   1   1382331.000           0.7    5647684470.0
                                             encaps                   2    468482.000           2.1    1900865669.5
                                             decaps                   1    736718.000           1.4    2998830626.0
nev-ake           512-769-c                  keygen-pair          47359        10.564       94660.8         46257.9
                                             init                 67071         7.482      133650.7         31885.2
                                             response             16927        29.613       33769.2        124777.1
                                             derive               50303         9.954      100467.0         41384.7
nev-ake           1024-769-c                 keygen-pair          30719        16.314       61297.1         69894.7
                                             init                 39167        12.783       78229.5         54030.5
                                             response              7567        66.242       15096.1        278983.5
                                             derive               20927        23.944       41764.6         99320.2
nev-ake           2048-769-c                 keygen-pair          12703        39.411       25373.7        166113.7
                                             init                 16703        29.960       33378.2        126128.0
                                             response              2967       168.962        5918.5        706636.2
                                             derive                7151        69.976       14290.6        290870.6
nev-ake           512-1409                   keygen-pair          44031        11.363       88008.1         49241.7
                                             init                 59007         8.480      117923.9         36218.0
                                             response             28991        17.311       57765.8         71213.5
                                             derive               44927        11.141       89758.7         45920.1
nev-ake           1024-1409                  keygen-pair          24319        20.564       48628.1         87756.9
                                             init                 32127        15.565       64248.1         65712.2
                                             response             14399        34.904       28650.2        143066.8
                                             derive               19359        25.906       38601.1        105961.7
nev-ake           2048-1409                  keygen-pair           1311       381.679        2620.0       1614070.9
                                             init                  1735       288.633        3464.6       1210277.0
                                             response              1423       351.510        2844.9       1469374.5
                                             derive                3031       165.041        6059.1        688014.8
nev-ake           512-769                    keygen-pair          45951        10.884       91878.3         46531.1
                                             init                 21375        23.397       42741.0         96880.5
                                             response              8159        61.452       16272.9        256033.6
                                             derive               19071        26.261       38079.9        109591.0
nev-ake           1024-769                   keygen-pair          30719        16.321       61271.5         70230.2
                                             init                 10079        49.619       20153.6        206856.3
                                             response              3583       139.698        7158.3        588409.9
                                             derive                8159        61.487       16263.5        255902.1
nev-ake           2048-769                   keygen-pair          12735        39.354       25410.6        165953.4
                                             init                  4383       114.467        8736.1        482657.9
                                             response              1459       343.200        2913.8       1439098.3
                                             derive                3143       159.372        6274.6        667161.9
dilithium         2                          keygen               14879        33.654       29714.4        139517.5
                                             sign                  8063        62.123       16097.1        254347.9
                                             verify               13663        36.652       27283.6        151732.0
dilithium         3                          keygen                7599        65.939       15165.5        272470.8
                                             sign                  1555       322.133        3104.3       1336833.4
                                             verify                8383        59.856       16706.6        249526.1
dilithium         5                          keygen                5263        95.046       10521.2        393679.6
                                             sign                  2527       198.461        5038.8        809295.3
                                             verify                5119        97.972       10207.0        405543.0
ml-dsa            44                         keygen               14943        33.566       29791.7        139761.3
                                             sign                  5775        86.773       11524.4        361325.8
                                             verify               13567        36.888       27108.8        152363.2
ml-dsa            65                         keygen                7775        64.349       15540.4        271849.2
                                             sign                  1083       463.123        2159.3       1891063.5
                                             verify                8287        60.441       16545.1        250135.2
ml-dsa            87                         keygen                5327        93.879       10652.0        390478.5
                                             sign                  1955       256.224        3902.8       1067752.0
                                             verify                5087        98.530       10149.2        405415.3
aigis-sig         1                          keygen               15999        31.377       31870.7        130550.1
                                             sign                  9055        55.375       18058.5        228322.1
                                             verify               16191        30.969       32290.9        127782.4
aigis-sig         2                          keygen                9983        50.233       19907.2        207977.8
                                             sign                   663       756.063        1322.6       3144326.9
                                             verify               10943        45.817       21825.8        189351.9
aigis-sig         3                          keygen                7503        66.767       14977.5        277784.9
                                             sign                  1891       264.529        3780.3       1088880.2
                                             verify                7935        63.227       15815.9        260966.5
aigis-sig-plus    1                          keygen               19135        26.178       38199.5        108915.4
                                             sign                  6111        81.919       12207.1        338301.5
                                             verify               20607        24.309       41137.7        100481.5
aigis-sig-plus    2                          keygen                7695        65.253       15325.1        272172.0
                                             sign                  1515       330.778        3023.2       1365748.6
                                             verify                7391        67.744       14761.5        277229.9
aigis-sig-plus    3                          keygen                2735       183.043        5463.2        755774.4
                                             sign                   803       622.791        1605.7       2601942.1
                                             verify                2431       206.003        4854.3        848961.2
resolved-alpha    160f                       keygen                 411      1217.175         821.6       5113046.3
                                             sign                     8     63912.875          15.6     265056176.5
                                             verify                   9     59186.000          16.9     250029688.1
resolved-alpha    160s                       keygen                 415      1206.231         829.0       5069474.4
                                             sign                     2    467942.000           2.1    1960596554.5
                                             verify                   2    462567.500           2.2    1941307022.0
resolved-alpha    256f                       keygen                 185      2709.130         369.1      11310069.3
                                             sign                     4    145462.500           6.9     609086916.8
                                             verify                   4    139258.000           7.2     580341820.8
resolved-alpha    256s                       keygen                 186      2702.097         370.1      11279204.4
                                             sign                     1   1335862.000           0.7    5578621430.0
                                             verify                   1   1324381.000           0.8    5559856244.0
resolved-alpha    384f                       keygen                  71      7123.028         140.4      29412804.6
                                             sign                     2    403653.000           2.5    1684461633.0
                                             verify                   2    387501.000           2.6    1617206316.0
resolved-alpha    384s                       keygen                  70      7144.257         140.0      29465498.8
                                             sign                     1   3563911.000           0.3   14817594263.0
                                             verify                   1   3564460.000           0.3   14796751725.0
resolved-alpha    512f                       keygen                  67      7526.119         132.9      30794130.0
                                             sign                     6     86557.333          11.6     367091775.7
                                             verify                   7     75405.571          13.3     322405496.3
resolved-alpha    512s                       keygen                  68      7397.603         135.2      30673808.9
                                             sign                     2    400971.500           2.5    1677431578.0
                                             verify                   2    380689.000           2.6    1594088023.0
slh-dsa           sm3-128f-robust            keygen                 322      1555.581         642.8       6635693.2
                                             sign                    15     34976.867          28.6     149681108.7
                                             verify                 226      2216.819         451.1       9518570.3
slh-dsa           sm3-128f-simple            keygen                 637       785.080        1273.8       3317464.0
                                             sign                    26     19348.885          51.7      83449514.8
                                             verify                 445      1123.733         889.9       4677030.4
slh-dsa           sm3-128s-robust            keygen                   5    101273.200           9.9     435850373.8
                                             sign                     1    747972.000           1.3    3200423256.0
                                             verify                 665       753.331        1327.4       3154479.7
slh-dsa           sm3-128s-simple            keygen                  10     50379.600          19.8     216911162.0
                                             sign                     2    373885.500           2.7    1585775523.5
                                             verify                1303       383.975        2604.3       1642681.8
slh-dsa           sha2-128f-robust           keygen                 428      1168.722         855.6       4918648.4
                                             sign                    19     26740.947          37.4     113751115.1
                                             verify                 302      1660.851         602.1       7078002.3
slh-dsa           sha2-128f-simple           keygen                 855       586.073        1706.3       2496533.9
                                             sign                    37     13793.459          72.5      58416897.1
                                             verify                 611       820.259        1219.1       3443854.9
slh-dsa           sha2-128s-robust           keygen                   7     74150.571          13.5     314539999.6
                                             sign                     1    557700.000           1.8    2365290914.0
                                             verify                 865       578.779        1727.8       2478422.2
slh-dsa           sha2-128s-simple           keygen                  14     37336.143          26.8     159765587.4
                                             sign                     2    282485.500           3.5    1210646744.0
                                             verify                1727       290.173        3446.2       1240298.3
slh-dsa           sha2-192f-robust           keygen                 297      1686.572         592.9       7230836.4
                                             sign                    12     44123.417          22.7     185830284.2
                                             verify                 202      2485.040         402.4      10630726.3
slh-dsa           sha2-192f-simple           keygen                 581       860.928        1161.5       3643768.5
                                             sign                    23     22368.565          44.7      95403904.0
                                             verify                 411      1218.747         820.5       5138753.1
slh-dsa           sha2-192s-robust           keygen                   5    109043.800           9.2     461857748.0
                                             sign                     1    974217.000           1.0    4117113521.0
                                             verify                 581       861.225        1161.1       3649714.1
slh-dsa           sha2-192s-simple           keygen                  10     55241.600          18.1     233496234.9
                                             sign                     1    503228.000           2.0    2135543849.0
                                             verify                1203       416.303        2402.1       1769540.8
slh-dsa           sha2-256f-robust           keygen                  82      6120.927         163.4      26212013.6
                                             sign                     5    119136.400           8.4     512806967.4
                                             verify                 146      3424.726         292.0      14627714.8
slh-dsa           sha2-256f-simple           keygen                 222      2253.662         443.7       9636833.6
                                             sign                    11     47592.364          21.0     196085941.3
                                             verify                 414      1209.256         827.0       5144614.7
slh-dsa           sha2-256s-robust           keygen                   6     98845.833          10.1     419158707.0
                                             sign                     1   1102009.000           0.9    4676071698.0
                                             verify                 302      1660.957         602.1       7075852.4
slh-dsa           sha2-256s-simple           keygen                  14     36294.357          27.6     153533732.6
                                             sign                     2    449337.000           2.2    1897444004.0
                                             verify                 805       622.265        1607.0       2655316.5
slh-dsa           shake-128f-robust          keygen                 362      1381.948         723.6       5663138.6
                                             sign                    16     32179.250          31.1     131604569.6
                                             verify                 252      1986.532         503.4       8162373.9
slh-dsa           shake-128f-simple          keygen                 699       715.847        1396.9       2942769.1
                                             sign                    30     16829.300          59.4      68587164.3
                                             verify                 504       992.776        1007.3       4059195.3
slh-dsa           shake-128s-robust          keygen                   6     88047.333          11.4     362042507.3
                                             sign                     1    671152.000           1.5    2722071248.0
                                             verify                 701       714.264        1400.0       2872991.3
slh-dsa           shake-128s-simple          keygen                  11     45926.364          21.8     187085963.7
                                             sign                     2    349686.500           2.9    1421870688.5
                                             verify                1479       338.540        2953.9       1379122.1
slh-dsa           shake-192f-robust          keygen                 241      2078.066         481.2       8432232.0
                                             sign                    10     52769.000          19.0     213502680.9
                                             verify                 175      2870.891         348.3      11728148.8
slh-dsa           shake-192f-simple          keygen                 468      1068.910         935.5       4351937.1
                                             sign                    19     27697.158          36.1     113046516.1
                                             verify                 338      1481.092         675.2       6063833.7
slh-dsa           shake-192s-robust          keygen                   4    133078.250           7.5     540417870.8
                                             sign                     1   1154544.000           0.9    4702042085.0
                                             verify                 489      1024.751         975.8       4181725.0
slh-dsa           shake-192s-simple          keygen                   8     68373.375          14.6     278658169.0
                                             sign                     1    614642.000           1.6    2508208478.0
                                             verify                 933       537.033        1862.1       2189204.7
slh-dsa           shake-256f-robust          keygen                  91      5522.011         181.1      22451323.6
                                             sign                     5    109209.600           9.2     440042382.0
                                             verify                 164      3066.110         326.1      12467417.7
slh-dsa           shake-256f-simple          keygen                 175      2859.874         349.7      11659461.3
                                             sign                     9     57628.889          17.4     234591417.0
                                             verify                 334      1498.237         667.5       6135783.5
slh-dsa           shake-256s-robust          keygen                   6     88987.833          11.2     358054683.0
                                             sign                     1    998688.000           1.0    4077346202.0
                                             verify                 337      1486.175         672.9       6052022.6
slh-dsa           shake-256s-simple          keygen                  11     46082.091          21.7     186381861.4
                                             sign                     1    547073.000           1.8    2219651207.0
                                             verify                 661       756.611        1321.7       3080563.6
sphincs-a         sm3-128f-robust            keygen                 341      1470.129         680.2       6258157.2
                                             sign                    15     34420.467          29.1     145610819.1
                                             verify                 243      2063.074         484.7       8787928.0
sphincs-a         sm3-128f-simple            keygen                 723       691.794        1445.5       2950341.8
                                             sign                    27     19016.444          52.6      80937575.1
                                             verify                 507       988.379        1011.8       4200324.3
sphincs-a         sm3-128s-robust            keygen                   7     71719.429          13.9     305443884.3
                                             sign                     1    686314.000           1.5    2917757337.0
                                             verify                 188      2671.367         374.3      11465802.3
sphincs-a         sm3-128s-simple            keygen                  15     35409.200          28.2     149071998.0
                                             sign                     2    376447.000           2.7    1606202426.0
                                             verify                 380      1317.558         759.0       5638705.3
sphincs-a         sha2-128f-robust           keygen                 483      1037.043         964.3       4413925.9
                                             sign                    20     25885.900          38.6     110267823.7
                                             verify                 348      1439.345         694.8       6113007.2
sphincs-a         sha2-128f-simple           keygen                 939       533.341        1875.0       2263965.3
                                             sign                    37     13880.757          72.0      58031898.4
                                             verify                 699       717.328        1394.1       3038733.5
sphincs-a         sha2-128s-robust           keygen                  10     53416.300          18.7     226207913.9
                                             sign                     1    547453.000           1.8    2308618151.0
                                             verify                 256      1958.418         510.6       8278048.1
sphincs-a         sha2-128s-simple           keygen                  19     26827.842          37.3     112853446.7
                                             sign                     2    277684.500           3.6    1177422274.5
                                             verify                 505       993.277        1006.8       4195818.0
sphincs-a         sha2-192f-robust           keygen                 230      2177.257         459.3       9290924.6
                                             sign                    12     41856.750          23.9     178749613.5
                                             verify                 411      1219.428         820.1       5159833.7
sphincs-a         sha2-192f-simple           keygen                 445      1125.398         888.6       4783141.2
                                             sign                    23     22116.261          45.2      94046048.6
                                             verify                 845       591.904        1689.5       2516440.2
sphincs-a         sha2-192s-robust           keygen                   7     83111.143          12.0     349850431.3
                                             sign                     1    953773.000           1.0    4032733345.0
                                             verify                 165      3039.606         329.0      12882001.5
sphincs-a         sha2-192s-simple           keygen                  13     41179.769          24.3     174527157.7
                                             sign                     2    493849.000           2.0    2074924084.0
                                             verify                 330      1519.858         658.0       6434419.3
sphincs-a         sha2-256f-robust           keygen                  83      6054.120         165.2      25923029.5
                                             sign                     5    118589.400           8.4     505313870.0
                                             verify                 146      3425.822         291.9      14486587.2
sphincs-a         sha2-256f-simple           keygen                 226      2216.434         451.2       9440141.2
                                             sign                    11     45523.273          22.0     193877440.1
                                             verify                 407      1231.130         812.3       5246052.9
sphincs-a         sha2-256s-robust           keygen                   7     77274.714          12.9     331534389.9
                                             sign                     1   1019236.000           1.0    4330224750.0
                                             verify                  74      6817.622         146.7      29199407.6
sphincs-a         sha2-256s-simple           keygen                  19     27742.947          36.0     116602794.5
                                             sign                     2    387196.000           2.6    1632092581.5
                                             verify                 203      2469.054         405.0      10448249.9
sphincs-a         shake-128f-robust          keygen                 402      1245.241         803.1       5095515.7
                                             sign                    16     31381.937          31.9     128185841.6
                                             verify                 294      1701.241         587.8       6953938.4
sphincs-a         shake-128f-simple          keygen                 763       655.417        1525.7       2648351.7
                                             sign                    31     16636.677          60.1      67811405.9
                                             verify                 585       854.831        1169.8       3508432.1
sphincs-a         shake-128s-robust          keygen                   8     64879.000          15.4     265246631.2
                                             sign                     1    664763.000           1.5    2702511804.0
                                             verify                 213      2352.545         425.1       9611820.9
sphincs-a         shake-128s-simple          keygen                  16     32562.500          30.7     133363213.1
                                             sign                     2    342231.000           2.9    1406195794.0
                                             verify                 418      1198.801         834.2       4890365.8
sphincs-a         shake-192f-robust          keygen                 188      2662.112         375.6      10743168.6
                                             sign                    11     49604.091          20.2     202855167.5
                                             verify                 358      1398.763         714.9       5714248.7
sphincs-a         shake-192f-simple          keygen                 352      1421.276         703.6       5770499.6
                                             sign                    19     27302.368          36.6     111026961.9
                                             verify                 697       718.699        1391.4       2914427.9
sphincs-a         shake-192s-robust          keygen                   5    101683.000           9.8     413030950.2
                                             sign                     1   1139186.000           0.9    4650487089.0
                                             verify                 136      3697.287         270.5      15019563.9
sphincs-a         shake-192s-simple          keygen                  10     50992.800          19.6     208442325.8
                                             sign                     1    595260.000           1.7    2434693505.0
                                             verify                 267      1874.165         533.6       7590839.5
sphincs-a         shake-256f-robust          keygen                  93      5407.839         184.9      22028246.1
                                             sign                     5    106341.600           9.4     434312870.0
                                             verify                 168      2986.429         334.8      12152003.1
sphincs-a         shake-256f-simple          keygen                 178      2814.680         355.3      11488163.8
                                             sign                     9     56733.222          17.6     231807547.9
                                             verify                 329      1521.599         657.2       6219176.3
sphincs-a         shake-256s-robust          keygen                   8     69275.375          14.4     279903941.1
                                             sign                     1    909218.000           1.1    3710739775.0
                                             verify                  83      6034.916         165.7      24668306.2
sphincs-a         shake-256s-simple          keygen                  15     35267.267          28.4     142783702.3
                                             sign                     2    477802.500           2.1    1953098497.0
                                             verify                 163      3074.387         325.3      12584857.0

113 parameter sets completed, 0 failed
```
</details>

---

## 6. `v1.0.0` → `1.1.0` Public API and Compatibility Audit

Compared `include/` and `CMakeLists.txt` between `v1.0.0` (`0e24e67`) and `HEAD` (`2288eb0`):

### 1. Fully Backward-Compatible Items
- All **152 existing size macros** in `include/pqmagic_api.h`: 0 removed, 0 changed (135 new macros added).
- All **259 existing public functions**: 0 removed, 0 renamed (339 new functions added).
- `ML-KEM`, `Kyber`, `Aigis-Enc`, `ML-DSA`, `Dilithium`, and `Aigis-Sig` C APIs, parameter types, key/ciphertext/signature formats, and KAT outputs remain unchanged.
- `pqmagic_config.h`, `pqmagic_hash.h`, `sm3_extended.h`, and `sm_config.h` have no breaking changes.

### 2. Four Notable Changes
1. **SLH-DSA / SPHINCS-Alpha FIPS 205 context API and message encoding (`9d04fd7`)**:
   - **Specification alignment & new APIs**: Added context-aware APIs (`..._sign_signature_ctx`, `..._sign_verify_ctx`, `..._sign_ctx`, `..._sign_open_ctx`, supporting up to 255-byte contexts) implementing FIPS 205 Pure SLH-DSA encoding `0x00 || context_len (1 byte) || context || M` (`SPHINCS-Alpha` adopts the same PQMagic wrapper).
   - **Default empty-context behavior**: Existing non-`_ctx` public APIs (`..._sign_signature`, `..._sign_verify`, `..._sign`, `..._sign_open`) retain identical C signatures, key formats, and signature sizes, automatically using an empty context (equivalent to passing `NULL, 0`, encoding `0x00 || 0x00 || M`). Existing keys remain directly usable.
   - **Verifying new vs historical signatures**:
     - **Signatures generated by `v1.1.0`**: Verify with `..._sign_verify` (empty context) or `..._sign_verify_ctx` (matching context); **do not** verify raw messages via `_internal`.
     - **Historical `v1.0.0` signatures**: `v1.0.0` signed raw messages `M` without the `0x00 || 0x00` prefix, and `..._sign_verify` does not fall back to the legacy format; verifying historical `v1.0.0` signatures requires calling `..._sign_verify_internal` explicitly.
2. **SLH-DSA / SPHINCS-Alpha `..._sign` / `..._sign_open` length pointer alignment (`548b2fc`)**: Updated 56 declarations from `size_t *` / `size_t` to `unsigned long long *` / `unsigned long long` to match `.c` definitions (fixing potential 32-bit over-write). Binary ABI is unchanged on LP64; source callers passing `size_t *` may need a type update when recompiling.
3. **Default CMake hash backend switch (`5112f7c`)**: Default switched from `USE_SM3=ON` to `USE_SHAKE=ON`. Build scripts expecting the previous SM3 default should pass `-DUSE_SM3=ON` explicitly.
4. **Build dependencies & library versioning**: Enabling `QIMEN-PIKE` by default introduces a GMP dependency (disable with `-DENABLE_QIMEN_PIKE=OFF`); shared libraries now set `VERSION 1.1.0` / `SOVERSION 1` while retaining unversioned symlinks; minimum CMake version raised from `3.10` to `3.16`.

---

## 7. Side-Channel Assembly Inspection and Statistical Timing Verification

Executed on Apple M4 Max (`arm64`, AppleClang `21.0.0.21000503`, `-std=c11 -O3`, default `USE_SHAKE=ON`) via compiled ARM64 assembly inspection and decapsulation Welch's t-test (valid ciphertext vs 1-bit-flipped invalid ciphertext).

### 1. ARM64 `-O3` Assembly Inspection
Inspected `-O3 -S` output for **20 core source files** across 8 lattice schemes, checking hardware division instructions (`udiv`/`sdiv`) and secret-dependent branches in `verify()` / `cmov()`:

| Algorithm / Sources (`-O3 -S`) | Hardware Division (`udiv`/`sdiv`) | `verify()` / `cmov()` Branch & Instruction Review |
| --- | --- | --- |
| `ML-KEM-768` (`poly.c`, `polyvec.c`, `verify.c`) | **0** | `verify` accumulates full-length `eor`+`orr` with branchless `cset`; `cmov` expands secret condition `w3` via `neg` bitmask and selects branchlessly (`bif.16b` / `bic`+`and`+`orr`); all branches depend strictly on public length `x2` and pointer-overlap checks |
| `Kyber-768` (`poly.c`, `polyvec.c`, `verify.c`) | **0** | Same as above; all conditional branches depend strictly on public length and vectorization boundaries |
| `Aigis-Enc-2` (`poly.c`, `polyvec.c`, `verify.c`) | **0** | Same as above; no secret-dependent branches |
| `Aigis-Enc+-1` (`poly.c`, `polyvec.c`, `verify.c`) | **0** | Same as above; `kem.c` implicit-rejection path uses branchless `verify()` + `cmov()` |
| `ML-DSA-65` (`poly.c`, `rounding.c`) | **0** | No hardware division instructions in polynomial or rounding routines |
| `Dilithium-3` (`poly.c`, `rounding.c`) | **0** | Same as above |
| `Aigis-Sig-2` (`poly.c`, `rounding.c`) | **0** | Same as above |
| `Aigis-Sig+-1` (`poly.c`, `rounding.c`) | **0** | Same as above |

### 2. Decapsulation Statistical Timing Test (dudect-style Welch's t-test)
- **Methodology**: For each KEM with a fixed `(pk, sk)`, generated a valid ciphertext `ct_valid` and a 1-bit-flipped invalid ciphertext `ct_invalid` (verifying functional acceptance vs rejection first). After 2,000 warmup calls, executed **50,000 interleaved decapsulations per class** (100,000 total per KEM) timed via `clock_gettime_nsec_np(CLOCK_UPTIME_RAW)` (mach timebase `125/3 ns/tick` ≈ `41.67 ns`), computing Welch's `t` over full (`all`) and trimmed (`p95`, `p90`) distributions against standard dudect threshold `|t| < 4.5`:

| Algorithm (default `USE_SHAKE=ON`) | Rejection Mode | Median `p50` | `p95` Mean (Valid / Invalid) | `t(all)` | `t(p95)` | `t(p90)` | Verdict (`\|t\| < 4.5`) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ML-KEM-768` | Implicit (`cmov`) | `28.75 µs` | `29.02 µs` / `29.01 µs` | `+0.65` | `+0.71` | `+0.66` | **PASS** |
| `Kyber-768` | Implicit (`cmov`) | `28.88 µs` | `27.92 µs` / `27.92 µs` | `+0.23` | `+0.17` | `-0.02` | **PASS** |
| `Aigis-Enc-2` | Implicit (`cmov`) | `33.33 µs` | `32.49 µs` / `32.48 µs` | `-0.99` | `+0.98` | `+0.31` | **PASS** |
| `Aigis-Enc+-1` | Implicit (`cmov`) | `22.88 µs` | `22.21 µs` / `22.21 µs` | `+2.27` | `+1.08` | `+1.39` | **PASS** |
| `NEV-512_769_c` | Explicit (reference) | `3.79 µs` | `3.67 µs` / `3.67 µs` | `+0.83` | `-0.09` | `-0.84` | **PASS** (see note) |

### 3. Conclusions and Scope Boundaries
- **Core implicit-rejection lattice KEMs**: `ML-KEM-768`, `Kyber-768`, `Aigis-Enc-2`, and `Aigis-Enc+-1` contain zero hardware divisions and zero secret-dependent branches in AppleClang `-O3` ARM64 assembly, and all satisfy `|t| < 4.5` (max `|t(p95)| = 1.08`) at 50,000 samples/class, showing **no statistically significant decapsulation timing leakage** under this environment and sample size.
- **Reference-implementation notes**:
  - `NEV` (`kem/nev/std/cca.c:48-51`) uses non-early-exit `verify()` and measured `|t(p95)| = 0.09` at 41.67 ns clock resolution, but implements explicit rejection (`if (!fail)` skipping the 16-byte secret copy and returning `fail`) per its reference specification rather than implicit-rejection constant-time decapsulation.
  - Reference implementations such as `QIMEN-PIKE` (which relies on GMP multiprecision arithmetic) do not claim production constant-time side-channel resistance.
- **Scope**: These empirical checks cover Apple M4 Max (`arm64`) + AppleClang `21.0` + 50,000 samples/class (~41.67 ns clock step); they do **not** constitute a formal constant-time proof and do not directly substitute for `x86_64`/GCC/MSVC assembly inspection or multi-million-sample microarchitectural evaluations.

---

## 8. Compiler Warnings, Static Analysis, and Full ASan / UBSan Scan

### 1. Compiler Warning Audit and Zero-Warning Verification (AppleClang 21.0 / macOS)
All **3 compiler warning categories** observed in initial full builds were fixed directly; subsequent full 113-parameter builds (`USE_SHAKE=ON`, all targets) and 6-reference-algorithm `USE_SM3=ON` builds both completed with **0 compiler warnings (`warning_lines = 0`)**, with all 38 affected reference parameter sets passing 100% (`76 / 76 PASS` under SHAKE, `12 / 12 PASS` representative under SM3):

| Former Warning | Location | Fix Applied | Post-Fix Status |
| --- | --- | --- | --- |
| `-Wmacro-redefined` (`TARGET_OS_UNIX` colliding with macOS built-in macro) | `kem/qimen-pike/std/CMakeLists.txt:71`, `src/common/generic/include/bench.h:8` | Renamed CMake macro to `QIMEN_TARGET_OS_UNIX` (`bench.h` retains fallback support for upstream `TARGET_OS_UNIX`) | **0 warnings** |
| `-Wgnu-folding-constant` (VLA folded from `const int`) | `kem/nev/std/sample.c:195-200`, `kex/nev-ake/std/sample.c:195-200` | Converted `min_bytes` and `nblocks` to local `enum` compile-time constants | **0 warnings** |
| `-Wdeprecated-declarations` (`sprintf` deprecation on macOS) | 13 standalone KAT drivers across 6 reference schemes (`KAT_KEM.c` / `KAT_KEX.c` / `KAT_SIG.c`) | Replaced with bounded `snprintf(..., sizeof(...), ...)` | **0 warnings** |

### 2. Clang Static Analyzer (`cc --analyze`)
Ran `cc --analyze` with actual build defines and include paths across **25 representative C files** covering all 14 algorithm cores, `sm3_extended.c`, `fips202.c`, `randombytes.c`, and `tools/cli/{main,runner,cycles,saved_kat}.c`:
- **24 / 25 files reported 0 warnings**: All 14 algorithm core files, hash/RNG modules, and `tools/cli/{main,runner,cycles}.c` produced zero null-dereference, bounds, leak, or uninitialized-read warnings.
- **1 / 25 files (`tools/cli/saved_kat.c`) had known cross-TU false positives**: 11 `core.uninitialized.*` / `core.UndefinedBinaryOperatorResult` warnings all trace to `CLI_CHECK(cond, ...)` (`tools/cli/cli.h:26`) invoking external `cli_fail()`, which unconditionally returns `-1`; single-TU analysis cannot prove `cli_fail()` never returns `0` and explores unreachable paths (test CLI only, not library code).

### 3. Full 113-Parameter ASan + UBSan Runtime Regression
Built the full default configuration (**all 14 algorithms, all 113 parameter sets**, `-DUSE_SHAKE=ON`) with `-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1` (build time: 34 s) and executed all correctness, KAT, and `common` fixture-integrity tests concurrently (12 workers, wall time **223.46 s**) with `ASAN_OPTIONS=detect_leaks=0:halt_on_error=0:print_stacktrace=1` and `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=0`:

| Algorithm | Parameter Sets | Correctness | KAT | Sanitizer Errors | Result |
| --- | --- | --- | --- | --- | --- |
| `aigis-enc` | 4 | `4/4` | `4/4` | `0` | **PASS** |
| `aigis-enc-plus` | 3 | `3/3` | `3/3` | `0` | **PASS** |
| `aigis-sig` | 3 | `3/3` | `3/3` | `0` | **PASS** |
| `aigis-sig-plus` | 3 | `3/3` | `3/3` | `0` | **PASS** |
| `dilithium` | 3 | `3/3` | `3/3` | `0` | **PASS** |
| `kyber` | 3 | `3/3` | `3/3` | `0` | **PASS** |
| `ml-dsa` | 3 | `3/3` | `3/3` | `0` | **PASS** |
| `ml-kem` | 3 | `3/3` | `3/3` | `0` | **PASS** |
| `nev` | 12 | `12/12` | `12/12` | `0` | **PASS** |
| `nev-ake` | 9 | `9/9` | `9/9` | `0` | **PASS** |
| `qimen-pike` | 3 | `3/3` | `3/3` | `0` | **PASS** |
| `resolved-alpha` | 8 | `8/8` | `8/8` | `0` | **PASS** |
| `slh-dsa` | 28 | `28/28` | `28/28` | `0` | **PASS** |
| `sphincs-a` | 28 | `28/28` | `28/28` | `0` | **PASS** |
| `common` (fixtures) | — | — | `1/1` | `0` | **PASS** |
| **Total** | **113** | **113/113** | **114/114** | **0** | **227 / 227 PASS** |

- **Sanitizer diagnostics**: **0 AddressSanitizer errors and 0 UndefinedBehaviorSanitizer runtime errors** across all 113 parameter sets and 227 test cases (no out-of-bounds access, stack/heap buffer overflow, use-after-free, signed integer overflow, invalid shift, or unaligned access).

### 4. Overall Conclusion
Both the full 113-parameter `USE_SHAKE=ON` build and the 6-reference-algorithm `USE_SM3=ON` build compile with **0 warnings**. Combined with representative static analysis and the complete **all-14-algorithm, 113-parameter** ASan + UBSan runtime regression (`227 / 227 PASS`, `0` errors), **no memory-safety defects or undefined behavior were found in `libpqmagic_std`**, meeting the `v1.1.0` release quality baseline.
