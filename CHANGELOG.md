# PQMagic Release Notes

## 1.1.0

- Reference implementations of Aigis-Enc+, Aigis-Sig+, NEV, NEV-AKE,
  QIMEN-PIKE and ReSolveD-alpha, with per-algorithm CMake `*_MODES` selection
  and `ENABLE_*` toggles.
- Unified `pqmagic_test` and `pqmagic_bench` tools and saved KAT vectors.
- Unified `USE_SHAKE` (now default) and `USE_SM3` hash-backend selection
  across standard lattice algorithms and the six reference implementations;
  SLH-DSA and SPHINCS-Alpha select hash variants via `*_MODES`. For SLH-DSA,
  the SM3 and robust variants are PQMagic extensions and must not be described
  as FIPS 205 standard variants.
- SLH-DSA and SPHINCS-Alpha context-aware signature wrappers. Historical raw
  signatures require explicit internal verification; see the README.
- Division-free polynomial compression/message conversion in Kyber, ML-KEM,
  Aigis-Enc and Aigis-Enc+, and named half-modulus constants.
- Project version 1.1.0 and shared-library ABI major version 1.

Linux installs `libpqmagic_std.so.1.1.0`, SONAME `libpqmagic_std.so.1`,
and the development link `libpqmagic_std.so`. Static linking uses
`libpqmagic_std.a`. Build selections affect available symbols and hash
behavior: matching SONAME alone does not guarantee matching configuration.

Release evidence: [v1.1.0 Test Report (EN)](reports/1.1.0/README_EN.md) · [中文测试报告](reports/1.1.0/README.md).
API guide: [docs/API.md](docs/API.md). Third-party inventory: [NOTICE](NOTICE).
Project HEADER and full LICENSE follow the community repository template;
see [copyright provenance](docs/COPYRIGHT.md).

## 1.0.0

- Initial release with C11 standard implementations of ML-KEM (FIPS 203),
  ML-DSA (FIPS 204), SLH-DSA (FIPS 205), Kyber, Dilithium, Aigis-Enc,
  Aigis-Sig and SPHINCS-Alpha.
- SM3 and SHAKE hash configurations.
