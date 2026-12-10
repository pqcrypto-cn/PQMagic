# PQMagic Release Notes

## 1.0.0 — release preparation

First versioned community release; release date and tag are pending.

- C11 standard implementations of ML-KEM, ML-DSA, SLH-DSA, Kyber,
  Dilithium, Aigis-Enc, Aigis-Sig and SPHINCS-Alpha.
- Reference implementations of Aigis-Enc+, Aigis-Sig+, NEV, NEV-AKE,
  QIMEN-PIKE and ReSolveD-alpha.
- Unified `pqmagic_test` and `pqmagic_bench` tools and saved KAT vectors.
- SM3 and SHAKE build configurations; algorithm-specific hash variants.
  SM3 and robust extensions must not be described as FIPS-standard variants.
- SLH-DSA and SPHINCS-Alpha context-aware signature wrappers. Historical raw
  signatures require explicit internal verification; see the README.
- Division-free polynomial compression/message conversion in Kyber, ML-KEM,
  Aigis-Enc and Aigis-Enc+, and named half-modulus constants.
- Project version 1.0.0 and shared-library ABI major version 1.

Linux installs `libpqmagic_std.so.1.0.0`, SONAME `libpqmagic_std.so.1`,
and the development link `libpqmagic_std.so`. Static linking uses
`libpqmagic_std.a`. Build selections affect available symbols and hash
behavior: matching SONAME alone does not guarantee matching configuration.

Release evidence: [four-dimensional report](reports/1.0.0/README.md).
API guide: [docs/API.md](docs/API.md). Third-party inventory: [NOTICE](NOTICE).
Project HEADER and full LICENSE follow the community repository template;
see [copyright provenance](docs/COPYRIGHT.md). Publication is pending completion
of third-party provenance and test evidence.
