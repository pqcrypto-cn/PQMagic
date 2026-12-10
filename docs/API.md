# PQMagic 1.0.0 API guide

The authoritative declarations and byte-size constants are in
[`pqmagic_api.h`](../include/pqmagic_api.h) and
[`pqmagic_reference_api.h`](../include/pqmagic_reference_api.h).
The latter is included by the former. `pqmagic_config.h` exposes the project
version macros. Only enabled algorithms are linked into a particular build.

## Linking and buffers

Include `pqmagic_api.h` and link with `-lpqmagic_std`. The Linux runtime SONAME
is `libpqmagic_std.so.1`. Use a C11 compiler. A static consumer must also link
the dependencies required by its enabled algorithms (including GMP for PIKE).
Allocate caller-owned buffers using the exact parameter-set constants in the
headers. Keep them valid for the entire call; the functions do not allocate
output buffers for the caller. Do not assume input/output aliasing is supported.
Protect and erase secret keys and shared secrets in application-owned storage.

## KEM

For ML-KEM-768, allocate public key, secret key, ciphertext and shared secret
using `ML_KEM_768_PUBLICKEYBYTES`, `ML_KEM_768_SECRETKEYBYTES`,
`ML_KEM_768_CIPHERTEXTBYTES` and `ML_KEM_768_SSBYTES`.
Call `pqmagic_ml_kem_768_std_keypair(pk, sk)`,
`pqmagic_ml_kem_768_std_enc(ct, ss, pk)` and
`pqmagic_ml_kem_768_std_dec(ss, ct, sk)` respectively.
Check return codes. KEM implicit rejection means a successful return does not
authenticate a ciphertext or peer: the surrounding protocol must confirm keys.

Kyber and Aigis-Enc use their corresponding parameter-prefixed declarations.
Reference APIs retain upstream calling conventions: for example Aigis-Enc+
encapsulation takes `(pk, ss, ct)`, while NEV takes `(ss, ct, pk)`.
Never infer argument order from another algorithm.

## Signatures

For ML-DSA, the public `..._signature` and `..._verify` calls take message,
message length, context, context length and key. Allocate signature space using
the matching `*_SIGBYTES`; signing returns the actual length through `siglen`.
Use that actual length for verification. A zero return denotes success;
nonzero results must be treated as failure according to the chosen API.

SLH-DSA and SPHINCS-Alpha expose detached `..._sign_signature`/`..._sign_verify`
and attached `..._sign`/`..._sign_open` forms. Attached output needs signature
capacity plus message length. The `_ctx` variants accept contexts up to 255
bytes; use `NULL, 0` for an empty context. Verification requires the same
context. See README signature-context notes for encoding and migration.

`_internal` and explicitly seeded entry points are low-level interfaces for
testing or specialized integrations. Public signing wrappers and raw internal
message encodings are not interchangeable. NEV-AKE is a multi-step authenticated
key exchange; use its declarations in the reference header, not the KEM recipe.

## Configuration and integration

`USE_SM3` and `USE_SHAKE` affect algorithm behavior even when symbol names match.
Peers must agree on algorithm, parameters, hash and message encoding. Reference
and experimental variants have their own configurations; consult the README.
Production randomized calls use the library RNG; deterministic KAT RNGs are test
fixtures. No blanket thread-safety guarantee is made for all reference APIs;
avoid sharing mutable buffers and validate the selected RNG/backend for threaded
use. This guide does not change existing API signatures or error behavior.
