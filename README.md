# EmbeddedJSONSignature

Implement a simple embedded JSON signature algorithm.

- v1: Ed25519 signatures
- v2: composite ML-DSA-65 + Ed25519 signatures ([RFC 10073](https://www.rfc-editor.org/rfc/rfc10073), id-MLDSA65-Ed25519-SHA512)

## Requirements:
- C++11 support
- CMake 3.16+
- [libsodium](https://github.com/jedisct1/libsodium)
- [mldsa-native](https://github.com/pq-code-package/mldsa-native) (a submodule - clone with `--recurse-submodules`, or run `git submodule update --init`)

## Build options:
- `EMBEDDEDJSONSIGNATURE_VERIFY_ONLY`: leave out v2 signing (the ML-DSA code then needs no randomness)
- `EMBEDDEDJSONSIGNATURE_BUILD_TESTS`: build the tests (on by default when built on its own)

See `include/EmbeddedJSONSignature.h` for more details.
