/*
	EmbeddedJSONSignature

	Copyright (c) 2026 past-due (https://github.com/past-due)

	Permission is hereby granted, free of charge, to any person obtaining a copy
	of this software and associated documentation files (the "Software"), to deal
	in the Software without restriction, including without limitation the rights
	to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
	copies of the Software, and to permit persons to whom the Software is
	furnished to do so, subject to the following conditions:

	The above copyright notice and this permission notice shall be included in all
	copies or substantial portions of the Software.

	THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
	IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
	FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
	AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
	LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
	OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
	SOFTWARE.
*/

/* Entry points into EmbeddedJSONSignature's private ML-DSA-65 build (this header doesn't include mldsa-native's) */

#ifndef EJSIG_MLDSA_H
#define EJSIG_MLDSA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EJSIG_MLDSA65_PUBLICKEYBYTES 1952
#define EJSIG_MLDSA65_SIGBYTES 3309
#define EJSIG_MLDSA65_SEEDBYTES 32

/* Returns 0 if the signature is valid */
int ejsig_mldsa65_verify(const uint8_t sig[EJSIG_MLDSA65_SIGBYTES], const uint8_t *m, size_t mlen,
                         const uint8_t *ctx, size_t ctxlen, const uint8_t pk[EJSIG_MLDSA65_PUBLICKEYBYTES]);

#if !defined(EJSIG_MLDSA_VERIFY_ONLY)
/* Derives the public key from seed. Returns 0 on success. */
int ejsig_mldsa65_public_key_from_seed(uint8_t pk[EJSIG_MLDSA65_PUBLICKEYBYTES], const uint8_t seed[EJSIG_MLDSA65_SEEDBYTES]);

/* Derives the key pair from seed and signs (hedged).
 * pk_out may be NULL. Returns 0 on success. */
int ejsig_mldsa65_sign_from_seed(uint8_t sig[EJSIG_MLDSA65_SIGBYTES], uint8_t pk_out[EJSIG_MLDSA65_PUBLICKEYBYTES],
                                 const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen,
                                 const uint8_t seed[EJSIG_MLDSA65_SEEDBYTES]);
#endif

#ifdef __cplusplus
}
#endif

#endif /* EJSIG_MLDSA_H */
