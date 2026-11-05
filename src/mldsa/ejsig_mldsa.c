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

/* EmbeddedJSONSignature's private ML-DSA-65 build.
 * This is the only file that compiles mldsa-native (never build mldsa_native.c on its own).
 * Needs MLD_CONFIG_FILE="ejsig_mldsa_config.h" and mldsa-native's mldsa/ directory on the include path.
 * Define EJSIG_MLDSA_VERIFY_ONLY for a verify-only build. */

#include "ejsig_mldsa.h"
#include <string.h>
#if !defined(EJSIG_MLDSA_VERIFY_ONLY)
#include <sodium.h>
#endif

/* mldsa-native's API is static here (see ejsig_mldsa_config.h), so the parts we don't call are unused */
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#elif defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable: 4505) /* unreferenced function with internal linkage has been removed */
#endif
#include "mldsa_native.c"
#include "mldsa_native.h"
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#elif defined(_MSC_VER)
#pragma warning(pop)
#endif

/* Fails the build if ejsig_mldsa.h's sizes differ from mldsa-native's */
typedef char ejsig_check_pk[(EJSIG_MLDSA65_PUBLICKEYBYTES == MLDSA65_PUBLICKEYBYTES) ? 1 : -1];
typedef char ejsig_check_sig[(EJSIG_MLDSA65_SIGBYTES == MLDSA65_BYTES) ? 1 : -1];
typedef char ejsig_check_seed[(EJSIG_MLDSA65_SEEDBYTES == MLDSA_SEEDBYTES) ? 1 : -1];

int ejsig_mldsa65_verify(const uint8_t sig[EJSIG_MLDSA65_SIGBYTES], const uint8_t *m, size_t mlen,
                         const uint8_t *ctx, size_t ctxlen, const uint8_t pk[EJSIG_MLDSA65_PUBLICKEYBYTES])
{
	return ejsig_mldsa_verify(sig, m, mlen, ctx, ctxlen, pk);
}

#if !defined(EJSIG_MLDSA_VERIFY_ONLY)
int ejsig_mldsa65_public_key_from_seed(uint8_t pk[EJSIG_MLDSA65_PUBLICKEYBYTES], const uint8_t seed[EJSIG_MLDSA65_SEEDBYTES])
{
	uint8_t sk[MLDSA65_SECRETKEYBYTES];
	int rc = ejsig_mldsa_keypair_internal(pk, sk, seed);
	sodium_memzero(sk, sizeof sk);
	return rc;
}

int ejsig_mldsa65_sign_from_seed(uint8_t sig[EJSIG_MLDSA65_SIGBYTES], uint8_t pk_out[EJSIG_MLDSA65_PUBLICKEYBYTES],
                                 const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen,
                                 const uint8_t seed[EJSIG_MLDSA65_SEEDBYTES])
{
	uint8_t pk[MLDSA65_PUBLICKEYBYTES];
	uint8_t sk[MLDSA65_SECRETKEYBYTES];
	int rc = ejsig_mldsa_keypair_internal(pk, sk, seed);
	if (rc == 0)
	{
		rc = ejsig_mldsa_signature(sig, m, mlen, ctx, ctxlen, sk);
	}
	if (rc == 0 && pk_out)
	{
		memcpy(pk_out, pk, sizeof pk);
	}
	sodium_memzero(sk, sizeof sk);
	return rc;
}
#endif
