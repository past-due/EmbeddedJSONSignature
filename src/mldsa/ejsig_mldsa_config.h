/*
 * Copyright (c) The mldsa-native project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* EmbeddedJSONSignature's mldsa-native configuration.
 * ML-DSA-65 only, with the portable C backend and randomness from libsodium.
 * Options left out keep the defaults described in mldsa-native/mldsa/mldsa_native_config.h.
 *
 * Define EJSIG_MLDSA_VERIFY_ONLY (ex. from CMake) for a verify-only build,
 * with no key generation, signing or randombytes (and no libsodium dependency). */

#ifndef EJSIG_MLDSA_CONFIG_H
#define EJSIG_MLDSA_CONFIG_H

#define MLD_CONFIG_PARAMETER_SET 65
#define MLD_CONFIG_NAMESPACE_PREFIX ejsig_mldsa

/* ejsig_mldsa.c includes mldsa_native.c, so all of mldsa-native (including its API) is static to that file */
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static
#define MLD_CONFIG_EXTERNAL_API_QUALIFIER static

#if defined(EJSIG_MLDSA_VERIFY_ONLY)

#define MLD_CONFIG_NO_KEYPAIR_API
#define MLD_CONFIG_NO_SIGN_API
#define MLD_CONFIG_NO_RANDOMIZED_API

#else /* !EJSIG_MLDSA_VERIFY_ONLY */

#define MLD_CONFIG_CUSTOM_RANDOMBYTES
/* mldsa_native.h also includes this file, so only pull these headers into mldsa-native's own unit */
#if defined(MLD_BUILD_INTERNAL) && !defined(__ASSEMBLER__)
#include <stdint.h>
#include <sodium.h>
#include "src/sys.h" /* needs mldsa-native's mldsa/ directory on the include path */
static MLD_INLINE int mld_randombytes(uint8_t *ptr, size_t len)
{
	randombytes_buf(ptr, len); /* can't fail */
	return 0;
}
#endif

#endif /* !EJSIG_MLDSA_VERIFY_ONLY */

#endif /* EJSIG_MLDSA_CONFIG_H */
