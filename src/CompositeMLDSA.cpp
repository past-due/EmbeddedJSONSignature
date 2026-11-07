/*
	EmbeddedJSONSignature - v2.0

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

#include "CompositeMLDSA.h"
#include "ejsig_mldsa.h"
#include <sodium.h>
#include <stdexcept>

static_assert(CompositeMLDSA::SECRETKEY_BYTES == EJSIG_MLDSA65_SEEDBYTES + crypto_sign_ed25519_SEEDBYTES, "secret key size");
static_assert(CompositeMLDSA::PUBLICKEY_BYTES == EJSIG_MLDSA65_PUBLICKEYBYTES + crypto_sign_ed25519_PUBLICKEYBYTES, "public key size");
static_assert(CompositeMLDSA::SIGNATURE_BYTES == EJSIG_MLDSA65_SIGBYTES + crypto_sign_ed25519_BYTES, "signature size");

static const char COMPOSITE_PREFIX[] = "CompositeAlgorithmSignatures2025";
static const char COMPOSITE_LABEL[] = "COMPSIG-MLDSA65-Ed25519-SHA512";

void CompositeMLDSA::initSodium()
{
	if (sodium_init() < 0)
	{
		throw std::runtime_error("sodium_init failed");
	}
}

// M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)
static std::vector<unsigned char> messageRepresentative(const unsigned char* message, size_t messageLen, const std::string& context)
{
	if (context.size() > CompositeMLDSA::MAX_CONTEXT_BYTES)
	{
		throw std::runtime_error("Context is longer than " + std::to_string(CompositeMLDSA::MAX_CONTEXT_BYTES) + " bytes");
	}
	unsigned char digest[crypto_hash_sha512_BYTES];
	crypto_hash_sha512(digest, message, static_cast<unsigned long long>(messageLen));

	std::vector<unsigned char> result;
	result.reserve(sizeof(COMPOSITE_PREFIX) - 1 + sizeof(COMPOSITE_LABEL) - 1 + 1 + context.size() + sizeof(digest));
	result.insert(result.end(), COMPOSITE_PREFIX, COMPOSITE_PREFIX + sizeof(COMPOSITE_PREFIX) - 1);
	result.insert(result.end(), COMPOSITE_LABEL, COMPOSITE_LABEL + sizeof(COMPOSITE_LABEL) - 1);
	result.push_back(static_cast<unsigned char>(context.size()));
	result.insert(result.end(), context.begin(), context.end());
	result.insert(result.end(), digest, digest + sizeof(digest));
	return result;
}

bool CompositeMLDSA::verify(const std::vector<unsigned char>& signature, const unsigned char* message, size_t messageLen,
                            const std::string& context, const std::vector<unsigned char>& publicKey)
{
	initSodium();
	const auto mPrime = messageRepresentative(message, messageLen, context);
	if (signature.size() != SIGNATURE_BYTES || publicKey.size() != PUBLICKEY_BYTES)
	{
		return false;
	}

	// The Label is ML-DSA's own context. The application context is only bound into M'.
	const bool mldsaValid = ejsig_mldsa65_verify(signature.data(), mPrime.data(), mPrime.size(),
	                                             reinterpret_cast<const uint8_t*>(COMPOSITE_LABEL), sizeof(COMPOSITE_LABEL) - 1,
	                                             publicKey.data()) == 0;
	const bool ed25519Valid = crypto_sign_ed25519_verify_detached(signature.data() + EJSIG_MLDSA65_SIGBYTES,
	                                                             mPrime.data(), static_cast<unsigned long long>(mPrime.size()),
	                                                             publicKey.data() + EJSIG_MLDSA65_PUBLICKEYBYTES) == 0;
	return mldsaValid && ed25519Valid;
}

#if !defined(EMBEDDEDJSONSIGNATURE_VERIFY_ONLY)

static void checkSecretKey(const std::vector<unsigned char>& secretKey)
{
	if (secretKey.size() != CompositeMLDSA::SECRETKEY_BYTES)
	{
		throw std::runtime_error("Invalid length of secret key - expecting " + std::to_string(CompositeMLDSA::SECRETKEY_BYTES)
		                         + ", received " + std::to_string(secretKey.size()));
	}
}

std::vector<unsigned char> CompositeMLDSA::sign(const unsigned char* message, size_t messageLen, const std::string& context,
                                                const std::vector<unsigned char>& secretKey)
{
	initSodium();
	checkSecretKey(secretKey);
	const auto mPrime = messageRepresentative(message, messageLen, context);

	std::vector<unsigned char> signature(SIGNATURE_BYTES, 0);
	if (ejsig_mldsa65_sign_from_seed(signature.data(), nullptr, mPrime.data(), mPrime.size(),
	                                 reinterpret_cast<const uint8_t*>(COMPOSITE_LABEL), sizeof(COMPOSITE_LABEL) - 1,
	                                 secretKey.data()) != 0)
	{
		throw std::runtime_error("ML-DSA-65 signing failed");
	}

	unsigned char ed25519PublicKey[crypto_sign_ed25519_PUBLICKEYBYTES];
	unsigned char ed25519SecretKey[crypto_sign_ed25519_SECRETKEYBYTES];
	crypto_sign_ed25519_seed_keypair(ed25519PublicKey, ed25519SecretKey, secretKey.data() + EJSIG_MLDSA65_SEEDBYTES);
	const int ed25519Result = crypto_sign_ed25519_detached(signature.data() + EJSIG_MLDSA65_SIGBYTES, nullptr,
	                                                       mPrime.data(), static_cast<unsigned long long>(mPrime.size()),
	                                                       ed25519SecretKey);
	sodium_memzero(ed25519SecretKey, sizeof(ed25519SecretKey));
	if (ed25519Result != 0)
	{
		throw std::runtime_error("Ed25519 signing failed");
	}
	return signature;
}

std::vector<unsigned char> CompositeMLDSA::publicKeyFromSecretKey(const std::vector<unsigned char>& secretKey)
{
	initSodium();
	checkSecretKey(secretKey);

	std::vector<unsigned char> publicKey(PUBLICKEY_BYTES, 0);
	if (ejsig_mldsa65_public_key_from_seed(publicKey.data(), secretKey.data()) != 0)
	{
		throw std::runtime_error("ML-DSA-65 key generation failed");
	}
	unsigned char ed25519SecretKey[crypto_sign_ed25519_SECRETKEYBYTES];
	crypto_sign_ed25519_seed_keypair(publicKey.data() + EJSIG_MLDSA65_PUBLICKEYBYTES, ed25519SecretKey,
	                                 secretKey.data() + EJSIG_MLDSA65_SEEDBYTES);
	sodium_memzero(ed25519SecretKey, sizeof(ed25519SecretKey));
	return publicKey;
}

std::vector<unsigned char> CompositeMLDSA::generateSecretKey()
{
	initSodium();
	std::vector<unsigned char> secretKey(SECRETKEY_BYTES, 0);
	randombytes_buf(secretKey.data(), secretKey.size());
	return secretKey;
}

#endif // !defined(EMBEDDEDJSONSIGNATURE_VERIFY_ONLY)
