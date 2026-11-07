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

#ifndef _EMBEDDED_JSON_SIGNATURE_COMPOSITE_MLDSA_H_
#define _EMBEDDED_JSON_SIGNATURE_COMPOSITE_MLDSA_H_

#include <cstddef>
#include <string>
#include <vector>

// Composite ML-DSA-65 + Ed25519 signatures (RFC 10073, id-MLDSA65-Ed25519-SHA512)
//
// The secret key is the ML-DSA-65 seed followed by the Ed25519 seed.
// The public key and signature are the ML-DSA-65 part followed by the Ed25519 part.
namespace CompositeMLDSA {

const size_t SECRETKEY_BYTES = 32 + 32;
const size_t PUBLICKEY_BYTES = 1952 + 32;
const size_t SIGNATURE_BYTES = 3309 + 64;
const size_t MAX_CONTEXT_BYTES = 255;

// Calls sodium_init(), throwing if it fails
void initSodium();

// Returns true only if both the ML-DSA-65 and the Ed25519 signature are valid
// Throws if context is longer than MAX_CONTEXT_BYTES
bool verify(const std::vector<unsigned char>& signature, const unsigned char* message, size_t messageLen,
            const std::string& context, const std::vector<unsigned char>& publicKey);

#if !defined(EMBEDDEDJSONSIGNATURE_VERIFY_ONLY)
// Throws if the secret key or context is invalid, or signing fails
std::vector<unsigned char> sign(const unsigned char* message, size_t messageLen, const std::string& context,
                                const std::vector<unsigned char>& secretKey);

// Throws if the secret key is invalid
std::vector<unsigned char> publicKeyFromSecretKey(const std::vector<unsigned char>& secretKey);

std::vector<unsigned char> generateSecretKey();
#endif

} // namespace CompositeMLDSA

#endif //_EMBEDDED_JSON_SIGNATURE_COMPOSITE_MLDSA_H_
