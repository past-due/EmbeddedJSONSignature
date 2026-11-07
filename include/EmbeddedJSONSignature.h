/*
	EmbeddedJSONSignature - v2.0

	Copyright (c) 2020 past-due (https://github.com/past-due)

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

#ifndef _EMBEDDED_JSON_SIGNATURE_H_
#define _EMBEDDED_JSON_SIGNATURE_H_

#include <string>
#include <vector>

// Implement a simple embedded JSON signature algorithm
//
// Signing:
// - take a valid JSON object (as a string)
// - compute the digital signature of the entire JSON object string, as-is
// - embed the digital signature *immediately* after the opening "{",
//   as a valid key/value pair with key "SIGNATURE", value "<base64 of signature>", and a trailing comma
// The output is a valid JSON object which embeds its own signature, assuming the input JSON object has at least one key/value pair.
//
// Verifying:
// - take a JSON object string
// - find and extract the "SIGNATURE" key/value pair that occurs immediately after the opening "{" (through its trailing comma)
//   - yielding: (1) the original JSON object string (before signing) & (2) the SIGNATURE key/value pair
// - verify the digital signature on the *original* JSON object string
//
// Example:
//	- original json:
//		{
//			"example key": "example value"
//		}
//	- signed json output:
//		{"SIGNATURE":"<signature base64>",
//			"example key": "example value"
//		}
//
// Notes:
//	- The validity of the signature is dependent upon the output JSON object maintaining its byte-for-byte form.
//	  i.e.
//		Acceptable transformations of output JSON:
//		- Lossless compression & decompression (ex. gzip)
//		Not acceptable (will break the signature):
//		- Minifying / reformatting / manipulating whitespace / etc
//	- Apply any formatting / minifying / etc *before* signing.
//
// v2 adds composite ML-DSA-65 + Ed25519 signatures (RFC 10073, id-MLDSA65-Ed25519-SHA512),
// embedded the same way but with key "SIGNATURE2":
//
// Signing:
// - take a valid JSON object (as a string) with at least one key/value pair
// - compute the composite signature of the entire JSON object string, as-is, for a context string
// - embed it *immediately* after the opening "{",
//   as a valid key/value pair with key "SIGNATURE2", value "MLDSA65-Ed25519.<signature base64>", and a trailing comma
//
// Verifying:
// - find and extract the "SIGNATURE2" key/value pair that occurs immediately after the opening "{"
// - verify the composite signature on the *original* JSON object string, for the same context string
//   (both the ML-DSA-65 and the Ed25519 signature must be valid)
//
// Example:
//	- signed json output:
//		{"SIGNATURE2":"MLDSA65-Ed25519.<signature base64>",
//			"example key": "example value"
//		}
//
// Notes:
//	- The same notes as v1 apply.
//	- The context string (at most 255 bytes) is chosen by the application, ex. one per kind of document.
//	  A signature only verifies with the context string it was made for.
//	- Secret key: base64 of the ML-DSA-65 seed (32 bytes) followed by the Ed25519 seed (32 bytes)
//	- Public key: base64 of the ML-DSA-65 public key (1952 bytes) followed by the Ed25519 public key (32 bytes)
//	- Define EMBEDDEDJSONSIGNATURE_VERIFY_ONLY (CMake option of the same name) to leave out v2 signing.
//
class EmbeddedJSONSignature {
public:
	// Signs a JSON object, returning the JSON object with a signature embedded (as a prepended "SIGNATURE" key/value pair)
	// The output is still a valid JSON object, assuming the input JSON object has at least one key/value pair.
	//
	// Requires a secret key compatible with libsodium's "public-key-signature" functions
	//
	// To generate a new signing keypair, see `crypto_sign_keypair`:
	// - https://libsodium.gitbook.io/doc/public-key_cryptography/public-key_signatures#key-pair-generation
	static std::string signJson(const std::string& originalJson, const std::string& base64SecretKey);
	static std::string signJson(const std::string& originalJson, const std::vector<unsigned char>& secretKeyBytes);

	// Verifies a JSON object signed by `signJson`
	// Sets `output_originalJson` to the original JSON object that was signed (i.e. minus the prepended "SIGNATURE" key/value pair)
	// Returns `true` if a signature was found and is valid
	//
	// Requires a public key compatible with libsodium's "public-key-signature" functions
	static bool verifySignedJson(const std::string& signedJson, const std::string& base64PublicKey, std::string& output_originalJson);
	static bool verifySignedJson(const std::string& signedJson, const std::vector<unsigned char>& publicKeyBytes, std::string& output_originalJson);
	static bool verifySignedJson(const char *signedJson, size_t signedJsonLen, const std::string& base64PublicKey, std::string& output_originalJson);
	static bool verifySignedJson(const char *signedJson, size_t signedJsonLen, const std::vector<unsigned char>& publicKeyBytes, std::string& output_originalJson);
public:
	// v2 (composite ML-DSA-65 + Ed25519)

	enum class VerifyStatus
	{
		Valid,
		InvalidSignature, // a "SIGNATURE2" key/value pair was found, but isn't a valid signature for any of the public keys
		Malformed // no "SIGNATURE2" key/value pair was found
	};

	class VerifyResult
	{
	public:
		VerifyResult(VerifyStatus status, std::string payload);
		VerifyStatus status() const { return m_status; }
		bool valid() const { return m_status == VerifyStatus::Valid; }
		// The original JSON object if the signature is valid, otherwise empty
		const std::string& verifiedPayload() const;
		// The original JSON object whether or not the signature is valid (empty if Malformed)
		// NOTE: This is untrusted data unless valid() is true.
		const std::string& unverifiedPayload() const { return m_payload; }
	private:
		VerifyStatus m_status;
		std::string m_payload;
	};

	struct KeyPairV2
	{
		std::string base64SecretKey;
		std::string base64PublicKey;
	};

#if !defined(EMBEDDEDJSONSIGNATURE_VERIFY_ONLY)
	// Signs a JSON object, returning the JSON object with a signature embedded (as a prepended "SIGNATURE2" key/value pair)
	// Throws if the input isn't a JSON object with at least one key/value pair, or the key or context is invalid
	static std::string signJsonV2(const std::string& originalJson, const std::string& base64SecretKey, const std::string& context);

	static KeyPairV2 generateKeyPairV2();
	// Throws if the secret key is invalid
	static std::string publicKeyFromSecretKeyV2(const std::string& base64SecretKey);
#endif

	// Verifies a JSON object signed by `signJsonV2`, accepting a signature from any of base64PublicKeys
	// Throws if no public keys are given, a public key is invalid, or the context is longer than 255 bytes
	static VerifyResult verifySignedJsonV2(const std::string& signedJson, const std::vector<std::string>& base64PublicKeys, const std::string& context);
	static VerifyResult verifySignedJsonV2(const char *signedJson, size_t signedJsonLen, const std::vector<std::string>& base64PublicKeys, const std::string& context);
public:
	// Base64 helpers
	static std::string b64Encode(const std::vector<unsigned char> &bytes);
	static std::vector<unsigned char> b64Decode(const std::string &str);
};

#endif //_EMBEDDED_JSON_SIGNATURE_H_
