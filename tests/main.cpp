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

#include "EmbeddedJSONSignature.h"
#include "CompositeMLDSA.h"
#include "rfc10073_vectors.h"
#include <sodium.h>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

static int failures = 0;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			std::cerr << __FILE__ << ":" << __LINE__ << ": CHECK(" #cond ") failed" << std::endl; \
			++failures; \
		} \
	} while (0)

#define CHECK_THROWS(expr) \
	do { \
		bool thrown = false; \
		try { (void)(expr); } catch (const std::exception&) { thrown = true; } \
		if (!thrown) { \
			std::cerr << __FILE__ << ":" << __LINE__ << ": CHECK_THROWS(" #expr ") did not throw" << std::endl; \
			++failures; \
		} \
	} while (0)

typedef EmbeddedJSONSignature EJS;

static std::string b64DecodeToString(const char* base64)
{
	const auto bytes = EJS::b64Decode(base64);
	return std::string(bytes.begin(), bytes.end());
}

static void testV1RoundTrip()
{
	std::vector<unsigned char> pk(crypto_sign_PUBLICKEYBYTES);
	std::vector<unsigned char> sk(crypto_sign_SECRETKEYBYTES);
	crypto_sign_keypair(pk.data(), sk.data());

	const std::string json = "{\"example key\": \"example value\"}";
	const std::string signedJson = EJS::signJson(json, sk);
	std::string output;
	CHECK(EJS::verifySignedJson(signedJson, pk, output));
	CHECK(output == json);
	CHECK(!EJS::verifySignedJson(signedJson.substr(0, signedJson.size() - 2) + "x}", pk, output));
}

static void testRfc10073Vectors()
{
	const auto message = EJS::b64Decode(RFC10073_MESSAGE);
	const std::string context = b64DecodeToString(RFC10073_CONTEXT);
	const auto publicKey = EJS::b64Decode(RFC10073_PUBLIC_KEY);
	const auto signature = EJS::b64Decode(RFC10073_SIGNATURE);
	const auto signatureWithContext = EJS::b64Decode(RFC10073_SIGNATURE_WITH_CONTEXT);

	CHECK(CompositeMLDSA::verify(signature, message.data(), message.size(), "", publicKey));
	CHECK(CompositeMLDSA::verify(signatureWithContext, message.data(), message.size(), context, publicKey));
	CHECK(!CompositeMLDSA::verify(signature, message.data(), message.size(), context, publicKey));
	CHECK(!CompositeMLDSA::verify(signatureWithContext, message.data(), message.size(), "", publicKey));

#if !defined(EMBEDDEDJSONSIGNATURE_VERIFY_ONLY)
	CHECK(EJS::publicKeyFromSecretKeyV2(RFC10073_SECRET_KEY) == RFC10073_PUBLIC_KEY);

	const auto newSignature = CompositeMLDSA::sign(message.data(), message.size(), context, EJS::b64Decode(RFC10073_SECRET_KEY));
	CHECK(CompositeMLDSA::verify(newSignature, message.data(), message.size(), context, publicKey));
#endif
}

#if !defined(EMBEDDEDJSONSIGNATURE_VERIFY_ONLY)

static const char TEST_JSON[] = "{\"validThru\":\"2026-11-08T00:00:00+00:00\",\"channels\":[]}";
static const char TEST_CONTEXT[] = "ejsig-test";
static const char SIGNATURE_PREFIX[] = "{\"SIGNATURE2\":\"MLDSA65-Ed25519.";

// Returns signedJson with its base64 signature value replaced
static std::string withSignatureValue(const std::string& signedJson, const std::string& value)
{
	const size_t valueBegin = sizeof(SIGNATURE_PREFIX) - 1;
	const size_t valueEnd = signedJson.find('"', valueBegin);
	return signedJson.substr(0, valueBegin) + value + signedJson.substr(valueEnd);
}

static std::string signatureValue(const std::string& signedJson)
{
	const size_t valueBegin = sizeof(SIGNATURE_PREFIX) - 1;
	return signedJson.substr(valueBegin, signedJson.find('"', valueBegin) - valueBegin);
}

static EJS::VerifyStatus verifyStatus(const std::string& signedJson, const std::string& publicKey, const std::string& context = TEST_CONTEXT)
{
	return EJS::verifySignedJsonV2(signedJson, std::vector<std::string>{publicKey}, context).status();
}

static void testV2RoundTrip()
{
	const auto keyPair = EJS::generateKeyPairV2();
	CHECK(EJS::b64Decode(keyPair.base64SecretKey).size() == CompositeMLDSA::SECRETKEY_BYTES);
	CHECK(EJS::publicKeyFromSecretKeyV2(keyPair.base64SecretKey) == keyPair.base64PublicKey);

	const std::string signedJson = EJS::signJsonV2(TEST_JSON, keyPair.base64SecretKey, TEST_CONTEXT);
	CHECK(signedJson.compare(0, sizeof(SIGNATURE_PREFIX) - 1, SIGNATURE_PREFIX) == 0);
	CHECK(signedJson.size() == (sizeof(SIGNATURE_PREFIX) - 1) + 4500 + 2 + (sizeof(TEST_JSON) - 1) - 1);

	const auto result = EJS::verifySignedJsonV2(signedJson, std::vector<std::string>{keyPair.base64PublicKey}, TEST_CONTEXT);
	CHECK(result.status() == EJS::VerifyStatus::Valid);
	CHECK(result.valid());
	CHECK(result.verifiedPayload() == TEST_JSON);
	CHECK(result.unverifiedPayload() == TEST_JSON);

	// Signing is hedged, so signatures differ but both verify
	const std::string signedAgain = EJS::signJsonV2(TEST_JSON, keyPair.base64SecretKey, TEST_CONTEXT);
	CHECK(signedAgain != signedJson);
	CHECK(verifyStatus(signedAgain, keyPair.base64PublicKey) == EJS::VerifyStatus::Valid);

	// The longest allowed context
	const std::string longContext(CompositeMLDSA::MAX_CONTEXT_BYTES, 'c');
	CHECK(verifyStatus(EJS::signJsonV2(TEST_JSON, keyPair.base64SecretKey, longContext), keyPair.base64PublicKey, longContext) == EJS::VerifyStatus::Valid);
}

static void testV2InvalidSignatures()
{
	const auto keyPair = EJS::generateKeyPairV2();
	const auto otherKeyPair = EJS::generateKeyPairV2();
	const std::string signedJson = EJS::signJsonV2(TEST_JSON, keyPair.base64SecretKey, TEST_CONTEXT);

	// Changed payload: unverifiedPayload() still returns it
	std::string changedJson = signedJson;
	changedJson[changedJson.size() - 3] = '1';
	const auto changedResult = EJS::verifySignedJsonV2(changedJson, std::vector<std::string>{keyPair.base64PublicKey}, TEST_CONTEXT);
	CHECK(changedResult.status() == EJS::VerifyStatus::InvalidSignature);
	CHECK(changedResult.verifiedPayload().empty());
	CHECK(changedResult.unverifiedPayload() == "{" + changedJson.substr(signedJson.find("\",") + 2));

	CHECK(verifyStatus(signedJson, keyPair.base64PublicKey, "ejsig-other") == EJS::VerifyStatus::InvalidSignature);
	CHECK(verifyStatus(signedJson, keyPair.base64PublicKey, "") == EJS::VerifyStatus::InvalidSignature);
	CHECK(verifyStatus(signedJson, otherKeyPair.base64PublicKey) == EJS::VerifyStatus::InvalidSignature);

	// Each component on its own must be valid
	const auto signature = EJS::b64Decode(signatureValue(signedJson));
	auto mldsaChanged = signature;
	mldsaChanged[0] ^= 0x01;
	CHECK(verifyStatus(withSignatureValue(signedJson, EJS::b64Encode(mldsaChanged)), keyPair.base64PublicKey) == EJS::VerifyStatus::InvalidSignature);
	auto ed25519Changed = signature;
	ed25519Changed[ed25519Changed.size() - 1] ^= 0x01;
	CHECK(verifyStatus(withSignatureValue(signedJson, EJS::b64Encode(ed25519Changed)), keyPair.base64PublicKey) == EJS::VerifyStatus::InvalidSignature);

	// Signatures of the wrong length, or not in base64
	const std::vector<unsigned char> shortSignature(signature.begin(), signature.end() - 3);
	CHECK(verifyStatus(withSignatureValue(signedJson, EJS::b64Encode(shortSignature)), keyPair.base64PublicKey) == EJS::VerifyStatus::InvalidSignature);
	CHECK(verifyStatus(withSignatureValue(signedJson, ""), keyPair.base64PublicKey) == EJS::VerifyStatus::InvalidSignature);
	CHECK(verifyStatus(withSignatureValue(signedJson, "not base64!"), keyPair.base64PublicKey) == EJS::VerifyStatus::InvalidSignature);

	// Another algorithm
	std::string otherAlgorithm = signedJson;
	otherAlgorithm.replace(otherAlgorithm.find("MLDSA65"), 7, "MLDSA44");
	CHECK(verifyStatus(otherAlgorithm, keyPair.base64PublicKey) == EJS::VerifyStatus::InvalidSignature);
}

static void testV2Malformed()
{
	const auto keyPair = EJS::generateKeyPairV2();
	const std::string signedJson = EJS::signJsonV2(TEST_JSON, keyPair.base64SecretKey, TEST_CONTEXT);

	const std::vector<std::string> malformed = {
		"",
		TEST_JSON,
		"{\"SIGNATURE\":\"abc\",\"a\":1}",
		"{\"SIGNATURE2\":\"",
		"{\"SIGNATURE2\":\"MLDSA65-Ed25519.abc",
		"{\"SIGNATURE2\":\"MLDSA65-Ed25519.abc\"",
		"{\"SIGNATURE2\":\"MLDSA65-Ed25519.abc\"}",
		" " + signedJson,
	};
	for (const auto& input : malformed)
	{
		const auto result = EJS::verifySignedJsonV2(input, std::vector<std::string>{keyPair.base64PublicKey}, TEST_CONTEXT);
		CHECK(result.status() == EJS::VerifyStatus::Malformed);
		CHECK(result.verifiedPayload().empty());
		CHECK(result.unverifiedPayload().empty());
	}
	CHECK(EJS::verifySignedJsonV2(nullptr, 0, std::vector<std::string>{keyPair.base64PublicKey}, TEST_CONTEXT).status() == EJS::VerifyStatus::Malformed);

	// A v1 signature isn't a v2 signature
	std::vector<unsigned char> pk(crypto_sign_PUBLICKEYBYTES);
	std::vector<unsigned char> sk(crypto_sign_SECRETKEYBYTES);
	crypto_sign_keypair(pk.data(), sk.data());
	CHECK(verifyStatus(EJS::signJson(TEST_JSON, sk), keyPair.base64PublicKey) == EJS::VerifyStatus::Malformed);
}

static void testV2MultiplePublicKeys()
{
	const auto keyPair = EJS::generateKeyPairV2();
	const auto otherKeyPair = EJS::generateKeyPairV2();
	const std::string signedJson = EJS::signJsonV2(TEST_JSON, keyPair.base64SecretKey, TEST_CONTEXT);

	CHECK(EJS::verifySignedJsonV2(signedJson, std::vector<std::string>{otherKeyPair.base64PublicKey, keyPair.base64PublicKey}, TEST_CONTEXT).valid());
	CHECK(!EJS::verifySignedJsonV2(signedJson, std::vector<std::string>{otherKeyPair.base64PublicKey, otherKeyPair.base64PublicKey}, TEST_CONTEXT).valid());
}

static void testV2InvalidArguments()
{
	const auto keyPair = EJS::generateKeyPairV2();
	const std::string tooLongContext(CompositeMLDSA::MAX_CONTEXT_BYTES + 1, 'c');

	CHECK_THROWS(EJS::signJsonV2("", keyPair.base64SecretKey, TEST_CONTEXT));
	CHECK_THROWS(EJS::signJsonV2("{}", keyPair.base64SecretKey, TEST_CONTEXT));
	CHECK_THROWS(EJS::signJsonV2("{ \r\n\t}", keyPair.base64SecretKey, TEST_CONTEXT));
	CHECK_THROWS(EJS::signJsonV2("{ ", keyPair.base64SecretKey, TEST_CONTEXT));
	CHECK_THROWS(EJS::signJsonV2("[1]", keyPair.base64SecretKey, TEST_CONTEXT));
	CHECK_THROWS(EJS::signJsonV2(std::string(" ") + TEST_JSON, keyPair.base64SecretKey, TEST_CONTEXT));
	CHECK_THROWS(EJS::signJsonV2(TEST_JSON, keyPair.base64PublicKey, TEST_CONTEXT));
	CHECK_THROWS(EJS::signJsonV2(TEST_JSON, "", TEST_CONTEXT));
	CHECK_THROWS(EJS::signJsonV2(TEST_JSON, keyPair.base64SecretKey, tooLongContext));
	CHECK_THROWS(EJS::publicKeyFromSecretKeyV2(keyPair.base64PublicKey));

	const std::string signedJson = EJS::signJsonV2(TEST_JSON, keyPair.base64SecretKey, TEST_CONTEXT);
	CHECK_THROWS(EJS::verifySignedJsonV2(signedJson, std::vector<std::string>{}, TEST_CONTEXT));
	CHECK_THROWS(EJS::verifySignedJsonV2(signedJson, std::vector<std::string>{keyPair.base64SecretKey}, TEST_CONTEXT));
	CHECK_THROWS(EJS::verifySignedJsonV2(signedJson, std::vector<std::string>{keyPair.base64PublicKey, ""}, TEST_CONTEXT));
	CHECK_THROWS(EJS::verifySignedJsonV2(signedJson, std::vector<std::string>{keyPair.base64PublicKey}, tooLongContext));
	CHECK_THROWS(EJS::verifySignedJsonV2(nullptr, 1, std::vector<std::string>{keyPair.base64PublicKey}, TEST_CONTEXT));
}

#endif // !defined(EMBEDDEDJSONSIGNATURE_VERIFY_ONLY)

int main()
{
	if (sodium_init() < 0)
	{
		std::cerr << "sodium_init failed" << std::endl;
		return 1;
	}

	testV1RoundTrip();
	testRfc10073Vectors();
#if !defined(EMBEDDEDJSONSIGNATURE_VERIFY_ONLY)
	testV2RoundTrip();
	testV2InvalidSignatures();
	testV2Malformed();
	testV2MultiplePublicKeys();
	testV2InvalidArguments();
#endif

	if (failures > 0)
	{
		std::cerr << failures << " check(s) failed" << std::endl;
		return 1;
	}
	std::cout << "All checks passed" << std::endl;
	return 0;
}
