// Copyright (c) 2026 The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/scrypt.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <thread>
#include <vector>

BOOST_AUTO_TEST_SUITE(scrypt_tests)

namespace {
struct TestVector {
    //! 80-byte block header, as serialized.
    std::string header_hex;
    //! scrypt(N=1024, r=1, p=1, dkLen=32) with the header as password and salt, shown as a uint256.
    std::string pow_hash;
};

// The expected values were computed with OpenSSL's scrypt through Python's hashlib.scrypt().
const std::vector<TestVector> TEST_VECTORS{
    // Bells mainnet and testnet genesis header.
    {"010000000000000000000000000000000000000000000000000000000000000000000000696ad20e2dd4365c7459b4a4a5af743d5e92c6da3229e6532cd605f6533f2a5b1aae7652f0ff0f1ec1ad0000",
     "000002d1dd8b388093f6292ed0ce50687d877feaa64c9fd0030a0bcdcc72d15f"},
    // Bells regtest genesis header.
    {"010000000000000000000000000000000000000000000000000000000000000000000000696ad20e2dd4365c7459b4a4a5af743d5e92c6da3229e6532cd605f6533f2a5b1aae76520f0f0f2069000000",
     "01e4dfc55b3ee78c6d36a76a66af38c1195b6854948b58ed5c88497514dbdadd"},
    {std::string(160, '0'),
     "694b3a55a61339b43c01421b13f710e22e33a7eabda1cd48103bb9f376081d16"},
    {std::string(160, 'f'),
     "27d13df38beeeb31aceddb5cf577e91574e35e3786547478f9edec149c065352"},
};

uint256 ScryptHash(const std::vector<unsigned char>& header)
{
    uint256 hash;
    scrypt_1024_1_1_256(reinterpret_cast<const char*>(header.data()), reinterpret_cast<char*>(hash.begin()));
    return hash;
}
} // namespace

BOOST_AUTO_TEST_CASE(scrypt_hash_vectors)
{
    for (const auto& vector : TEST_VECTORS) {
        const auto header{ParseHex(vector.header_hex)};
        BOOST_REQUIRE_EQUAL(header.size(), 80U);
        BOOST_CHECK_EQUAL(ScryptHash(header).GetHex(), vector.pow_hash);
        // The scratchpad is reused between calls; a second call must give the same result.
        BOOST_CHECK_EQUAL(ScryptHash(header).GetHex(), vector.pow_hash);
    }
}

BOOST_AUTO_TEST_CASE(scrypt_hash_threads)
{
    // Each thread has its own scratchpad.
    std::vector<std::string> results(8);
    std::vector<std::thread> threads;
    for (size_t i = 0; i < results.size(); ++i) {
        threads.emplace_back([&results, i] {
            const auto& vector{TEST_VECTORS[i % TEST_VECTORS.size()]};
            const auto header{ParseHex(vector.header_hex)};
            for (int round = 0; round < 20; ++round) {
                results[i] = ScryptHash(header).GetHex();
            }
        });
    }
    for (auto& thread : threads) thread.join();
    for (size_t i = 0; i < results.size(); ++i) {
        BOOST_CHECK_EQUAL(results[i], TEST_VECTORS[i % TEST_VECTORS.size()].pow_hash);
    }
}

BOOST_AUTO_TEST_SUITE_END()
