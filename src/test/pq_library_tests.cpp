// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <pq/pq_api.h>

#include <crypto/sha256.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <optional>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

const std::array<const pq::SchemeInfo*, 5> ALL_SCHEMES{
    &pq::kFalcon512Info, &pq::kFalcon1024Info, &pq::kMLDSA44Info, &pq::kMLDSA65Info, &pq::kMLDSA87Info};

bool IsFalcon(const pq::SchemeInfo& info)
{
    return info.id == pq::SchemeId::FALCON_512 || info.id == pq::SchemeId::FALCON_1024;
}

std::string Sha256Hex(std::span<const unsigned char> data)
{
    unsigned char hash[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(data.data(), data.size()).Finalize(hash);
    return HexStr(hash);
}

struct PQKeyPair {
    Bytes pk;
    Bytes sk;
};

PQKeyPair NewKey(const pq::SchemeInfo& info)
{
    PQKeyPair key{Bytes(info.pubkey_bytes), Bytes(info.seckey_bytes)};
    BOOST_REQUIRE(pq::GenerateKeyPair(info, key.pk, key.sk));
    return key;
}

// A Falcon-512 key and two signatures made by Tidecoin (src/test/data/falcon512_messages.json
// at aa8248c386). Both signatures have the current encoding. The first is inside the norm
// bound of Falcon, 34,034,726. The second is outside it and inside the looser bound that
// Tidecoin accepts for its old coins.
const std::string TIDECOIN_FALCON512_PK{
    "093d8d2215cf96ca4e446973586e5a25027f61a580c7bc02f644c80a7097746b44180e972f422edb882f63ab70ac3674a2b94a86dee3321977557df3"
    "b99557515d5692b9ca522640f243263a5d312f90b5d7d41df9bd68e685ed0bf84231636aff565a5f2461f6fc0a5f426c2d1abdcb7a34bc1b2a3e6358"
    "7272fe317792b7260c2e7311931954282bf02fab5a3d9d13c72215d713d6dfa5d944e36600b1a41c577971b4f9a469c6da54f8db49b44b278200e822"
    "256f7d11f298a121914a00709fa8ef0b602dd03232e113d5bfe1ea4822a9f9c0006bd6474cff540907c3ffad3a15d6fbea9d05af5b215408f8c643b4"
    "058226f114539dedc713fc8a30867c0b18d08a45686c6695e5557f2fddfca50596972dcd7881994cc4763ed0c02d46d70b25754a0b45bf4ce1746a7b"
    "1c45aa28d9677428bbb1854c412464ddab557289aa27a53961316119dc5208d216697383c33a1d26613f990c8ea6c7c02b5d83b4a9c3eb6999898426"
    "19a072176835303cb269d5aa90be79a802c0ec3dfd9c67e8d76ca7b62c6bef1a4c4bf46703a08298a421591841554e0aeecff2c30af8245d32ca180c"
    "5a5e9eb9e3c223dc83b52264a15e93421eb831c86b21bc4c3f33789ba26d2597164de5b41fbd8ee7f8a9667be04135e64e8a712694659943692b4e3d"
    "c2b518b20af54f500b23fc4f5106a7631a983e48e589d41744939e7b21d72f8f264da5c20b5fb1b765c267448c8e5829125144672629c411d2c4e636"
    "0544f3c02e1bb813b1e5f45e9497b2cc9a8accca1299820014c81936b0811b580259d1bf8a9956a1d6ee290a6e287f8850943a0ee42813386210bd80"
    "5aca8e7870880634a2035869e3f54fd4eaa29504d1c9c7389f124da675907348a87bb760dbb94e9dcf357b516399f666eb824c8b06fc0917a71e7452"
    "1110ab1ed75ca91558294e21cf580c124776cda71448afe8b808040169b0b706dacea1511497cd6d7631d116951b0d4c59bc7896a10ff9b9729f8234"
    "2ca93eb68a5045d6527556e91a87527998c262e960cf298aed53249703649cbc0b04b6c084b5e59ae72387c46f7026f8bf5e4a00d2e5e5144fc2377d"
    "55eb785d7e6f66f5b3f70b8c6366dab540d1c05a354bf43628835e467d7ac8887c01d45dd982a2bd3725b7f6b7dbc53728bd55a78c4cac56fad681c7"
    "3645508adabf27e21da0a216ec0633112e6062e087166ba6b378450a43526e979956110f4a4474001899263d62435622225a51cd999498637d"};
const std::string TIDECOIN_STRICT_MSG{"3806da5f1ec28b7982ab6711f859f250de33367b367b25609ca73c3d93502e6b"};
const std::string TIDECOIN_STRICT_SIG{
    "395a00cf5bc1445c97b710cfab8755207d19a80fcccc690646fa6929f7f53db6a57e2e2d26a5c0930831957fe6e4957a874516270e055165b0f3baf2"
    "38b2e5894c139d12e5fa7158e590e99da6b4ce60af0766adb4485a94f86057820112ecf01b8cba02c641260fc65a43d1c295aac32f2ed23a9be110e0"
    "cfcfe493a52e65d564aa06e8748fb73289e7fcf0a11e4e4e225e8ba5dd59e214482169f59a0454f6d2239d43e7a853cf0f0a08626f324ed90c5c0f92"
    "a8e0c239cc536eba69ce967e2c600883706c5a6b478e1f3c6364c28042f30c0c232eadedd40463476996ee5a3cdaee91e254188f6a5cdc13861c81e4"
    "d9791cb987753f12396ae32d480dd4ae10e391c6911c92af3b8b73134bc813a493bceea5b12f4b92abcba9b8e882437e60e3dfed4e1b56c79469d25b"
    "94c577de4e7ad673a4300ea4355c9525cf0aeccd89d938c02632a8d401b93250f1519d5b5c74b05b9513a29e2d30e319535b582b75c254fe20cf9a59"
    "cfd9a33b2fee5602d5ee2f9a883699949d6c3709cbcebf3453f53113ac3959d18b53128c8930fa214dcf03023973b669e3597e7815bdcaa1af6cd27b"
    "2d1c856fa537bfee5fe41133d4232b3d5f3c81f14cac46bbf9823f96b58ae745eef2e0cb233a1a64052eb32f70c94ae797a7ac90881c176e41d9e60b"
    "2350c5e2a27e185dae38c688567cdaa1bbee818bcdcb62243e3e278b21db4d77b5e9a66730cc5ca254a9bbbbbd4598dd0be32fce4d628c410021270e"
    "01077024d6caecae9fa2fe130c2222e4f3d2f66bad68860b521ad73f2c95ca46dbd72f8dd224941bdbecd50ae466b2b59475618c4e745ecd4adda8d4"
    "a8641308b7a6e922877ed6acd86dabe2aabad8b772aae27a4dcabfb6a3a7563ad3db134a1bce1d41937cf5aeeabfd1ead14db7eacd4e7e48"};
const std::string TIDECOIN_LOOSE_MSG{"27d932bfb6c84fa667cf0f86b5f2e856511339af4f9582e1ca619e0ba4373326"};
const std::string TIDECOIN_LOOSE_SIG{
    "39b93b5e563c359b6b7e111412ad6cb1a85dc3ced4a2616b04725e8d174c46acdba6eff3aa45f7e5066ecd67513d5efd1cafb5513cede5bb8ed95324"
    "2b1d0732544e5fe622433c721a7c132ca430ac5c08a76ddbe42df26c118cc7a0572c9ee450cedba3bb6c7b23b03e190a3ebe666f748521165ede9a1a"
    "8a90fbdc3bdf5f4daf5530074e9b3a97d113f788a5690e14472a6d5019b2b3c62c54ad6678b867ebf45e6c363dac3145fa471ef5973709034a3aa698"
    "2c28457f72872824b4dd89113d26fecdc6b20c5f51067f45d7670f0381077f399e82ddada04ad744b10c189781386fd0f6230742c48c8c15dd8830e6"
    "2ee2e4d092e5ae29c89546900804ce4f27b9977553f6826e0d0a22917875ec3bafb6cd30356711fcc3b384e3babafd5a05290c40932266c43bb1ddda"
    "fe6f7bcd8281cc45590f317fe8e34df5bd26bebd7cc8810979549cc2a5316819b663a82886a4d8134a8434e8ec8bdcc6a4c22857b609cf9b52fa9e5d"
    "645b7699635352dc5a3b546cb10a43ac4d8cd763336d7ccd1409170c78d0da60932420b2f4b3663539b67595653d03822454ce06c1917eb20f4a5b6a"
    "b930cd6ff3cef7fe6444dd0786a39ee9b323d4c5b6ce2e4ccef3d66409156c90f428c9b45cfc198865b03d9e3c45ba496dd9170aae87ee578c22bb2c"
    "7f95d6ab0af43f59a4b4a2dfd1919a62da56c6b820c94b50d56b19618d421057b964cc15ff6eb3df106b1ed8631c83124f9acd5efb984d00a2e4f219"
    "5716e08ffb2a4654a4fa58efb26c45482deff4a090a4374aba0aeb72b77f9942bd279b41f1d184a680dd2a4d7d2df0d5a0bb1e118d666bb96ffa5ff6"
    "d1639bcd87c65c62a2bfee0aea6f9cec7993645d9877339cf6f66fcce27a844474e4447fbe563701a99edff40dd0df318601e5481b03838c65dae4a8"
    "6684e1"};

/** What a compressed Falcon-512 signature body leaves free: the sign bits of the
 *  coefficients that are zero, and the bits after the last coefficient. */
struct FalconFreeBits {
    std::vector<size_t> zero_sign_bits; //!< Bit positions, counted from the first bit of the signature.
    unsigned unused_bits{0};
};

std::optional<FalconFreeBits> ParseFalcon512(std::span<const unsigned char> sig)
{
    constexpr size_t BODY_START{41}; // header byte and 40 byte nonce
    if (sig.size() <= BODY_START || sig[0] != pq::kFalcon512SigHeader) return std::nullopt;
    FalconFreeBits out;
    size_t pos{BODY_START * 8};
    const size_t end{sig.size() * 8};
    const auto bit = [&](size_t p) { return (sig[p / 8] >> (7 - p % 8)) & 1; };
    for (int i = 0; i < 512; ++i) {
        if (pos + 8 > end) return std::nullopt;
        const size_t sign_pos{pos};
        unsigned magnitude{0};
        for (int b = 0; b < 7; ++b) magnitude = (magnitude << 1) | bit(pos + 1 + b);
        pos += 8;
        while (true) {
            if (pos >= end) return std::nullopt;
            if (bit(pos++)) break;
            magnitude += 128;
        }
        if (magnitude == 0) out.zero_sign_bits.push_back(sign_pos);
    }
    if (end - pos >= 8) return std::nullopt;
    out.unused_bits = end - pos;
    return out;
}

void SetBit(Bytes& data, size_t pos)
{
    data[pos / 8] |= 1U << (7 - pos % 8);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_library_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(scheme_table)
{
    struct Expected {
        const pq::SchemeInfo* info;
        uint8_t prefix;
        size_t pk, sk, sig_max, sig_sign_max;
    };
    const Expected expected[]{
        {&pq::kFalcon512Info, 0x07, 897, 1281, 752, 666},
        {&pq::kFalcon1024Info, 0x08, 1793, 2305, 1462, 1280},
        {&pq::kMLDSA44Info, 0x09, 1312, 2560, 2420, 2420},
        {&pq::kMLDSA65Info, 0x0A, 1952, 4032, 3309, 3309},
        {&pq::kMLDSA87Info, 0x0B, 2592, 4896, 4627, 4627},
    };
    for (const auto& e : expected) {
        BOOST_TEST_CONTEXT(e.info->name) {
            BOOST_CHECK_EQUAL(e.info->prefix, e.prefix);
            BOOST_CHECK_EQUAL(static_cast<uint8_t>(e.info->id), e.prefix);
            BOOST_CHECK_EQUAL(e.info->pubkey_bytes, e.pk);
            BOOST_CHECK_EQUAL(e.info->seckey_bytes, e.sk);
            BOOST_CHECK_EQUAL(e.info->sig_bytes_max, e.sig_max);
            BOOST_CHECK_EQUAL(e.info->sig_bytes_sign_max, e.sig_sign_max);
            BOOST_CHECK(pq::SchemeFromPrefix(e.prefix) == e.info);
            BOOST_CHECK(pq::SchemeFromId(e.info->id) == e.info);
        }
    }
    for (int prefix = 0; prefix < 256; ++prefix) {
        BOOST_CHECK_EQUAL(pq::SchemeFromPrefix(prefix) != nullptr, prefix >= 0x07 && prefix <= 0x0B);
    }
}

BOOST_AUTO_TEST_CASE(sign_and_verify)
{
    for (const auto* info : ALL_SCHEMES) {
        const PQKeyPair key{NewKey(*info)};
        const PQKeyPair other{NewKey(*info)};
        for (const size_t msg_size : {0U, 32U, 64U, 1000U}) {
            BOOST_TEST_CONTEXT(info->name << ", message of " << msg_size << " bytes") {
                const Bytes msg(msg_size, 0x42);
                Bytes sig;
                BOOST_REQUIRE(pq::Sign(*info, msg, key.sk, sig));
                BOOST_CHECK_LE(sig.size(), info->sig_bytes_sign_max);
                if (!IsFalcon(*info)) BOOST_CHECK_EQUAL(sig.size(), info->sig_bytes_max);
                BOOST_CHECK(pq::Verify(*info, msg, sig, key.pk));

                // Signing is randomized: a second signature differs and is valid as well.
                Bytes sig2;
                BOOST_REQUIRE(pq::Sign(*info, msg, key.sk, sig2));
                BOOST_CHECK(sig != sig2);
                BOOST_CHECK(pq::Verify(*info, msg, sig2, key.pk));

                BOOST_CHECK(!pq::Verify(*info, msg, sig, other.pk));
                Bytes other_msg{msg};
                other_msg.push_back(0x42);
                BOOST_CHECK(!pq::Verify(*info, other_msg, sig, key.pk));
                if (!msg.empty()) {
                    other_msg = msg;
                    other_msg[0] ^= 1;
                    BOOST_CHECK(!pq::Verify(*info, other_msg, sig, key.pk));
                }
                // Positions in the header or nonce, in the body, and in the last byte.
                for (const size_t pos : {size_t{1}, sig.size() / 2, sig.size() - 1}) {
                    Bytes bad{sig};
                    bad[pos] ^= 0x10;
                    BOOST_CHECK(!pq::Verify(*info, msg, bad, key.pk));
                }
                BOOST_CHECK(!pq::Verify(*info, msg, Bytes{}, key.pk));

                // A key of a wrong size is refused before any work.
                BOOST_CHECK(!pq::Verify(*info, msg, sig, std::span{key.pk}.first(key.pk.size() - 1)));
                Bytes sig3;
                BOOST_CHECK(!pq::Sign(*info, msg, std::span{key.sk}.first(key.sk.size() - 1), sig3));

                Bytes prefixed;
                BOOST_REQUIRE(pq::EncodePubKey(info->id, key.pk, prefixed));
                BOOST_CHECK(pq::VerifyPrefixed(msg, sig, prefixed));
                // The prefix selects the scheme: with another prefix the key has a wrong length.
                prefixed[0] = info->prefix == 0x07 ? 0x08 : 0x07;
                BOOST_CHECK(!pq::VerifyPrefixed(msg, sig, prefixed));
                BOOST_CHECK(!pq::VerifyPrefixed(msg, sig, key.pk));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(key_encodings)
{
    for (const auto* info : ALL_SCHEMES) {
        BOOST_TEST_CONTEXT(info->name) {
            const PQKeyPair key{NewKey(*info)};

            Bytes prefixed;
            BOOST_REQUIRE(pq::EncodePubKey(info->id, key.pk, prefixed));
            BOOST_CHECK_EQUAL(prefixed.size(), info->pubkey_bytes + 1);
            BOOST_CHECK(pq::IsValidPubKey(prefixed));
            pq::SchemeId id{};
            std::span<const unsigned char> raw;
            BOOST_REQUIRE(pq::DecodePubKey(prefixed, id, raw));
            BOOST_CHECK(id == info->id);
            BOOST_CHECK(std::ranges::equal(raw, key.pk));
            BOOST_CHECK(!pq::IsValidPubKey(key.pk));
            BOOST_CHECK(!pq::IsValidPubKey(std::span{prefixed}.first(prefixed.size() - 1)));
            Bytes longer{prefixed};
            longer.push_back(0);
            BOOST_CHECK(!pq::IsValidPubKey(longer));
            Bytes unknown{prefixed};
            unknown[0] = 0x0C;
            BOOST_CHECK(!pq::IsValidPubKey(unknown));
            Bytes out;
            BOOST_CHECK(!pq::EncodePubKey(info->id, std::span{key.pk}.first(key.pk.size() - 1), out));

            Bytes derived(info->pubkey_bytes);
            BOOST_REQUIRE(pq::ComputePublicKeyFromSecret(*info, key.sk, derived));
            BOOST_CHECK(derived == key.pk);

            // A secret key is stored with the prefix of its scheme and is not accepted without it.
            pq::SecureKeyBytes stored;
            BOOST_REQUIRE(pq::EncodeSecretKey(*info, key.sk, stored));
            BOOST_CHECK_EQUAL(stored.size(), info->seckey_bytes + 1);
            BOOST_CHECK_EQUAL(stored[0], info->prefix);
            const pq::SchemeInfo* decoded_info{nullptr};
            std::span<const unsigned char> decoded;
            BOOST_REQUIRE(pq::DecodeSecretKey(stored, decoded_info, decoded));
            BOOST_CHECK(decoded_info == info);
            BOOST_CHECK(std::ranges::equal(decoded, key.sk));
            BOOST_CHECK(!pq::DecodeSecretKey(key.sk, decoded_info, decoded));
            BOOST_CHECK(!pq::DecodeSecretKey(std::span{stored}.first(stored.size() - 1), decoded_info, decoded));
        }
    }

    // The first byte of a Falcon public key names the degree, and every one of its
    // 14 bit values is below 12289.
    for (const auto* info : {&pq::kFalcon512Info, &pq::kFalcon1024Info}) {
        BOOST_TEST_CONTEXT(info->name) {
            const PQKeyPair key{NewKey(*info)};
            Bytes prefixed;
            BOOST_REQUIRE(pq::EncodePubKey(info->id, key.pk, prefixed));
            Bytes bad{prefixed};
            bad[1] ^= 1;
            BOOST_CHECK(!pq::IsValidPubKey(bad));
            bad = prefixed;
            bad[2] = 0xff;
            bad[3] |= 0xfc; // first value 16383
            BOOST_CHECK(!pq::IsValidPubKey(bad));
            // A Falcon secret key that starts with a wrong byte is refused.
            Bytes bad_sk{key.sk};
            bad_sk[0] ^= 1;
            pq::SecureKeyBytes stored;
            BOOST_CHECK(!pq::EncodeSecretKey(*info, bad_sk, stored));
        }
    }
}

BOOST_AUTO_TEST_CASE(keys_from_seed)
{
    // Seeds and digests of the keys of the five PQHD key generation vectors of Tidecoin
    // (v1_vectors_master_seed_0_all_schemes_hashes in src/test/pqhd_keygen_tests.cpp).
    // The same seed gives the same key in both programs.
    struct Vector {
        const pq::SchemeInfo* info;
        std::string seed, pk_sha256, sk_sha256;
    };
    const Vector vectors[]{
        {&pq::kFalcon512Info,
         "a826fbc6d97bb72b34628430561b572aca14b6281caeb4fd9fa6b9295f1d711f4bbcd9f1d3697afda50b9889216634ed",
         "cb72ac890ce605a32850b885abcd4e83a3e30bcc68f08eaacc342bfdd30ebba5",
         "935f9316ecc62adb2b2c5ce7b2b948d848d1884528a79c3162a2e25989e84f35"},
        {&pq::kFalcon1024Info,
         "b2cd31d12b19dafe51f0ac141ba45ab3ed7e54f89a59c4a7e8d452ae6f7a0387daf7be04ad7a3eed529d43fe5872108a",
         "ec638e05cfb547b3315bcd798002e512869782382cbc290561df9435fe2ba7f1",
         "dcbc3734ce83292c3efede196ac38bbc9b6f92f153974507b86b379415a1d42c"},
        {&pq::kMLDSA44Info,
         "9341f6b7119f51e6d1971b165f8b1288d2b123befaa85f540cdc380f82b7ee35",
         "e507351f4903882e597367309d0f1a25053200b39c93ed5288cb8b9821ff749b",
         "3364238c559c07268cde4e7b4bb8f54c46e944804a93abaada81a0645bca26e7"},
        {&pq::kMLDSA65Info,
         "980181e20ecf0e7cba979df337b300b35299d52ad75fae9b4154c43b72315263",
         "3ef25f8229327412340beac8b81af09482e5f7b15f040e919c38cd913045fbbd",
         "f7cac55ef3f5c164e4e17a801ebd7b2cc24aabf236443761427b28c8f2e4d10e"},
        {&pq::kMLDSA87Info,
         "dd1b12fcf7351054e891d392420b8e25b23630bc5df49958dbdfcb6fe997cc21",
         "1288715e0d9a64a30ab5066536b5a7a50af1a882e193ec67433a675da7b36237",
         "7b5d56dd11ae1afd25e51b27f014492742b2ca2ebca324efdb0cdcee6a40cf98"},
    };
    for (const auto& v : vectors) {
        BOOST_TEST_CONTEXT(v.info->name) {
            const Bytes seed{ParseHex(v.seed)};
            BOOST_CHECK_EQUAL(seed.size(), pq::KeyGenSeedBytes(*v.info));
            PQKeyPair key{Bytes(v.info->pubkey_bytes), Bytes(v.info->seckey_bytes)};
            BOOST_REQUIRE(pq::GenerateKeyPairFromSeed(*v.info, seed, key.pk, key.sk));
            BOOST_CHECK_EQUAL(Sha256Hex(key.pk), v.pk_sha256);
            BOOST_CHECK_EQUAL(Sha256Hex(key.sk), v.sk_sha256);

            PQKeyPair again{Bytes(v.info->pubkey_bytes), Bytes(v.info->seckey_bytes)};
            BOOST_REQUIRE(pq::GenerateKeyPairFromSeed(*v.info, seed, again.pk, again.sk));
            BOOST_CHECK(again.pk == key.pk);
            BOOST_CHECK(again.sk == key.sk);

            Bytes other_seed{seed};
            other_seed[0] ^= 1;
            if (pq::GenerateKeyPairFromSeed(*v.info, other_seed, again.pk, again.sk)) {
                BOOST_CHECK(again.pk != key.pk);
            }
            BOOST_CHECK(!pq::GenerateKeyPairFromSeed(*v.info, std::span{seed}.first(seed.size() - 1), again.pk, again.sk));

            const Bytes msg(64, 0x11);
            Bytes sig;
            BOOST_REQUIRE(pq::Sign(*v.info, msg, key.sk, sig));
            BOOST_CHECK(pq::Verify(*v.info, msg, sig, key.pk));
        }
    }
}

BOOST_AUTO_TEST_CASE(falcon_signature_is_used_to_its_last_byte)
{
    for (const auto* info : {&pq::kFalcon512Info, &pq::kFalcon1024Info}) {
        const PQKeyPair key{NewKey(*info)};
        const uint8_t header = info->id == pq::SchemeId::FALCON_512 ? 0x39 : 0x3A;
        for (const size_t msg_size : {32U, 64U}) {
            BOOST_TEST_CONTEXT(info->name << ", message of " << msg_size << " bytes") {
                const Bytes msg(msg_size, 0x42);
                Bytes sig;
                // A signature shorter than the longest one that the signer returns.
                for (int attempt = 0; attempt < 100; ++attempt) {
                    BOOST_REQUIRE(pq::Sign(*info, msg, key.sk, sig));
                    if (sig.size() < info->sig_bytes_sign_max) break;
                }
                BOOST_REQUIRE_LT(sig.size(), info->sig_bytes_sign_max);
                BOOST_CHECK(pq::Verify(*info, msg, sig, key.pk));
                BOOST_CHECK_EQUAL(sig[0], header);

                // Padding to the fixed length of the padded form of Falcon is refused.
                Bytes padded{sig};
                padded.resize(info->sig_bytes_sign_max, 0);
                BOOST_CHECK(!pq::Verify(*info, msg, padded, key.pk));
                padded.back() = 1;
                BOOST_CHECK(!pq::Verify(*info, msg, padded, key.pk));
                Bytes appended{sig};
                appended.push_back(0);
                BOOST_CHECK(!pq::Verify(*info, msg, appended, key.pk));
                Bytes truncated{sig};
                truncated.pop_back();
                BOOST_CHECK(!pq::Verify(*info, msg, truncated, key.pk));

                // No other first byte is accepted: not the header of the other degree,
                // and not the header of the padded or the constant-time form.
                for (int first = 0; first < 256; ++first) {
                    Bytes changed{sig};
                    changed[0] = first;
                    BOOST_CHECK_EQUAL(pq::Verify(*info, msg, changed, key.pk), first == header);
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(falcon_signature_has_one_encoding)
{
    const Bytes pk{ParseHex(TIDECOIN_FALCON512_PK)};
    const Bytes msg{ParseHex(TIDECOIN_STRICT_MSG)};
    const Bytes sig{ParseHex(TIDECOIN_STRICT_SIG)};
    BOOST_REQUIRE_EQUAL(pk.size(), pq::kFalcon512Info.pubkey_bytes);
    BOOST_REQUIRE(pq::Verify(pq::kFalcon512Info, msg, sig, pk));

    // This signature has a coefficient that is zero and free bits after the last
    // coefficient. Each of them would give a second encoding of the same signature.
    const auto free_bits{ParseFalcon512(sig)};
    BOOST_REQUIRE(free_bits);
    BOOST_REQUIRE(!free_bits->zero_sign_bits.empty());
    BOOST_REQUIRE_GT(free_bits->unused_bits, 0U);

    for (const size_t pos : free_bits->zero_sign_bits) {
        Bytes negative_zero{sig};
        SetBit(negative_zero, pos);
        BOOST_CHECK(!pq::Verify(pq::kFalcon512Info, msg, negative_zero, pk));
    }
    for (unsigned b = 0; b < free_bits->unused_bits; ++b) {
        Bytes tail{sig};
        tail.back() |= 1U << b;
        BOOST_CHECK(!pq::Verify(pq::kFalcon512Info, msg, tail, pk));
    }

    // The same holds for signatures made here.
    const PQKeyPair key{NewKey(pq::kFalcon512Info)};
    int with_zero{0}, with_unused{0};
    for (int i = 0; i < 40 && (with_zero < 3 || with_unused < 3); ++i) {
        const Bytes own_msg(64, i);
        Bytes own_sig;
        BOOST_REQUIRE(pq::Sign(pq::kFalcon512Info, own_msg, key.sk, own_sig));
        const auto own_free{ParseFalcon512(own_sig)};
        BOOST_REQUIRE(own_free);
        if (!own_free->zero_sign_bits.empty()) {
            ++with_zero;
            Bytes negative_zero{own_sig};
            SetBit(negative_zero, own_free->zero_sign_bits.front());
            BOOST_CHECK(!pq::Verify(pq::kFalcon512Info, own_msg, negative_zero, key.pk));
        }
        if (own_free->unused_bits > 0) {
            ++with_unused;
            Bytes tail{own_sig};
            tail.back() |= 1;
            BOOST_CHECK(!pq::Verify(pq::kFalcon512Info, own_msg, tail, key.pk));
        }
        BOOST_CHECK(pq::Verify(pq::kFalcon512Info, own_msg, own_sig, key.pk));
    }
    BOOST_CHECK_GE(with_zero, 1);
    BOOST_CHECK_GE(with_unused, 1);
}

BOOST_AUTO_TEST_CASE(falcon_loose_bound_is_not_accepted)
{
    // Tidecoin accepts this signature for coins made before its AuxPoW height, with a norm
    // bound of 43,533,782. Bells has the bound of Falcon only, so the signature is invalid.
    const Bytes pk{ParseHex(TIDECOIN_FALCON512_PK)};
    const Bytes msg{ParseHex(TIDECOIN_LOOSE_MSG)};
    const Bytes sig{ParseHex(TIDECOIN_LOOSE_SIG)};
    BOOST_CHECK(ParseFalcon512(sig));
    BOOST_CHECK(!pq::Verify(pq::kFalcon512Info, msg, sig, pk));
    // The key is good: the signature inside the bound verifies with it.
    BOOST_CHECK(pq::Verify(pq::kFalcon512Info, ParseHex(TIDECOIN_STRICT_MSG), ParseHex(TIDECOIN_STRICT_SIG), pk));
}

BOOST_AUTO_TEST_CASE(falcon_signing_tries_again)
{
    const PQKeyPair key{NewKey(pq::kFalcon512Info)};
    const Bytes msg(64, 0x42);
    Bytes sig;

    pq::SetFalconSignTestFailCount(3);
    BOOST_CHECK(pq::Sign(pq::kFalcon512Info, msg, key.sk, sig));
    BOOST_CHECK_EQUAL(pq::GetFalconSignTestFailCount(), 0);
    BOOST_CHECK(pq::Verify(pq::kFalcon512Info, msg, sig, key.pk));

    pq::SetFalconSignTestFailCount(pq::kFalconSignMaxAttempts);
    BOOST_CHECK(!pq::Sign(pq::kFalcon512Info, msg, key.sk, sig));
    BOOST_CHECK(sig.empty());
    BOOST_CHECK_EQUAL(pq::GetFalconSignTestFailCount(), 0);

    // The caller gives the longest signature that it takes.
    BOOST_CHECK(pq::SignFalcon(pq::kFalcon512Info, msg, key.sk, sig, pq::kFalcon512Info.sig_bytes_max));
    BOOST_CHECK(pq::Verify(pq::kFalcon512Info, msg, sig, key.pk));
}

BOOST_AUTO_TEST_CASE(mldsa_signature_has_one_length)
{
    for (const auto* info : {&pq::kMLDSA44Info, &pq::kMLDSA65Info, &pq::kMLDSA87Info}) {
        BOOST_TEST_CONTEXT(info->name) {
            const PQKeyPair key{NewKey(*info)};
            const Bytes msg(64, 0x42);
            Bytes sig;
            BOOST_REQUIRE(pq::Sign(*info, msg, key.sk, sig));
            BOOST_CHECK(pq::Verify(*info, msg, sig, key.pk));
            Bytes appended{sig};
            appended.push_back(0);
            BOOST_CHECK(!pq::Verify(*info, msg, appended, key.pk));
            Bytes truncated{sig};
            truncated.pop_back();
            BOOST_CHECK(!pq::Verify(*info, msg, truncated, key.pk));
            // A signature of another parameter set is not accepted.
            for (const auto* other : {&pq::kMLDSA44Info, &pq::kMLDSA65Info, &pq::kMLDSA87Info}) {
                if (other == info) continue;
                const PQKeyPair other_key{NewKey(*other)};
                Bytes other_sig;
                BOOST_REQUIRE(pq::Sign(*other, msg, other_key.sk, other_sig));
                BOOST_CHECK(!pq::Verify(*info, msg, other_sig, key.pk));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(mlkem512)
{
    BOOST_CHECK_EQUAL(pq::MLKEM512_PUBLICKEY_BYTES, 800U);
    BOOST_CHECK_EQUAL(pq::MLKEM512_SECRETKEY_BYTES, 1632U);
    BOOST_CHECK_EQUAL(pq::MLKEM512_CIPHERTEXT_BYTES, 768U);
    BOOST_CHECK_EQUAL(pq::MLKEM512_SHARED_SECRET_BYTES, 32U);

    pq::MLKEM512Keypair key;
    BOOST_CHECK(!key.IsInitialized());
    BOOST_REQUIRE(key.Generate());
    BOOST_CHECK(key.IsInitialized());

    Bytes ct(pq::MLKEM512_CIPHERTEXT_BYTES), ss_sender(32), ss_receiver(32);
    BOOST_REQUIRE(pq::MLKEM512Encaps(key.PublicKey(), ct, ss_sender));
    BOOST_REQUIRE(pq::MLKEM512Decaps(ct, key.SecretKey(), ss_receiver));
    BOOST_CHECK(ss_sender == ss_receiver);

    // A second encapsulation to the same key gives another ciphertext and another secret.
    Bytes ct2(pq::MLKEM512_CIPHERTEXT_BYTES), ss2(32);
    BOOST_REQUIRE(pq::MLKEM512Encaps(key.PublicKey(), ct2, ss2));
    BOOST_CHECK(ct2 != ct);
    BOOST_CHECK(ss2 != ss_sender);

    // A changed ciphertext is not an error: it gives a secret that the sender does not have.
    Bytes bad_ct{ct};
    bad_ct[5] ^= 1;
    Bytes ss_bad(32);
    BOOST_REQUIRE(pq::MLKEM512Decaps(bad_ct, key.SecretKey(), ss_bad));
    BOOST_CHECK(ss_bad != ss_sender);

    // Another key does not give the secret either.
    pq::MLKEM512Keypair other;
    BOOST_REQUIRE(other.Generate());
    BOOST_REQUIRE(pq::MLKEM512Decaps(ct, other.SecretKey(), ss_bad));
    BOOST_CHECK(ss_bad != ss_sender);

    // Wrong sizes are refused.
    Bytes short_ct(pq::MLKEM512_CIPHERTEXT_BYTES - 1);
    BOOST_CHECK(!pq::MLKEM512Encaps(key.PublicKey(), short_ct, ss2));
    BOOST_CHECK(!pq::MLKEM512Decaps(short_ct, key.SecretKey(), ss2));
    BOOST_CHECK(!pq::MLKEM512Encaps(key.PublicKey().first(799), ct2, ss2));
    BOOST_CHECK(!pq::MLKEM512Decaps(ct, key.SecretKey().first(1631), ss2));

    // A public key with a value of 3329 or more is refused (the first 12 bits here are 4095).
    Bytes bad_pk(key.PublicKey().begin(), key.PublicKey().end());
    bad_pk[0] = 0xff;
    bad_pk[1] |= 0x0f;
    BOOST_CHECK(!pq::MLKEM512Encaps(bad_pk, ct2, ss2));

    // The same input gives the same keys, ciphertext and secret.
    const Bytes key_coins(pq::MLKEM512_KEYPAIR_COINS_BYTES, 0x07);
    const Bytes enc_coins(32, 0x09);
    pq::MLKEM512Keypair det1, det2;
    BOOST_REQUIRE(det1.GenerateDeterministic(key_coins));
    BOOST_REQUIRE(det2.GenerateDeterministic(key_coins));
    BOOST_CHECK(std::ranges::equal(det1.PublicKey(), det2.PublicKey()));
    BOOST_CHECK(std::ranges::equal(det1.SecretKey(), det2.SecretKey()));
    BOOST_CHECK(!det2.GenerateDeterministic(std::span{key_coins}.first(63)));
    Bytes ct_a(768), ct_b(768), ss_a(32), ss_b(32);
    BOOST_REQUIRE(pq::MLKEM512EncapsDeterministic(det1.PublicKey(), enc_coins, ct_a, ss_a));
    BOOST_REQUIRE(pq::MLKEM512EncapsDeterministic(det1.PublicKey(), enc_coins, ct_b, ss_b));
    BOOST_CHECK(ct_a == ct_b);
    BOOST_CHECK(ss_a == ss_b);
    BOOST_REQUIRE(pq::MLKEM512Decaps(ct_a, det1.SecretKey(), ss_b));
    BOOST_CHECK(ss_a == ss_b);

    key.Clear();
    BOOST_CHECK(!key.IsInitialized());
}

BOOST_AUTO_TEST_SUITE_END()
