// Copyright (c) 2026-present The Tidecoin developers
// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <pq/pq_api.h>
#include <pq/pqhd_kdf.h>
#include <pq/pqhd_keygen.h>
#include <pq/pqhd_params.h>

#include <crypto/hex_base.h>
#include <crypto/sha256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace {

template <size_t N>
std::array<uint8_t, N> ParseHexArray(std::string_view hex)
{
    const auto v = ParseHex<uint8_t>(hex);
    BOOST_REQUIRE_EQUAL(v.size(), N);
    std::array<uint8_t, N> out{};
    std::copy(v.begin(), v.end(), out.begin());
    return out;
}

std::string Sha256Hex(std::span<const uint8_t> data)
{
    std::array<uint8_t, 32> out{};
    CSHA256().Write(data.data(), data.size()).Finalize(out.data());
    return HexStr(std::span<const uint8_t, 32>(out));
}

constexpr uint32_t HARDENED = 0x80000000U;

bool DirectFalconDeterministicKeypair(pq::SchemeId scheme_id,
                                      std::span<const uint8_t> seed,
                                      std::vector<uint8_t>& pk_out,
                                      pq::SecureKeyBytes& sk_out)
{
    const pq::SchemeInfo* info = pq::SchemeFromId(scheme_id);
    if (!info) return false;
    pk_out.assign(info->pubkey_bytes, 0);
    sk_out.assign(info->seckey_bytes, 0);
    int rc = -1;
    switch (scheme_id) {
    case pq::SchemeId::FALCON_512:
        rc = PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair_deterministic(
            pk_out.data(), sk_out.data(), seed.data(), seed.size());
        break;
    case pq::SchemeId::FALCON_1024:
        rc = PQCLEAN_FALCON1024_CLEAN_crypto_sign_keypair_deterministic(
            pk_out.data(), sk_out.data(), seed.data(), seed.size());
        break;
    default:
        return false;
    }
    return rc == 0;
}

} // namespace

BOOST_AUTO_TEST_SUITE(pqhd_keygen_tests)

BOOST_AUTO_TEST_CASE(rejects_unsupported_version)
{
    const std::array<uint8_t, 64> key_material{};
    std::vector<uint8_t> pk{1, 2, 3};
    pq::SecureKeyBytes sk{4, 5, 6};
    BOOST_CHECK(!pq::KeyGenFromSeed(/*pqhd_version=*/0, pq::SchemeId::FALCON_512, std::span<const uint8_t, 64>(key_material), pk, sk));
    BOOST_CHECK(pk.empty());
    BOOST_CHECK(sk.empty());
}

BOOST_AUTO_TEST_CASE(rejects_wrong_key_material_length)
{
    const std::array<uint8_t, 63> key_material{};
    std::vector<uint8_t> pk{1, 2, 3};
    pq::SecureKeyBytes sk{4, 5, 6};
    BOOST_CHECK(!pq::KeyGenFromSeedBytes(/*pqhd_version=*/1, pq::SchemeId::FALCON_512, key_material, pk, sk));
    BOOST_CHECK(pk.empty());
    BOOST_CHECK(sk.empty());
}

// For each scheme: the first block of the stream is a fixed value from the separate
// program (see pqhd_kdf_tests.cpp), and the key pair is the one that the key generation
// of the library gives for the first bytes of that block. The two hashes fix the result
// of this build; they were taken from its first run.
BOOST_AUTO_TEST_CASE(v1_vectors_master_seed_0_all_schemes)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    auto run = [&](pq::SchemeId scheme_id,
                   std::array<uint32_t, 6> path,
                   std::string_view expected_block0,
                   std::string_view expected_pk_sha256,
                   std::string_view expected_sk_sha256) {
        const pq::SchemeInfo* info = pq::SchemeFromId(scheme_id);
        BOOST_REQUIRE(info);
        const auto leaf = pqhd::DerivePath(master, path);
        BOOST_REQUIRE(leaf);
        const auto stream_key = pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret),
                                                            std::span<const uint32_t>(path));
        BOOST_REQUIRE(stream_key);
        const auto block0 = ParseHexArray<64>(expected_block0);
        BOOST_CHECK_EQUAL(HexStr(pqhd::DeriveKeygenStreamBlock(stream_key->Span(), /*ctr=*/0).Span()), expected_block0);

        std::vector<uint8_t> expected_pk(info->pubkey_bytes);
        pq::SecureKeyBytes expected_sk(info->seckey_bytes);
        BOOST_REQUIRE(pq::GenerateKeyPairFromSeed(*info, std::span{block0}.first(pq::KeyGenSeedBytes(*info)), expected_pk, expected_sk));

        std::vector<uint8_t> pk;
        pq::SecureKeyBytes sk;
        BOOST_REQUIRE(pq::KeyGenFromSeed(/*pqhd_version=*/1, scheme_id, stream_key->Span(), pk, sk));
        BOOST_CHECK(pk == expected_pk);
        BOOST_CHECK(sk == expected_sk);
        BOOST_CHECK_EQUAL(Sha256Hex(pk), expected_pk_sha256);
        BOOST_CHECK_EQUAL(Sha256Hex(sk), expected_sk_sha256);

        // The same result through the two other entry points.
        std::vector<uint8_t> pk2;
        pq::SecureKeyBytes sk2;
        BOOST_REQUIRE(pq::KeyGenFromSeedBytes(/*pqhd_version=*/1, scheme_id, stream_key->Span(), pk2, sk2));
        BOOST_CHECK(pk2 == pk && sk2 == sk);
        auto material = pqhd::DeriveLeafMaterialV1(std::span<const uint8_t, 32>(leaf->node_secret), path);
        BOOST_REQUIRE(material);
        BOOST_CHECK(material->scheme_id == scheme_id);
        BOOST_REQUIRE(pq::KeyGenFromLeafMaterial(/*pqhd_version=*/1, *material, pk2, sk2));
        BOOST_CHECK(pk2 == pk && sk2 == sk);

        // The key pair works: a signature of the secret key verifies with the public key.
        std::vector<unsigned char> prefixed;
        BOOST_REQUIRE(pq::EncodePubKey(scheme_id, pk, prefixed));
        BOOST_CHECK(pq::IsValidPubKey(prefixed));
        const std::array<unsigned char, 64> msg{1, 2, 3};
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(pq::Sign(*info, msg, sk, sig));
        BOOST_CHECK(pq::Verify(*info, msg, sig, pk));
    };

    run(pq::SchemeId::FALCON_512,
        {HARDENED | pqhd::PURPOSE_QUANTUM, HARDENED | pqhd::COIN_TYPE_MAIN, HARDENED | 7U, HARDENED | 0U, HARDENED | 0U, HARDENED | 0U},
        "d1f4429afc1a577decbbcd5c7ac693501bbe40ca1e093ef88bb1b87441461b45"
        "e40b42bbac6f55740668da956f9aa44ca3fc84107e4770868f24a79f74c930d7",
        "d50585e6f8ab3fde2faafa2b1737b699d37c80501a34ba86a9a23109573135e4",
        "67f21f06bf2567bc5bbdebf134ee4cbfd382c75f8efc4f95ca99400629b9d976");

    run(pq::SchemeId::FALCON_1024,
        {HARDENED | pqhd::PURPOSE_QUANTUM, HARDENED | pqhd::COIN_TYPE_MAIN, HARDENED | 8U, HARDENED | 0U, HARDENED | 0U, HARDENED | 0U},
        "0233d44f97639ec61786bbe2c825cc51c76f173a405fc4a1ac288bcd90fb7851"
        "28be7aa4d2c79565299522b4118212c7877c164f27ba527c81f33bbf964e8caa",
        "7dbd1502db6a617eadc6f39445411825792a7058861586cdcd9970441910bf4b",
        "6bddfe5ef1d8708b8f9bbfc722b6dba964e335aacaf67868357d1dad9dcc069f");

    run(pq::SchemeId::MLDSA_44,
        {HARDENED | pqhd::PURPOSE_QUANTUM, HARDENED | pqhd::COIN_TYPE_MAIN, HARDENED | 9U, HARDENED | 0U, HARDENED | 0U, HARDENED | 0U},
        "ae80e49adae0e166105de2808204d990739decfee53d586ecd995666f5963159"
        "50b428ba12ceba517eb88928a740e329d4b7de32580d52f73b9b6cf99d046124",
        "2bb4f5aaa593907412842a524c56166762b073603e320031241697f585984471",
        "907cb718ffc49c19a97b52c00fc939dcd654a5d9ec44506f4523630ae2975e5f");

    run(pq::SchemeId::MLDSA_65,
        {HARDENED | pqhd::PURPOSE_QUANTUM, HARDENED | pqhd::COIN_TYPE_MAIN, HARDENED | 10U, HARDENED | 2U, HARDENED | 1U, HARDENED | 5U},
        "e1257ec1877916d7a52944387f0db5bdff2528e048f6a8536f3478f99957dc23"
        "9e59889a404b5c0fd6af15be619e94ead999e9e8af3fc641ae130a5e724b9bb8",
        "8c766bc4591a086aefa87e113ad41da67f5349045f8b6de8ec16eb666333bfe8",
        "b896da530e1ee38cafdfbcc388db497c35ba0d532d0969280f5689e57688d08c");

    run(pq::SchemeId::MLDSA_87,
        {HARDENED | pqhd::PURPOSE_QUANTUM, HARDENED | pqhd::COIN_TYPE_MAIN, HARDENED | 11U, HARDENED | 0U, HARDENED | 0U, HARDENED | 0U},
        "3666a43efd989e9ae598bb5daec9c2dbae7854eb427f5d69400931aaeb9d7e4a"
        "8ee3c309a5b7951489a45676951f853239c7cfd000e4acb06ca3a8a896eaa40b",
        "9872de585fee7cc7c6d2e994d09c2501c765bb31432c183b45fa0f5e51d7b09a",
        "d924fdbdcdbc0c97585a8d06978107402dbaba0f9211726b77bfe279bbd1a91a");
}

BOOST_AUTO_TEST_CASE(v1_branch_domain_separation_receive_vs_change)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    const auto derive_keypair = [&](const std::array<uint32_t, 6>& path) {
        const auto leaf = pqhd::DerivePath(master, path);
        BOOST_REQUIRE(leaf);
        const auto stream_key = pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret),
                                                            std::span<const uint32_t>(path));
        BOOST_REQUIRE(stream_key);
        std::vector<uint8_t> pk;
        pq::SecureKeyBytes sk;
        BOOST_REQUIRE(pq::KeyGenFromSeed(/*pqhd_version=*/1, pq::SchemeId::FALCON_512, stream_key->Span(), pk, sk));
        return std::pair<std::string, std::string>{Sha256Hex(pk), Sha256Hex(sk)};
    };

    const std::array<uint32_t, 6> receive_path{
        HARDENED | pqhd::PURPOSE_QUANTUM,
        HARDENED | pqhd::COIN_TYPE_MAIN,
        HARDENED | static_cast<uint32_t>(static_cast<uint8_t>(pq::SchemeId::FALCON_512)),
        HARDENED | 0U,
        HARDENED | 0U,
        HARDENED | 7U,
    };
    auto change_path = receive_path;
    change_path[4] = HARDENED | 1U;

    const auto [receive_pk_sha, receive_sk_sha] = derive_keypair(receive_path);
    const auto [change_pk_sha, change_sk_sha] = derive_keypair(change_path);

    // Branches must be domain-separated: same scheme/account/index but different change branch.
    BOOST_CHECK(receive_pk_sha != change_pk_sha);
    BOOST_CHECK(receive_sk_sha != change_sk_sha);

    // Deterministic regeneration within each branch.
    BOOST_CHECK_EQUAL(receive_pk_sha, derive_keypair(receive_path).first);
    BOOST_CHECK_EQUAL(receive_sk_sha, derive_keypair(receive_path).second);
    BOOST_CHECK_EQUAL(change_pk_sha, derive_keypair(change_path).first);
    BOOST_CHECK_EQUAL(change_sk_sha, derive_keypair(change_path).second);
}

BOOST_AUTO_TEST_CASE(deterministic_keypair_rejects_wrong_seed_length)
{
    {
        std::array<uint8_t, PQCLEAN_FALCON512_CLEAN_CRYPTO_PUBLICKEYBYTES> pk{};
        std::array<uint8_t, PQCLEAN_FALCON512_CLEAN_CRYPTO_SECRETKEYBYTES> sk{};
        std::array<uint8_t, 47> seed{};
        BOOST_CHECK_EQUAL(PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair_deterministic(pk.data(), sk.data(),
                                                                                   seed.data(), seed.size()),
                          -1);
    }
    {
        std::array<uint8_t, PQCLEAN_FALCON1024_CLEAN_CRYPTO_PUBLICKEYBYTES> pk{};
        std::array<uint8_t, PQCLEAN_FALCON1024_CLEAN_CRYPTO_SECRETKEYBYTES> sk{};
        std::array<uint8_t, 49> seed{};
        BOOST_CHECK_EQUAL(PQCLEAN_FALCON1024_CLEAN_crypto_sign_keypair_deterministic(pk.data(), sk.data(),
                                                                                    seed.data(), seed.size()),
                          -1);
    }
    {
        std::array<uint8_t, PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES> pk{};
        std::array<uint8_t, PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES> sk{};
        std::array<uint8_t, 31> seed{};
        BOOST_CHECK_EQUAL(PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair_deterministic(pk.data(), sk.data(),
                                                                                 seed.data(), seed.size()),
                          -1);
    }
    {
        std::array<uint8_t, PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES> pk{};
        std::array<uint8_t, PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES> sk{};
        std::array<uint8_t, 33> seed{};
        BOOST_CHECK_EQUAL(PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair_deterministic(pk.data(), sk.data(),
                                                                                  seed.data(), seed.size()),
                          -1);
    }
    {
        std::array<uint8_t, PQCLEAN_MLDSA87_CLEAN_CRYPTO_PUBLICKEYBYTES> pk{};
        std::array<uint8_t, PQCLEAN_MLDSA87_CLEAN_CRYPTO_SECRETKEYBYTES> sk{};
        std::array<uint8_t, 33> seed{};
        BOOST_CHECK_EQUAL(PQCLEAN_MLDSA87_CLEAN_crypto_sign_keypair_deterministic(pk.data(), sk.data(),
                                                                                  seed.data(), seed.size()),
                          -1);
    }
}

BOOST_AUTO_TEST_CASE(deterministic_keygen_retry_uses_next_stream_block)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    const std::array<std::pair<pq::SchemeId, std::array<uint32_t, 6>>, 2> cases{{
        {pq::SchemeId::FALCON_512, {HARDENED | pqhd::PURPOSE_QUANTUM, HARDENED | pqhd::COIN_TYPE_MAIN, HARDENED | 7U, HARDENED | 0U, HARDENED | 0U, HARDENED | 0U}},
        {pq::SchemeId::FALCON_1024, {HARDENED | pqhd::PURPOSE_QUANTUM, HARDENED | pqhd::COIN_TYPE_MAIN, HARDENED | 8U, HARDENED | 0U, HARDENED | 0U, HARDENED | 0U}},
    }};

    for (const auto& [scheme_id, path] : cases) {
        const auto leaf = pqhd::DerivePath(master, path);
        BOOST_REQUIRE(leaf);
        const auto stream_key = pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret),
                                                            std::span<const uint32_t>(path));
        BOOST_REQUIRE(stream_key);

        const auto block0 = pqhd::DeriveKeygenStreamBlock(stream_key->Span(), /*ctr=*/0);
        const auto block1 = pqhd::DeriveKeygenStreamBlock(stream_key->Span(), /*ctr=*/1);

        std::vector<uint8_t> expected_pk0;
        pq::SecureKeyBytes expected_sk0;
        std::vector<uint8_t> expected_pk1;
        pq::SecureKeyBytes expected_sk1;
        BOOST_REQUIRE(DirectFalconDeterministicKeypair(scheme_id,
                                                       std::span<const uint8_t>(block0.data(), 48),
                                                       expected_pk0,
                                                       expected_sk0));
        BOOST_REQUIRE(DirectFalconDeterministicKeypair(scheme_id,
                                                       std::span<const uint8_t>(block1.data(), 48),
                                                       expected_pk1,
                                                       expected_sk1));

        std::vector<uint8_t> pk;
        pq::SecureKeyBytes sk;
        BOOST_REQUIRE(pq::KeyGenFromSeed(/*pqhd_version=*/1, scheme_id, stream_key->Span(), pk, sk));
        BOOST_CHECK(pk == expected_pk0);
        BOOST_CHECK(std::equal(sk.begin(), sk.end(), expected_sk0.begin(), expected_sk0.end()));

        pq::SetDeterministicKeyGenTestFailCount(1);
        std::vector<uint8_t> retry_pk;
        pq::SecureKeyBytes retry_sk;
        BOOST_REQUIRE(pq::KeyGenFromSeed(/*pqhd_version=*/1, scheme_id, stream_key->Span(), retry_pk, retry_sk));
        BOOST_CHECK_EQUAL(pq::GetDeterministicKeyGenTestFailCount(), 0);
        BOOST_CHECK(retry_pk == expected_pk1);
        BOOST_CHECK(std::equal(retry_sk.begin(), retry_sk.end(), expected_sk1.begin(), expected_sk1.end()));
        pq::SetDeterministicKeyGenTestFailCount(0);
    }
}

BOOST_AUTO_TEST_CASE(deterministic_keygen_retry_exhausts_failures)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));
    const std::array<uint32_t, 6> path{
        HARDENED | pqhd::PURPOSE_QUANTUM,
        HARDENED | pqhd::COIN_TYPE_MAIN,
        HARDENED | 7U,
        HARDENED | 0U,
        HARDENED | 0U,
        HARDENED | 0U,
    };

    const auto leaf = pqhd::DerivePath(master, path);
    BOOST_REQUIRE(leaf);
    const auto stream_key = pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret),
                                                        std::span<const uint32_t>(path));
    BOOST_REQUIRE(stream_key);

    pq::SetDeterministicKeyGenTestFailCount(static_cast<int>(pq::kDeterministicKeyGenMaxAttempts));
    std::vector<uint8_t> pk;
    pq::SecureKeyBytes sk;
    BOOST_CHECK(!pq::KeyGenFromSeed(/*pqhd_version=*/1, pq::SchemeId::FALCON_512, stream_key->Span(), pk, sk));
    BOOST_CHECK(pk.empty());
    BOOST_CHECK(sk.empty());
    BOOST_CHECK_EQUAL(pq::GetDeterministicKeyGenTestFailCount(), 0);
    pq::SetDeterministicKeyGenTestFailCount(0);
}

BOOST_AUTO_TEST_SUITE_END()
