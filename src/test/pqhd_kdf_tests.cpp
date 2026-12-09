// Copyright (c) 2026-present The Tidecoin developers
// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <pq/pqhd_kdf.h>
#include <pq/pqhd_params.h>

#include <support/cleanse.h>

#include <crypto/hex_base.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <set>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <type_traits>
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

} // namespace

BOOST_AUTO_TEST_SUITE(pqhd_kdf_tests)

BOOST_AUTO_TEST_CASE(secret_lifetime_and_moves)
{
    static_assert(!std::is_copy_constructible_v<pqhd::KeygenStreamBlock64>);
    static_assert(std::is_nothrow_move_constructible_v<pqhd::Node>);
    std::array<unsigned char, 32> bytes;
    bytes.fill(0x42);
    try {
        const ScopedMemoryCleanse guard{bytes.data(), bytes.size()};
        throw std::runtime_error("exception exit");
    } catch (const std::runtime_error&) {}
    BOOST_CHECK(std::ranges::all_of(bytes, [](auto b) { return b == 0; }));
    pqhd::Node original;
    original.node_secret.fill(0x42);
    original.chain_code.fill(0x24);
    pqhd::Node copy = original;
    pqhd::Node moved = std::move(original);
    // Node's move operation guarantees that the source is cleared.
    // NOLINTNEXTLINE(bugprone-use-after-move)
    BOOST_CHECK(std::ranges::all_of(original.node_secret, [](auto b) { return b == 0; }));
    BOOST_CHECK(std::ranges::all_of(original.chain_code, [](auto b) { return b == 0; }));
    BOOST_CHECK(copy.node_secret == moved.node_secret);
    BOOST_CHECK(copy.chain_code == moved.chain_code);
    original = std::move(moved);
    BOOST_CHECK(original.node_secret == copy.node_secret);
    // Check the same clearing guarantee after move assignment.
    // NOLINTNEXTLINE(bugprone-use-after-move)
    BOOST_CHECK(std::ranges::all_of(moved.node_secret, [](auto b) { return b == 0; }));
    original.Clear();
    BOOST_CHECK(std::ranges::all_of(original.chain_code, [](auto b) { return b == 0; }));
    BOOST_CHECK_EQUAL(copy.node_secret[0], 0x42);
    pqhd::KeygenStreamKey64 key;
    std::ranges::fill(key.MutableSpan(), 0x99);
    auto block = pqhd::DeriveKeygenStreamBlock(key.Span(), 0);
    const auto expected = HexStr(block.Span());
    auto moved_block = std::move(block);
    BOOST_CHECK_EQUAL(HexStr(moved_block.Span()), expected);
    // KeygenStreamBlock64 also guarantees that a moved-from source is cleared.
    // NOLINTNEXTLINE(bugprone-use-after-move)
    BOOST_CHECK(std::ranges::all_of(block.Span(), [](auto b) { return b == 0; }));
}

// The fixed values of this file were computed with a separate program (Python, hmac and
// hashlib), which also reproduces the vectors of Tidecoin when given Tidecoin's labels,
// purpose number and coin type.
BOOST_AUTO_TEST_CASE(vectors_master_seed_0)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    const auto seedid = pqhd::ComputeSeedID32(std::span<const uint8_t, 32>(master_seed));
    BOOST_CHECK_EQUAL(HexStr(std::span<const uint8_t, 32>(seedid)),
                      "8388c136482edd991a6f4910946ac73d927e62e2eed5ab92da94942cff72f89d");

    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));
    BOOST_CHECK_EQUAL(HexStr(std::span<const uint8_t, 32>(master.node_secret)),
                      "6e40c0f04aa003482307d3d224ab40f0ee944a7227d6a57cde10ac989ca07adc");
    BOOST_CHECK_EQUAL(HexStr(std::span<const uint8_t, 32>(master.chain_code)),
                      "bd4f86062bbca181708b26ca587dbb17e6bf8107f2c6a54fd56655763a4910f4");
}

BOOST_AUTO_TEST_CASE(seedid_uint256_conversion_is_canonical_and_roundtrips)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto seedid_be = pqhd::ComputeSeedID32(std::span<const uint8_t, 32>(master_seed));
    const auto seed_id_u256 = pqhd::SeedID32ToUint256(seedid_be);

    // Canonical SeedID32 hex and uint256 text representation must match exactly.
    BOOST_CHECK_EQUAL(seed_id_u256.ToString(), HexStr(std::span<const uint8_t, 32>(seedid_be)));

    const auto roundtrip_seedid_be = pqhd::SeedID32FromUint256(seed_id_u256);
    BOOST_CHECK(seedid_be == roundtrip_seedid_be);

    const auto computed_u256 = pqhd::ComputeSeedID32AsUint256(std::span<const uint8_t, 32>(master_seed));
    BOOST_CHECK(seed_id_u256 == computed_u256);
}

BOOST_AUTO_TEST_CASE(vectors_leaf_falcon512_receive_0)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    constexpr uint32_t HARDENED = 0x80000000U;
    const std::array<uint32_t, 6> path{
        HARDENED | pqhd::PURPOSE_QUANTUM, // purpose'
        HARDENED | pqhd::COIN_TYPE_MAIN,  // coin_type'
        HARDENED | 7U,     // scheme' (Falcon-512)
        HARDENED | 0U,     // account'
        HARDENED | 0U,     // change' (receive)
        HARDENED | 0U,     // index'
    };

    const auto leaf = pqhd::DerivePath(master, path);
    BOOST_REQUIRE(leaf);
    BOOST_CHECK_EQUAL(HexStr(std::span<const uint8_t, 32>(leaf->node_secret)),
                      "8112425409ab1889f93c87bca2bc0c02e9a4a2a21e614dff7c7a882535970634");
    BOOST_CHECK_EQUAL(HexStr(std::span<const uint8_t, 32>(leaf->chain_code)),
                      "6a5983d442fb15b6c6d421b91d34b3af22767593624a5b9dcdb86d626b4bc534");

    const auto stream_key =
        pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret),
                                    std::span<const uint32_t>(path));
    BOOST_REQUIRE(stream_key);
    BOOST_CHECK_EQUAL(
        HexStr(stream_key->Span()),
        "95c38541e6a07022d580376ef01b918233bf6382fd227e738094d7079df77708"
        "e8d318d217d1790d3e8f31ec26f979f4df3b214bd669715f34cda82d4c01cd34");

    const auto block0 = pqhd::DeriveKeygenStreamBlock(stream_key->Span(), /*ctr=*/0);
    BOOST_CHECK_EQUAL(
        HexStr(std::span<const uint8_t, 64>(block0)),
        "d1f4429afc1a577decbbcd5c7ac693501bbe40ca1e093ef88bb1b87441461b45"
        "e40b42bbac6f55740668da956f9aa44ca3fc84107e4770868f24a79f74c930d7");

    const auto block1 = pqhd::DeriveKeygenStreamBlock(stream_key->Span(), /*ctr=*/1);
    BOOST_CHECK_EQUAL(
        HexStr(std::span<const uint8_t, 64>(block1)),
        "1c4455f8ac27e03cdfc783d97eeda3216ae4b5ca04becc8d9976e4fd067fe306"
        "fa3cf819c50d32972edf90fce188c60d390a50ae5b78068ee4c038e19a6b2965");
}

BOOST_AUTO_TEST_CASE(vectors_leaf_mldsa65_change_5)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    constexpr uint32_t HARDENED = 0x80000000U;
    const std::array<uint32_t, 6> path{
        HARDENED | pqhd::PURPOSE_QUANTUM, // purpose'
        HARDENED | pqhd::COIN_TYPE_MAIN,  // coin_type'
        HARDENED | 10U,    // scheme' (ML-DSA-65)
        HARDENED | 2U,     // account'
        HARDENED | 1U,     // change' (change)
        HARDENED | 5U,     // index'
    };

    const auto leaf = pqhd::DerivePath(master, path);
    BOOST_REQUIRE(leaf);
    BOOST_CHECK_EQUAL(HexStr(std::span<const uint8_t, 32>(leaf->node_secret)),
                      "8707b374ee550ee255cb31c5575dff55d62b46f5f31876ce991e7872309487a2");
    BOOST_CHECK_EQUAL(HexStr(std::span<const uint8_t, 32>(leaf->chain_code)),
                      "0b75b94d7afee3a690ddb2a40c9dabec122ea030b24af40f7f30fc51287f9cfe");

    const auto stream_key =
        pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret),
                                    std::span<const uint32_t>(path));
    BOOST_REQUIRE(stream_key);
    BOOST_CHECK_EQUAL(
        HexStr(stream_key->Span()),
        "1cb509e5cb3e30d24cf80102bd6b27be223d39245a3a3a7645cf463c39f13025"
        "830fa92b12d6c5c7eef502384fce2112fd8e119dc1d70cf7b16d375718dd0da9");

    const auto block0 = pqhd::DeriveKeygenStreamBlock(stream_key->Span(), /*ctr=*/0);
    BOOST_CHECK_EQUAL(
        HexStr(std::span<const uint8_t, 64>(block0)),
        "e1257ec1877916d7a52944387f0db5bdff2528e048f6a8536f3478f99957dc23"
        "9e59889a404b5c0fd6af15be619e94ead999e9e8af3fc641ae130a5e724b9bb8");
}

BOOST_AUTO_TEST_CASE(rejects_non_hardened_inputs)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    // A non-hardened element must fail derivation (no silent all-zero nodes).
    const std::array<uint32_t, 1> path_not_hardened{pqhd::PURPOSE_QUANTUM};
    BOOST_CHECK(!pqhd::DerivePath(master, path_not_hardened));

    // Keygen stream key derivation must also reject non-hardened paths.
    constexpr uint32_t HARDENED = 0x80000000U;
    const std::array<uint32_t, 6> path_good_stream{
        HARDENED | pqhd::PURPOSE_QUANTUM,
        HARDENED | pqhd::COIN_TYPE_MAIN,
        HARDENED | 7U,
        HARDENED | 0U,
        HARDENED | 0U,
        HARDENED | 0U,
    };
    const auto leaf = pqhd::DerivePath(master, path_good_stream);
    BOOST_REQUIRE(leaf);
    auto path_bad_stream = path_good_stream;
    path_bad_stream[4] = 0U; // not hardened
    BOOST_CHECK(!pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret),
                                             std::span<const uint32_t>(path_bad_stream)));
}

BOOST_AUTO_TEST_CASE(validate_v1_leaf_path_rejects_wrong_shape)
{
    constexpr uint32_t HARDENED = 0x80000000U;
    const std::array<uint32_t, 6> good{
        HARDENED | pqhd::PURPOSE_QUANTUM,
        HARDENED | pqhd::COIN_TYPE_MAIN,
        HARDENED | 7U,
        HARDENED | 0U,
        HARDENED | 0U,
        HARDENED | 0U,
    };
    BOOST_CHECK(pqhd::ValidateV1LeafPath(good));

    const std::array<uint32_t, 5> bad_len{
        HARDENED | pqhd::PURPOSE_QUANTUM,
        HARDENED | pqhd::COIN_TYPE_MAIN,
        HARDENED | 7U,
        HARDENED | 0U,
        HARDENED | 0U,
    };
    BOOST_CHECK(!pqhd::ValidateV1LeafPath(bad_len));

    auto bad_purpose = good;
    bad_purpose[0] = HARDENED | (pqhd::PURPOSE_QUANTUM_HYBRID + 1U);
    BOOST_CHECK(!pqhd::ValidateV1LeafPath(bad_purpose));

    auto bad_coin = good;
    bad_coin[1] = HARDENED | (pqhd::COIN_TYPE_MAIN + 1U);
    BOOST_CHECK(!pqhd::ValidateV1LeafPath(bad_coin));

    // Bitcoin's purpose numbers are not PQHD purposes.
    auto bip44_purpose = good;
    bip44_purpose[0] = HARDENED | 44U;
    BOOST_CHECK(!pqhd::ValidateV1LeafPath(bip44_purpose));

    auto bad_change = good;
    bad_change[4] = HARDENED | 2U;
    BOOST_CHECK(!pqhd::ValidateV1LeafPath(bad_change));
}

BOOST_AUTO_TEST_CASE(rejects_scheme_element_out_of_range)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    constexpr uint32_t HARDENED = 0x80000000U;
    // Scheme id must fit into one byte (SchemeId/prefix space). Reject anything larger.
    const std::array<uint32_t, 6> path{
        HARDENED | pqhd::PURPOSE_QUANTUM, // purpose'
        HARDENED | pqhd::COIN_TYPE_MAIN,  // coin_type'
        HARDENED | 0x1FFU, // scheme' (out of range)
        HARDENED | 0U,
        HARDENED | 0U,
        HARDENED | 0U,
    };
    const auto leaf = pqhd::DerivePath(master, path);
    BOOST_REQUIRE(leaf);
    BOOST_CHECK(!pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret),
                                             std::span<const uint32_t>(path)));
}

BOOST_AUTO_TEST_CASE(rejects_unknown_scheme)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    constexpr uint32_t HARDENED = 0x80000000U;
    // Any scheme id that is not recognized by the build must be rejected at the KDF layer.
    const std::array<uint32_t, 6> path{
        HARDENED | pqhd::PURPOSE_QUANTUM, // purpose'
        HARDENED | pqhd::COIN_TYPE_MAIN,  // coin_type'
        HARDENED | 0x01U, // scheme' (unknown but within 1-byte range)
        HARDENED | 0U,
        HARDENED | 0U,
        HARDENED | 0U,
    };
    const auto leaf = pqhd::DerivePath(master, path);
    BOOST_REQUIRE(leaf);
    BOOST_CHECK(!pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret),
                                             std::span<const uint32_t>(path)));
}

BOOST_AUTO_TEST_CASE(rejects_change_domain_outside_receive_or_change)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    constexpr uint32_t HARDENED = 0x80000000U;
    const std::array<uint32_t, 6> path{
        HARDENED | pqhd::PURPOSE_QUANTUM, // purpose'
        HARDENED | pqhd::COIN_TYPE_MAIN,  // coin_type'
        HARDENED | 7U,     // scheme' (Falcon-512)
        HARDENED | 0U,     // account'
        HARDENED | 2U,     // invalid change'
        HARDENED | 0U,     // index'
    };
    const auto leaf = pqhd::DerivePath(master, path);
    BOOST_REQUIRE(leaf);
    BOOST_CHECK(!pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret),
                                             std::span<const uint32_t>(path)));
}

BOOST_AUTO_TEST_CASE(networks_derive_distinct_keys)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    constexpr uint32_t HARDENED = 0x80000000U;
    BOOST_CHECK_EQUAL(pqhd::PURPOSE_QUANTUM, 10002U);
    BOOST_CHECK_EQUAL(pqhd::PURPOSE_QUANTUM_HYBRID, 10003U);
    BOOST_CHECK_EQUAL(pqhd::COIN_TYPE_MAIN, 762U);
    BOOST_CHECK_EQUAL(pqhd::COIN_TYPE_TEST, 1U);

    std::set<std::vector<uint8_t>> leaves;
    for (const uint32_t purpose : {pqhd::PURPOSE_QUANTUM, pqhd::PURPOSE_QUANTUM_HYBRID}) {
        for (const uint32_t coin_type : {pqhd::COIN_TYPE_MAIN, pqhd::COIN_TYPE_TEST}) {
            const std::array<uint32_t, 6> path{
                HARDENED | purpose, HARDENED | coin_type, HARDENED | 9U, HARDENED | 0U, HARDENED | 0U, HARDENED | 0U,
            };
            BOOST_CHECK(pqhd::ValidateV1LeafPath(path));
            const auto leaf = pqhd::DerivePath(master, path);
            BOOST_REQUIRE(leaf);
            leaves.emplace(leaf->node_secret.begin(), leaf->node_secret.end());
        }
    }
    // Same seed, scheme and index: each kind of address and each network gets its own key.
    BOOST_CHECK_EQUAL(leaves.size(), 4U);

    // The first key of the combined address type, with values from the separate program.
    {
        const std::array<uint32_t, 6> path{
            HARDENED | pqhd::PURPOSE_QUANTUM_HYBRID, HARDENED | pqhd::COIN_TYPE_MAIN, HARDENED | 9U, HARDENED | 0U, HARDENED | 0U, HARDENED | 0U,
        };
        const auto leaf = pqhd::DerivePath(master, path);
        BOOST_REQUIRE(leaf);
        BOOST_CHECK_EQUAL(HexStr(leaf->node_secret), "819701307a691b60671b1aa1a34f0e19ed1592bbcfea2c6335e6d0126c089a33");
        const auto stream_key = pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret), path);
        BOOST_REQUIRE(stream_key);
        BOOST_CHECK_EQUAL(HexStr(stream_key->Span()),
                          "50c5a6a7a1e718820e8c051ff7100859cb33a7f1595c37e55c177b59656e2042"
                          "7c2e77731eba795d0881ea8f64a070e35763a6ba76b8eeb739ae990c316de009");
    }

    // The numbers of Tidecoin and of Bitcoin are not valid here.
    for (const uint32_t purpose : {10007U, 10044U, 10049U, 10084U, 10087U, 44U, 84U, 86U, 10001U, 10004U}) {
        const std::array<uint32_t, 6> path{
            HARDENED | purpose, HARDENED | pqhd::COIN_TYPE_MAIN, HARDENED | 9U, HARDENED | 0U, HARDENED | 0U, HARDENED | 0U,
        };
        BOOST_CHECK(!pqhd::ValidateV1LeafPath(path));
    }
    for (const uint32_t coin_type : {6868U, 0U}) {
        const std::array<uint32_t, 6> path{
            HARDENED | pqhd::PURPOSE_QUANTUM, HARDENED | coin_type, HARDENED | 9U, HARDENED | 0U, HARDENED | 0U, HARDENED | 0U,
        };
        BOOST_CHECK(!pqhd::ValidateV1LeafPath(path));
    }
}

// The same seed and the same path must not give the keys of a Tidecoin wallet.
BOOST_AUTO_TEST_CASE(labels_name_bells)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    // Tidecoin's values for this seed (src/test/pqhd_kdf_tests.cpp there).
    BOOST_CHECK(HexStr(pqhd::ComputeSeedID32(std::span<const uint8_t, 32>(master_seed))) !=
                "13f45473287a2920f659a303dfc449ab5bf97cba2e23024c61439348ae0eb602");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));
    BOOST_CHECK(HexStr(master.node_secret) != "9f46d25ef75d6dd7e5af0e0e88351e80792962fbc8fe936f8685db6aa42edc96");

    // A leaf step and a stream block with one fixed input each, so that every label is covered.
    constexpr uint32_t HARDENED = 0x80000000U;
    const std::array<uint32_t, 6> path{
        HARDENED | pqhd::PURPOSE_QUANTUM, HARDENED | pqhd::COIN_TYPE_TEST, HARDENED | 9U, HARDENED | 0U, HARDENED | 0U, HARDENED | 0U,
    };
    const auto leaf = pqhd::DerivePath(master, path);
    BOOST_REQUIRE(leaf);
    BOOST_CHECK_EQUAL(HexStr(leaf->node_secret), "ed540f5fa70994385d1ef8994ccc3d213f1c8c66739ed8d2dc5846b3aa19fd30");
    const auto stream_key = pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret), path);
    BOOST_REQUIRE(stream_key);
    BOOST_CHECK_EQUAL(HexStr(stream_key->Span()),
                      "13bb20cafbb17e31860186b1f791885b81513ab1fe8a353a85987c2058061bd0"
                      "5bf76bacdb9d44bfeb80992e021196beb64a2d3cebc7bf949430e32b358abc01");
    BOOST_CHECK_EQUAL(HexStr(pqhd::DeriveKeygenStreamBlock(stream_key->Span(), /*ctr=*/3).Span()),
                      "3b211825481dcfa79d473e77efe413ddb93586073f80cf1a856dce730abb7e16"
                      "546c8d55a29463b7daced25294e4d38bae740bb86707c9f2ef294c92a0e1c6a0");
}

BOOST_AUTO_TEST_SUITE_END()
