// Copyright (c) 2026 The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <primitives/block.h>
#include <primitives/pureheader.h>
#include <streams.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>

// The expected values in this file describe Bells 3.x. They are consensus
// behavior and must not change.

BOOST_AUTO_TEST_SUITE(pureheader_tests)

namespace {
CPureBlockHeader WithVersion(int32_t version)
{
    CPureBlockHeader header;
    header.nVersion = version;
    return header;
}

CPureBlockHeader GenesisHeader(uint32_t bits, uint32_t nonce)
{
    CPureBlockHeader header;
    header.nVersion = 1;
    header.hashMerkleRoot = uint256{"5b2a3f53f605d62c53e62932dac6925e3d74afa5a4b459745c36d42d0ed26a69"};
    header.nTime = 1383509530;
    header.nBits = bits;
    header.nNonce = nonce;
    return header;
}
} // namespace

BOOST_AUTO_TEST_CASE(legacy_version)
{
    const auto header{WithVersion(1)};
    BOOST_CHECK(header.IsLegacy());
    BOOST_CHECK(!header.IsAuxpow());
    BOOST_CHECK_EQUAL(header.GetChainId(), 0);
    BOOST_CHECK_EQUAL(header.GetBaseVersion(), 1);

    // Only version 1 exactly is legacy.
    BOOST_CHECK(!WithVersion(0).IsLegacy());
    BOOST_CHECK(!WithVersion(2).IsLegacy());
    BOOST_CHECK(!WithVersion(0x00100001).IsLegacy());
    BOOST_CHECK(!WithVersion(0x00000101).IsLegacy());
}

BOOST_AUTO_TEST_CASE(set_base_version)
{
    CPureBlockHeader header;
    header.SetBaseVersion(4, CPureBlockHeader::CHAINID);
    BOOST_CHECK_EQUAL(header.nVersion, 0x00100004);
    BOOST_CHECK(!header.IsAuxpow());
    BOOST_CHECK(!header.IsLegacy());
    BOOST_CHECK_EQUAL(header.GetBaseVersion(), 4);

    // A BIP9 base version keeps its top bits.
    header.SetNull();
    header.SetBaseVersion(0x20000004, CPureBlockHeader::CHAINID);
    BOOST_CHECK_EQUAL(header.nVersion, 0x20100004);
    BOOST_CHECK_EQUAL(header.GetBaseVersion(), 0x20000004);

    header.SetAuxpowVersion(true);
    BOOST_CHECK_EQUAL(header.nVersion, 0x20100104);
    BOOST_CHECK(header.IsAuxpow());
    BOOST_CHECK_EQUAL(header.GetChainId(), 16);
    BOOST_CHECK_EQUAL(header.GetBaseVersion(), 0x20000004);

    header.SetAuxpowVersion(false);
    BOOST_CHECK_EQUAL(header.nVersion, 0x20100004);
}

BOOST_AUTO_TEST_CASE(chain_id_needs_auxpow_flag)
{
    // Without the auxpow flag the chain ID reads as 0, whatever the bits hold.
    BOOST_CHECK_EQUAL(WithVersion(0x00100004).GetChainId(), 0);
    BOOST_CHECK_EQUAL(WithVersion(0x001f0004).GetChainId(), 0);
    BOOST_CHECK_EQUAL(WithVersion(0x20100004).GetChainId(), 0);

    BOOST_CHECK_EQUAL(WithVersion(0x00100104).GetChainId(), 16);
    BOOST_CHECK_EQUAL(WithVersion(0x00010104).GetChainId(), 1);
    BOOST_CHECK_EQUAL(WithVersion(0x00620104).GetChainId(), 2);

    // Only five bits are read: bits 21 and above are not part of the chain ID.
    BOOST_CHECK_EQUAL(WithVersion(0x001f0104).GetChainId(), 31);
    BOOST_CHECK_EQUAL(WithVersion(0x003f0104).GetChainId(), 31);
    BOOST_CHECK_EQUAL(WithVersion(0x00200104).GetChainId(), 0);
    BOOST_CHECK_EQUAL(WithVersion(0x20100104).GetChainId(), 16);
    BOOST_CHECK_EQUAL(WithVersion(0x7ff00104).GetChainId(), 16);
}

BOOST_AUTO_TEST_CASE(base_version_clears_two_bits)
{
    // The auxpow flag (bit 8) and the Bells chain ID bit (bit 20) are cleared.
    BOOST_CHECK_EQUAL(CPureBlockHeader::GetBaseVersion(0x00100104), 4);
    BOOST_CHECK_EQUAL(CPureBlockHeader::GetBaseVersion(0x00100000), 0);
    BOOST_CHECK_EQUAL(CPureBlockHeader::GetBaseVersion(0x00000100), 0);
    BOOST_CHECK_EQUAL(CPureBlockHeader::GetBaseVersion(0x60100104), 0x60000004);

    // The other chain ID bits are not cleared.
    BOOST_CHECK_EQUAL(CPureBlockHeader::GetBaseVersion(0x00010104), 0x00010004);
    BOOST_CHECK_EQUAL(CPureBlockHeader::GetBaseVersion(0x001f0104), 0x000f0004);
    BOOST_CHECK_EQUAL(CPureBlockHeader::GetBaseVersion(0x00200004), 0x00200004);

    // Negative versions.
    BOOST_CHECK_EQUAL(CPureBlockHeader::GetBaseVersion(-1), static_cast<int32_t>(0xffeffeff));
    BOOST_CHECK_EQUAL(CPureBlockHeader::GetChainId(-1), 31);
}

BOOST_AUTO_TEST_CASE(valid_base_version)
{
    BOOST_CHECK(CPureBlockHeader::IsValidBaseVersion(0));
    BOOST_CHECK(CPureBlockHeader::IsValidBaseVersion(4));
    BOOST_CHECK(CPureBlockHeader::IsValidBaseVersion(0xffff));
    BOOST_CHECK(!CPureBlockHeader::IsValidBaseVersion(0x10000));
    BOOST_CHECK(!CPureBlockHeader::IsValidBaseVersion(0x00100004));

    // Bits 28, 29 and 30 are ignored.
    BOOST_CHECK(CPureBlockHeader::IsValidBaseVersion(0x20000004));
    BOOST_CHECK(CPureBlockHeader::IsValidBaseVersion(0x7000ffff));
    BOOST_CHECK(!CPureBlockHeader::IsValidBaseVersion(0x20010000));
    BOOST_CHECK(!CPureBlockHeader::IsValidBaseVersion(0x08000000));

    // Negative values compare as below the limit.
    BOOST_CHECK(CPureBlockHeader::IsValidBaseVersion(-1));
}

BOOST_AUTO_TEST_CASE(set_chain_id)
{
    auto header{WithVersion(0x20100104)};
    header.SetChainId(2);
    BOOST_CHECK_EQUAL(header.nVersion, 0x00020104);
    BOOST_CHECK_EQUAL(header.GetChainId(), 2);
}

BOOST_AUTO_TEST_CASE(genesis_hashes)
{
    // Mainnet and testnet.
    const auto main{GenesisHeader(0x1e0ffff0, 44481)};
    BOOST_CHECK_EQUAL(main.GetHash().GetHex(), "e5be24df57c43a82d15c2f06bda961296948f8f8eb48501bed1efb929afe0698");
    BOOST_CHECK_EQUAL(main.GetPoWHash().GetHex(), "000002d1dd8b388093f6292ed0ce50687d877feaa64c9fd0030a0bcdcc72d15f");

    // Regtest.
    const auto regtest{GenesisHeader(0x200f0f0f, 105)};
    BOOST_CHECK_EQUAL(regtest.GetHash().GetHex(), "f97be01b640a39ac10c75da8d749bed0b065f25d9b28f51fe8070a6cdf976e1a");
    BOOST_CHECK_EQUAL(regtest.GetPoWHash().GetHex(), "01e4dfc55b3ee78c6d36a76a66af38c1195b6854948b58ed5c88497514dbdadd");
}

BOOST_AUTO_TEST_CASE(serialization)
{
    const auto pure{GenesisHeader(0x1e0ffff0, 44481)};
    DataStream stream;
    stream << pure;
    BOOST_CHECK_EQUAL(stream.size(), 80U);
    BOOST_CHECK_EQUAL(HexStr(stream), "010000000000000000000000000000000000000000000000000000000000000000000000696ad20e2dd4365c7459b4a4a5af743d5e92c6da3229e6532cd605f6533f2a5b1aae7652f0ff0f1ec1ad0000");

    // A block header reads the same bytes and has the same hashes.
    CBlockHeader header;
    stream >> header;
    BOOST_CHECK(stream.empty());
    BOOST_CHECK(header.GetHash() == pure.GetHash());
    BOOST_CHECK(header.GetPoWHash() == pure.GetPoWHash());
}

BOOST_AUTO_TEST_SUITE_END()
