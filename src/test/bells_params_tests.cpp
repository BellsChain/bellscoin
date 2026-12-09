// Copyright (c) 2026 The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/params.h>
#include <key.h>
#include <key_io.h>
#include <kernel/chainparams.h>
#include <netaddress.h>
#include <pow.h>
#include <protocol.h>
#include <pubkey.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <numeric>
#include <set>
#include <string>
#include <vector>

// The other unit tests run with Bitcoin's address prefixes, network magic and
// default port (see SelectParamsWithBitcoinEncodings()). These tests check the
// values Bells really has.
BOOST_FIXTURE_TEST_SUITE(bells_params_tests, BasicTestingSetup)

namespace {
struct Expected {
    ChainType chain;
    std::string magic;
    uint16_t port;
    std::string genesis;
    // Encodings of the bytes 01..14 (hex) as a key hash and as a script
    // hash, of the bytes 01..20 as a compressed private key and as a taproot
    // output key. Computed with a separate implementation of base58check
    // and bech32.
    std::string p2pkh;
    std::string p2sh;
    std::string wif;
    std::string p2wpkh;
    std::string p2tr;
};

const Expected EXPECTED[]{
    {ChainType::MAIN, "c0c0c0c0", 19919, "e5be24df57c43a82d15c2f06bda961296948f8f8eb48501bed1efb929afe0698",
     "B4YQhgsa8yVXAHAgsnAX4ux2pz6P3dYfZJ", "D5ERdEN1gsouFSs7zsq7VYJxyWP6dP28H1",
     "PdkS7Ft4cxtPZAg7ok9UajShYyUUkYNKMS5T1JrmsjhkxyKPsDi3",
     "bel1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc585ka5p",
     "bel1pqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rusq6gytj0"},
    {ChainType::TESTNET, "c3c3c3c3", 29919, "e5be24df57c43a82d15c2f06bda961296948f8f8eb48501bed1efb929afe0698",
     "EHFEaZFspRCXhkHP58q4wv8Ks29vhY28Rp", "9rXbkMyi1S6thykRoXAZcY8fwUKYsy6cXE",
     "QNeay4gZVjU5Rkjxa87wZbv8o9UjvdixAeC6oabFL8UKNdKPVdsV",
     "tbel1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5sx458t",
     "tbel1pqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rusq38q4d6"},
    {ChainType::REGTEST, "fabfb5da", 18444, "f97be01b640a39ac10c75da8d749bed0b065f25d9b28f51fe8070a6cdf976e1a",
     "mfcHP2WMCVLsVZA8yrovmhMgxNFW9r98xw", "2MsLZ5FqqYpjM1Q1W4X81zMVZTF9gdbhVwd",
     "cMcfH8sRgBgDMfpBNG6H3haaxLkaYXgqMRef8Nev6tWyBSNr6c3n",
     "bcrt1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5phstwt",
     "bcrt1pqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rusq58nmtx"},
};
} // namespace

BOOST_AUTO_TEST_CASE(network_and_address_encodings)
{
    std::vector<unsigned char> bytes20(20), bytes32(32);
    std::iota(bytes20.begin(), bytes20.end(), 1);
    std::iota(bytes32.begin(), bytes32.end(), 1);
    CKey key;
    key.Set(bytes32.begin(), bytes32.end(), /*fCompressedIn=*/true);
    BOOST_REQUIRE(key.IsValid());

    for (const auto& expected : EXPECTED) {
        SelectParams(expected.chain);
        const CChainParams& params{Params()};

        BOOST_CHECK_EQUAL(HexStr(params.MessageStart()), expected.magic);
        BOOST_CHECK_EQUAL(params.GetDefaultPort(), expected.port);
        BOOST_CHECK_EQUAL(params.GenesisBlock().GetHash().ToString(), expected.genesis);
        BOOST_CHECK_EQUAL(params.GetConsensus().hashGenesisBlock.ToString(), expected.genesis);

        BOOST_CHECK_EQUAL(EncodeDestination(PKHash{uint160{bytes20}}), expected.p2pkh);
        BOOST_CHECK_EQUAL(EncodeDestination(ScriptHash{uint160{bytes20}}), expected.p2sh);
        BOOST_CHECK_EQUAL(EncodeSecret(key), expected.wif);
        BOOST_CHECK_EQUAL(EncodeDestination(WitnessV0KeyHash{uint160{bytes20}}), expected.p2wpkh);
        BOOST_CHECK_EQUAL(EncodeDestination(WitnessV1Taproot{XOnlyPubKey{bytes32}}), expected.p2tr);

        // and back
        BOOST_CHECK(DecodeDestination(expected.p2pkh) == CTxDestination{PKHash{uint160{bytes20}}});
        BOOST_CHECK(DecodeDestination(expected.p2wpkh) == CTxDestination{WitnessV0KeyHash{uint160{bytes20}}});
        BOOST_CHECK(DecodeSecret(expected.wif) == key);

        // An address of another network is not valid.
        for (const auto& other : EXPECTED) {
            if (other.chain == expected.chain) continue;
            BOOST_CHECK(!IsValidDestinationString(other.p2pkh));
            BOOST_CHECK(!IsValidDestinationString(other.p2wpkh));
        }
        // Nor is a Bitcoin mainnet address.
        BOOST_CHECK(!IsValidDestinationString("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
        BOOST_CHECK(!IsValidDestinationString("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));
    }
}

BOOST_AUTO_TEST_CASE(base58_address_with_the_letters_of_the_bech32_prefix)
{
    // About one key hash address in 1300 begins with "BEL". The decoder finds
    // out whether a string is Bech32 by comparing its start with the prefix
    // "bel" without regard to case, so it must try Base58 before that.
    // Addresses and hashes from a separate implementation of base58check.
    const std::pair<std::string, std::string> vectors[]{
        {"BELYf6M37zt3PxhnieHA1BpYCkaaWz7v6W", "6c74eb35acfed52c665d6734734f60c0fdf64138"},
        {"BELB5zeBS3yi41cfHQL5fN2V7rnXPHPPzW", "6c62e99a07aa18dfe69323b0a0df6d42243bb4f0"},
        {"BELxvQAztLTk8KzpADqFWbsoTvtYFS4odC", "6c892c5c9d76070734dae236e10fb5329112466e"},
    };
    SelectParams(ChainType::MAIN);
    for (const auto& [address, hash_hex] : vectors) {
        const CTxDestination expected{PKHash{uint160{ParseHex(hash_hex)}}};
        BOOST_CHECK_EQUAL(EncodeDestination(expected), address);
        BOOST_CHECK(IsValidDestinationString(address));
        std::string error;
        BOOST_CHECK(DecodeDestination(address, error) == expected);
        BOOST_CHECK_EQUAL(error, "");

        // One wrong character: not valid as Base58, and then not as Bech32
        std::string wrong{address};
        wrong.back() = wrong.back() == 'W' ? 'X' : 'W';
        BOOST_CHECK(!IsValidDestination(DecodeDestination(wrong, error)));
        BOOST_CHECK(!error.empty());
        // Base58 has upper and lower case
        BOOST_CHECK(!IsValidDestinationString(ToLower(address)));
    }
    // Bech32 addresses are read as before, in lower and in upper case
    BOOST_CHECK(IsValidDestinationString(EXPECTED[0].p2wpkh));
    BOOST_CHECK(IsValidDestinationString(ToUpper(EXPECTED[0].p2wpkh)));
    BOOST_CHECK(DecodeDestination(ToUpper(EXPECTED[0].p2wpkh)) == DecodeDestination(EXPECTED[0].p2wpkh));
    BOOST_CHECK(IsValidDestinationString(EXPECTED[0].p2tr));
}

BOOST_AUTO_TEST_CASE(fixed_seeds)
{
    // The addresses a node dials when it knows no peer and the DNS seeds give
    // none. They must be nodes of Bells: the lists of Bells 3.1 for mainnet
    // and testnet, none for the other chains.
    const auto seeds_of{[&](ChainType chain) {
        const auto params{CreateChainParams(*m_node.args, chain)};
        std::vector<CService> result;
        ParamsStream s{SpanReader{params->FixedSeeds()}, CAddress::V2_NETWORK};
        while (!s.empty()) {
            CService endpoint;
            s >> endpoint;
            result.push_back(endpoint);
        }
        return std::pair{std::move(result), params->GetDefaultPort()};
    }};

    for (const auto& [chain, count] : {std::pair{ChainType::MAIN, size_t{23}}, std::pair{ChainType::TESTNET, size_t{2}}}) {
        const auto [seeds, port]{seeds_of(chain)};
        BOOST_CHECK_EQUAL(seeds.size(), count);
        std::set<CService> different;
        for (const auto& seed : seeds) {
            BOOST_CHECK_EQUAL(seed.GetPort(), port);
            BOOST_CHECK(seed.IsValid());
            BOOST_CHECK(seed.IsRoutable());
            different.insert(seed);
        }
        BOOST_CHECK_EQUAL(different.size(), count);
    }
    for (const auto chain : {ChainType::TESTNET4, ChainType::SIGNET, ChainType::REGTEST}) {
        BOOST_CHECK(seeds_of(chain).first.empty());
    }

    // The first and the last address of the mainnet list of Bells 3.1.1
    const auto main_seeds{seeds_of(ChainType::MAIN).first};
    BOOST_CHECK_EQUAL(main_seeds.front().ToStringAddrPort(), "3.212.41.153:19919");
    BOOST_CHECK_EQUAL(main_seeds.back().ToStringAddrPort(), "64.20.53.98:19919");
}

/** Where a node keeps the data of each chain, and the default RPC ports: as in
 *  Bells 3.x, so that a node that is upgraded finds its chain and wallets. */
BOOST_AUTO_TEST_CASE(data_directories_and_rpc_ports)
{
    struct Expected { ChainType chain; std::string data_dir; uint16_t rpc_port; };
    for (const auto& [chain, data_dir, rpc_port] : {
             Expected{ChainType::MAIN, "", 8332},
             Expected{ChainType::TESTNET, "testnet", 18332}, // the base has "testnet3"
             Expected{ChainType::SIGNET, "signet", 38332},
             Expected{ChainType::REGTEST, "regtest", 18443},
         }) {
        const auto base_params{CreateBaseChainParams(chain)};
        BOOST_CHECK_EQUAL(base_params->DataDir(), data_dir);
        BOOST_CHECK_EQUAL(base_params->RPCPort(), rpc_port);
    }
}

BOOST_AUTO_TEST_CASE(consensus_parameters)
{
    const auto main{CreateChainParams(*m_node.args, ChainType::MAIN)};
    const Consensus::Params& consensus{main->GetConsensus()};
    BOOST_CHECK_EQUAL(consensus.nPowTargetSpacing, 60);
    BOOST_CHECK_EQUAL(consensus.DifficultyAdjustmentInterval(), 240);
    BOOST_CHECK_EQUAL(consensus.nNewPowDiffHeight, 144000);
    BOOST_CHECK_EQUAL(consensus.nPowAveragingWindow, 17);
    BOOST_CHECK_EQUAL(consensus.nAuxpowChainId, 16);
    BOOST_CHECK_EQUAL(consensus.nAuxpowStartHeight, 144000);
    BOOST_CHECK(consensus.fStrictChainId);
    BOOST_CHECK(!consensus.fPowAllowMinDifficultyBlocks);
    BOOST_CHECK(!consensus.fPowNoRetargeting);
    BOOST_CHECK_EQUAL(consensus.BIP34Height, 40240);
    BOOST_CHECK_EQUAL(consensus.SegwitHeight, 144000);
    BOOST_CHECK_EQUAL(COINBASE_MATURITY, 30);
    BOOST_CHECK_EQUAL(MAX_MONEY, 92000000 * COIN);
    // The genesis blocks meet their own targets with their scrypt hashes.
    for (const auto chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::REGTEST}) {
        const auto params{CreateChainParams(*m_node.args, chain)};
        BOOST_CHECK(CheckProofOfWork(params->GenesisBlock(), params->GetConsensus()));
    }
}

BOOST_AUTO_TEST_SUITE_END()
