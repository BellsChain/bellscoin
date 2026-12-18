// Copyright (c) 2026 The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chainparams.h>
#include <chain.h>
#include <chainparamsbase.h>
#include <common/args.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/params.h>
#include <deploymentinfo.h>
#include <key.h>
#include <key_io.h>
#include <kernel/chainparams.h>
#include <netaddress.h>
#include <pow.h>
#include <primitives/pureheader.h>
#include <protocol.h>
#include <pubkey.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <versionbits.h>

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
    {ChainType::REGTEST, "fabfb5da", 39919, "f97be01b640a39ac10c75da8d749bed0b065f25d9b28f51fe8070a6cdf976e1a",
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
    for (const auto chain : {ChainType::SIGNET, ChainType::REGTEST}) {
        BOOST_CHECK(seeds_of(chain).first.empty());
    }

    // The first and the last address of the mainnet list of Bells 3.1.1
    const auto main_seeds{seeds_of(ChainType::MAIN).first};
    BOOST_CHECK_EQUAL(main_seeds.front().ToStringAddrPort(), "3.212.41.153:19919");
    BOOST_CHECK_EQUAL(main_seeds.back().ToStringAddrPort(), "64.20.53.98:19919");
}

/** Where a node keeps the data of each chain: as in Bells 3.x, so that a node
 *  that is upgraded finds its chain and wallets. The default RPC ports are the
 *  P2P ports minus one; none is a default port of Bitcoin Core (Bells 3.x used
 *  8332, 18332 and 18443, which are). Signet cannot be selected. */
BOOST_AUTO_TEST_CASE(data_directories_and_rpc_ports)
{
    struct Expected { ChainType chain; std::string data_dir; uint16_t rpc_port; };
    for (const auto& [chain, data_dir, rpc_port] : {
             Expected{ChainType::MAIN, "", 19918},
             Expected{ChainType::TESTNET, "testnet", 29918}, // the base has "testnet3"
             Expected{ChainType::SIGNET, "signet", 38332},
             Expected{ChainType::REGTEST, "regtest", 39918},
         }) {
        const auto base_params{CreateBaseChainParams(chain)};
        BOOST_CHECK_EQUAL(base_params->DataDir(), data_dir);
        BOOST_CHECK_EQUAL(base_params->RPCPort(), rpc_port);
    }
}

/** Bells has no signet. Every program selects its chain with
 *  ArgsManager::GetChainType(), which refuses it however it is asked for. */
BOOST_AUTO_TEST_CASE(signet_is_refused)
{
    const auto chain_of = [](const std::vector<const char*>& options) {
        ArgsManager args;
        SetupChainParamsBaseOptions(args);
        std::vector<const char*> argv{"test"};
        argv.insert(argv.end(), options.begin(), options.end());
        std::string error;
        BOOST_REQUIRE_MESSAGE(args.ParseParameters(argv.size(), argv.data(), error), error);
        return args.GetChainType();
    };
    const auto refused = [](const std::runtime_error& e) {
        return std::string{e.what()} == "The signet chain is not available in Bells. Use -testnet or -regtest.";
    };
    BOOST_CHECK_EXCEPTION(chain_of({"-signet"}), std::runtime_error, refused);
    BOOST_CHECK_EXCEPTION(chain_of({"-chain=signet"}), std::runtime_error, refused);
    BOOST_CHECK_EXCEPTION(chain_of({"-signet", "-signetchallenge=51"}), std::runtime_error, refused);

    // The other chains are selected as before.
    BOOST_CHECK(chain_of({}) == ChainType::MAIN);
    BOOST_CHECK(chain_of({"-testnet"}) == ChainType::TESTNET);
    BOOST_CHECK(chain_of({"-chain=test"}) == ChainType::TESTNET);
    BOOST_CHECK(chain_of({"-regtest"}) == ChainType::REGTEST);
    // An option of signet alone does not select a chain.
    BOOST_CHECK(chain_of({"-signetchallenge=51"}) == ChainType::MAIN);

    // Not advertised: the help of the chain options does not name signet.
    ArgsManager args;
    SetupChainParamsBaseOptions(args);
    BOOST_CHECK(args.GetHelpMessage().find("signet") == std::string::npos);
    BOOST_CHECK(args.GetHelpMessage().find("-testnet") != std::string::npos);
}

namespace {
/** A chain of count blocks after anchor in which every block signals the bit. */
std::vector<CBlockIndex> SignalingBlocks(CBlockIndex& anchor, int count, int bit, int64_t first_time)
{
    std::vector<CBlockIndex> blocks(count);
    for (int i = 0; i < count; ++i) {
        CBlockIndex& block{blocks[i]};
        block.pprev = i == 0 ? &anchor : &blocks[i - 1];
        block.nHeight = anchor.nHeight + i + 1;
        block.nTime = first_time + i * 60;
        block.nVersion = VERSIONBITS_TOP_BITS | (1 << bit);
    }
    return blocks;
}
} // namespace

/** The "quantum_bells" deployment: OP_CAT, OP_CHECKTEMPLATEVERIFY, OP_INTERNALKEY and
 *  OP_CHECKSIGFROMSTACK(VERIFY). */
BOOST_AUTO_TEST_CASE(opcat_deployment)
{
    using Consensus::BIP9Deployment;
    const auto pos{Consensus::DEPLOYMENT_QUANTUM_BELLS};
    BOOST_CHECK_EQUAL(VersionBitsDeploymentInfo[pos].name, "quantum_bells");
    // Mainnet and regtest vote on bit 3. Testnet (and the signet parameters, which no node
    // can select) keep bit 2 of Bells 3.1: their chain has its votes on that bit.
    for (const auto chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::SIGNET, ChainType::REGTEST}) {
        const auto params{CreateChainParams(*m_node.args, chain)};
        const BIP9Deployment& deployment{params->GetConsensus().vDeployments[pos]};
        BOOST_CHECK_EQUAL(deployment.bit, chain == ChainType::MAIN || chain == ChainType::REGTEST ? 3 : 2);
        // A deployment can only become active at the start of a period
        BOOST_CHECK_EQUAL(deployment.min_activation_height % deployment.period, 0U);
    }

    // Regtest: active from the first block
    {
        const auto params{CreateChainParams(*m_node.args, ChainType::REGTEST)};
        BOOST_CHECK_EQUAL(params->GetConsensus().vDeployments[pos].nStartTime, BIP9Deployment::ALWAYS_ACTIVE);
        VersionBitsCache cache;
        BOOST_CHECK(cache.IsActiveAfter(nullptr, params->GetConsensus(), pos));
    }

    // Mainnet: votes from 2026-12-25 to 2028-12-25, 9072 of 10,080 blocks (90%), not active
    // before height 1,421,280.
    {
        const auto params{CreateChainParams(*m_node.args, ChainType::MAIN)};
        const Consensus::Params& consensus{params->GetConsensus()};
        const BIP9Deployment& deployment{consensus.vDeployments[pos]};
        BOOST_CHECK_EQUAL(deployment.nStartTime, 1798156800);
        BOOST_CHECK_EQUAL(deployment.nTimeout, 1861315200);
        BOOST_CHECK_EQUAL(deployment.min_activation_height, 1421280);
        BOOST_CHECK_EQUAL(deployment.period, 10080U);
        BOOST_CHECK_EQUAL(deployment.threshold, 9072U);
        // The first period start at or after the height that was chosen
        BOOST_CHECK_GE(deployment.min_activation_height, 1420691);
        BOOST_CHECK_LT(deployment.min_activation_height - 1420691, static_cast<int>(deployment.period));
        // The auxpow flag and the chain ID 16: mainnet blocks have the version 0x20100100
        const int32_t MERGE_MINED{0x00100100};
        // Not a bit that Bells 3.x has a deployment on, and not one of the merged mining fields
        BOOST_CHECK(deployment.bit != 2 && deployment.bit != 28);
        BOOST_CHECK_EQUAL(CPureBlockHeader::GetBaseVersion(VERSIONBITS_TOP_BITS | (1 << deployment.bit) | MERGE_MINED),
                          VERSIONBITS_TOP_BITS | (1 << deployment.bit));

        const int period{static_cast<int>(deployment.period)};
        const int min_height{deployment.min_activation_height};
        const auto next_state{[&](const std::vector<CBlockIndex>& blocks, int n) {
            VersionBitsCache cache;
            return cache.Info(blocks[(n + 1) * period - 1], consensus, pos).next_state;
        }};

        // Four periods that end right before the minimum height, every block with the
        // bit: started, locked in, held back by the minimum height, active.
        {
            CBlockIndex anchor;
            anchor.nHeight = min_height - 4 * period - 1;
            anchor.nTime = deployment.nStartTime - 1;
            anchor.nVersion = VERSIONBITS_TOP_BITS | (1 << deployment.bit);
            auto blocks{SignalingBlocks(anchor, 4 * period, deployment.bit, deployment.nStartTime + 60)};
            BOOST_REQUIRE_LT(blocks.back().GetBlockTime(), deployment.nTimeout);
            VersionBitsCache cache;
            BOOST_CHECK_EQUAL(cache.Info(anchor, consensus, pos).next_state, "defined");
            // Not started: a block does not vote yet
            BOOST_CHECK_EQUAL(cache.ComputeBlockVersion(&anchor, consensus) & (1 << deployment.bit), 0);
            const std::string expected[]{"started", "locked_in", "locked_in", "active"};
            for (int n = 0; n < 4; ++n) {
                const CBlockIndex& last_of_period{blocks[(n + 1) * period - 1]};
                BOOST_CHECK_EQUAL(cache.Info(last_of_period, consensus, pos).next_state, expected[n]);
                BOOST_CHECK_EQUAL(cache.IsActiveAfter(&last_of_period, consensus, pos), n == 3);
                // Blocks vote while the deployment is started or locked in, and never with bit 2
                const int32_t version{cache.ComputeBlockVersion(&last_of_period, consensus)};
                BOOST_CHECK_EQUAL((version & (1 << deployment.bit)) != 0, n < 3);
                BOOST_CHECK_EQUAL(version & (1 << 2), 0);
            }
            BOOST_CHECK_EQUAL(blocks.back().nHeight + 1, min_height);
        }

        // The same blocks with bit 2 in place of the bit, as a miner with Bells 3.1 votes:
        // no vote. The deployment stays started.
        {
            CBlockIndex anchor;
            anchor.nHeight = min_height - 4 * period - 1;
            anchor.nTime = deployment.nStartTime - 1;
            auto blocks{SignalingBlocks(anchor, 4 * period, /*bit=*/2, deployment.nStartTime + 60)};
            for (int n = 0; n < 4; ++n) BOOST_CHECK_EQUAL(next_state(blocks, n), "started");
        }

        // One vote less than the threshold in a period is not enough, the threshold is;
        // the vote of a merge-mined block counts (bit 8 and the chain ID in the version),
        // a version without the marker of version bits does not.
        for (const int missing : {1, 0}) {
            CBlockIndex anchor;
            anchor.nHeight = min_height - 4 * period - 1;
            anchor.nTime = deployment.nStartTime - 1;
            auto blocks{SignalingBlocks(anchor, 4 * period, deployment.bit, deployment.nStartTime + 60)};
            const int no_votes{period - static_cast<int>(deployment.threshold) + missing};
            for (int n = 1; n < 4; ++n) {
                for (int i = 0; i < period; ++i) {
                    CBlockIndex& block{blocks[n * period + i]};
                    if (i < no_votes) {
                        // every second one of them with the bit and without the marker
                        block.nVersion = i % 2 ? VERSIONBITS_TOP_BITS : (MERGE_MINED | (1 << deployment.bit));
                    } else {
                        block.nVersion |= MERGE_MINED;
                    }
                }
            }
            BOOST_CHECK_EQUAL(next_state(blocks, 0), "started");
            BOOST_CHECK_EQUAL(next_state(blocks, 1), missing ? "started" : "locked_in");
            BOOST_CHECK_EQUAL(next_state(blocks, 3), missing ? "started" : "active");
        }

        // Votes before the start time do not count
        {
            CBlockIndex anchor;
            anchor.nHeight = 1350720 - 1;
            anchor.nTime = deployment.nStartTime - 3 * period * 60;
            auto blocks{SignalingBlocks(anchor, 2 * period, deployment.bit, anchor.nTime + 60)};
            BOOST_REQUIRE_LT(blocks.back().GetBlockTime(), deployment.nStartTime);
            for (int n = 0; n < 2; ++n) BOOST_CHECK_EQUAL(next_state(blocks, n), "defined");
        }

        // Without enough votes the deployment fails at the timeout and stays failed, whatever
        // the blocks say afterwards
        {
            CBlockIndex anchor;
            anchor.nHeight = 2 * min_height - 1;
            anchor.nTime = deployment.nStartTime - 1;
            auto blocks{SignalingBlocks(anchor, 4 * period, deployment.bit, deployment.nTimeout - 3 * period * 60 + 3600)};
            // the two periods in which votes count do not vote; the second ends after the timeout
            for (int i = period; i < 3 * period; ++i) blocks[i].nVersion = VERSIONBITS_TOP_BITS;
            BOOST_REQUIRE_LT(blocks[2 * period - 1].GetMedianTimePast(), deployment.nTimeout);
            BOOST_REQUIRE_GE(blocks[3 * period - 1].GetMedianTimePast(), deployment.nTimeout);
            const std::string expected[]{"started", "started", "failed", "failed"};
            for (int n = 0; n < 4; ++n) BOOST_CHECK_EQUAL(next_state(blocks, n), expected[n]);
        }
    }

    // Testnet: the schedule of Bells 3.1
    {
        const auto params{CreateChainParams(*m_node.args, ChainType::TESTNET)};
        const Consensus::Params& consensus{params->GetConsensus()};
        const BIP9Deployment& deployment{consensus.vDeployments[pos]};
        BOOST_CHECK_EQUAL(deployment.nStartTime, 1747267200);
        BOOST_CHECK_EQUAL(deployment.nTimeout, 1772658000);
        BOOST_CHECK_EQUAL(deployment.min_activation_height, 360000);
        BOOST_CHECK_EQUAL(deployment.period, 240U);
        BOOST_CHECK_EQUAL(deployment.threshold, 180U);

        // Four periods that end right before the minimum height, all of them
        // signaling: started, locked in, held back by the minimum height, active.
        const int period{static_cast<int>(deployment.period)};
        CBlockIndex anchor;
        anchor.nHeight = deployment.min_activation_height - 4 * period - 1;
        anchor.nTime = deployment.nStartTime - 1;
        anchor.nVersion = VERSIONBITS_TOP_BITS | (1 << deployment.bit);
        auto blocks{SignalingBlocks(anchor, 4 * period, deployment.bit, deployment.nStartTime + 60)};
        BOOST_REQUIRE_LT(blocks.back().GetBlockTime(), deployment.nTimeout);
        VersionBitsCache cache;
        BOOST_CHECK_EQUAL(cache.Info(anchor, consensus, pos).next_state, "defined");
        // Not started: a block does not signal yet
        BOOST_CHECK_EQUAL(cache.ComputeBlockVersion(&anchor, consensus) & (1 << deployment.bit), 0);
        const std::string expected[]{"started", "locked_in", "locked_in", "active"};
        for (int n = 0; n < 4; ++n) {
            const CBlockIndex& last_of_period{blocks[(n + 1) * period - 1]};
            BOOST_CHECK_EQUAL(cache.Info(last_of_period, consensus, pos).next_state, expected[n]);
            BOOST_CHECK_EQUAL(cache.IsActiveAfter(&last_of_period, consensus, pos), n == 3);
            // Blocks signal while the deployment is started or locked in
            BOOST_CHECK_EQUAL((cache.ComputeBlockVersion(&last_of_period, consensus) & (1 << deployment.bit)) != 0, n < 3);
        }
        BOOST_CHECK_EQUAL(blocks.back().nHeight + 1, deployment.min_activation_height);
    }

    // Signet: Bells 3.1 gives a minimum height of 360,000 with a period of 2016.
    // The first period start at or after that height is the same rule.
    {
        const auto params{CreateChainParams(*m_node.args, ChainType::SIGNET)};
        const BIP9Deployment& deployment{params->GetConsensus().vDeployments[pos]};
        BOOST_CHECK_EQUAL(deployment.nStartTime, 1747267200);
        BOOST_CHECK_EQUAL(deployment.nTimeout, 1772658000);
        BOOST_CHECK_EQUAL(deployment.period, 2016U);
        BOOST_CHECK_EQUAL(deployment.threshold, 1815U);
        BOOST_CHECK_EQUAL(deployment.min_activation_height, (360000 + 2015) / 2016 * 2016);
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
