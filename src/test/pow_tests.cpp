// Copyright (c) 2015-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <pow.h>
#include <test/util/random.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdint>
#include <utility>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(pow_tests, BasicTestingSetup)

/* Test calculation of next difficulty target with no constraints applying */
BOOST_AUTO_TEST_CASE(get_next_work)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    int64_t nLastRetargetTime = 1261130161; // Block #30240
    CBlockIndex pindexLast;
    pindexLast.nHeight = 32255;
    pindexLast.nTime = 1262152739;  // Block #32255
    pindexLast.nBits = 0x1d00ffff;

    // Here (and below): expected_nbits is calculated in
    // CalculateNextWorkRequired(); redoing the calculation here would be just
    // reimplementing the same code that is written in pow.cpp. Rather than
    // copy that code, we just hardcode the expected result.
    unsigned int expected_nbits = 0x1d00d86aU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(chainParams->GetConsensus(), pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
}

/* Test the constraint on the upper bound for next work */
BOOST_AUTO_TEST_CASE(get_next_work_pow_limit)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    int64_t nLastRetargetTime = 1231006505; // Block #0
    CBlockIndex pindexLast;
    pindexLast.nHeight = 2015;
    pindexLast.nTime = 1233061996;  // Block #2015
    pindexLast.nBits = 0x1d00ffff;
    unsigned int expected_nbits = 0x1d00ffffU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(chainParams->GetConsensus(), pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
}

/* Test the constraint on the lower bound for actual time taken */
BOOST_AUTO_TEST_CASE(get_next_work_lower_limit_actual)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    int64_t nLastRetargetTime = 1279008237; // Block #66528
    CBlockIndex pindexLast;
    pindexLast.nHeight = 68543;
    pindexLast.nTime = 1279297671;  // Block #68543
    pindexLast.nBits = 0x1c05a3f4;
    unsigned int expected_nbits = 0x1c0168fdU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(chainParams->GetConsensus(), pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
    // Test that reducing nbits further would not be a PermittedDifficultyTransition.
    unsigned int invalid_nbits = expected_nbits-1;
    BOOST_CHECK(!PermittedDifficultyTransition(chainParams->GetConsensus(), pindexLast.nHeight+1, pindexLast.nBits, invalid_nbits));
}

/* Test the constraint on the upper bound for actual time taken */
BOOST_AUTO_TEST_CASE(get_next_work_upper_limit_actual)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    int64_t nLastRetargetTime = 1263163443; // NOTE: Not an actual block time
    CBlockIndex pindexLast;
    pindexLast.nHeight = 46367;
    pindexLast.nTime = 1269211443;  // Block #46367
    pindexLast.nBits = 0x1c387f6f;
    unsigned int expected_nbits = 0x1d00e1fdU;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(chainParams->GetConsensus(), pindexLast.nHeight+1, pindexLast.nBits, expected_nbits));
    // Test that increasing nbits further would not be a PermittedDifficultyTransition.
    unsigned int invalid_nbits = expected_nbits+1;
    BOOST_CHECK(!PermittedDifficultyTransition(chainParams->GetConsensus(), pindexLast.nHeight+1, pindexLast.nBits, invalid_nbits));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_negative_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    nBits = UintToArith256(consensus.powLimit).GetCompact(true);
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_overflow_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits{~0x00800000U};
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_too_easy_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 nBits_arith = UintToArith256(consensus.powLimit);
    nBits_arith *= 2;
    nBits = nBits_arith.GetCompact();
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_biger_hash_than_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 hash_arith = UintToArith256(consensus.powLimit);
    nBits = hash_arith.GetCompact();
    hash_arith *= 2; // hash > nBits
    hash = ArithToUint256(hash_arith);
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_zero_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 hash_arith{0};
    nBits = hash_arith.GetCompact();
    hash = ArithToUint256(hash_arith);
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(GetBlockProofEquivalentTime_test)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    std::vector<CBlockIndex> blocks(10000);
    for (int i = 0; i < 10000; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = 1269211443 + i * chainParams->GetConsensus().nPowTargetSpacing;
        blocks[i].nBits = 0x207fffff; /* target 0x7fffff000... */
        blocks[i].nChainWork = i ? blocks[i - 1].nChainWork + GetBlockProof(blocks[i - 1]) : arith_uint256(0);
    }

    for (int j = 0; j < 1000; j++) {
        CBlockIndex *p1 = &blocks[m_rng.randrange(10000)];
        CBlockIndex *p2 = &blocks[m_rng.randrange(10000)];
        CBlockIndex *p3 = &blocks[m_rng.randrange(10000)];

        int64_t tdiff = GetBlockProofEquivalentTime(*p1, *p2, *p3, chainParams->GetConsensus());
        BOOST_CHECK_EQUAL(tdiff, p1->GetBlockTime() - p2->GetBlockTime());
    }
}

void sanity_check_chainparams(const ArgsManager& args, ChainType chain_type)
{
    const auto chainParams = CreateChainParams(args, chain_type);
    const auto consensus = chainParams->GetConsensus();

    // hash genesis is correct
    BOOST_CHECK_EQUAL(consensus.hashGenesisBlock, chainParams->GenesisBlock().GetHash());

    // target timespan is an even multiple of spacing
    BOOST_CHECK_EQUAL(consensus.nPowTargetTimespan % consensus.nPowTargetSpacing, 0);

    // genesis nBits is positive, doesn't overflow and is lower than powLimit
    arith_uint256 pow_compact;
    bool neg, over;
    pow_compact.SetCompact(chainParams->GenesisBlock().nBits, &neg, &over);
    BOOST_CHECK(!neg);
    BOOST_CHECK(pow_compact != 0);
    BOOST_CHECK(!over);
    BOOST_CHECK(UintToArith256(consensus.powLimit) >= pow_compact);

    // check max target * 4*nPowTargetTimespan doesn't overflow -- see pow.cpp:CalculateNextWorkRequired()
    if (!consensus.fPowNoRetargeting) {
        arith_uint256 targ_max{UintToArith256(uint256{"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"})};
        targ_max /= consensus.nPowTargetTimespan*4;
        BOOST_CHECK(UintToArith256(consensus.powLimit) < targ_max);
    }
}

BOOST_AUTO_TEST_CASE(ChainParams_MAIN_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(ChainParams_REGTEST_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::REGTEST);
}

BOOST_AUTO_TEST_CASE(ChainParams_TESTNET_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::TESTNET);
}

BOOST_AUTO_TEST_CASE(ChainParams_TESTNET4_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::TESTNET4);
}

BOOST_AUTO_TEST_CASE(ChainParams_SIGNET_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::SIGNET);
}

// The tests below cover the Bells difficulty algorithms. Their expected values
// were computed by a separate implementation of the algorithms in Python,
// from block times made by the generator below.

namespace {
Consensus::Params BellsRetargetParams()
{
    Consensus::Params params;
    params.powLimit = uint256{"00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
    params.nPowTargetSpacing = 60;
    params.nPowTargetTimespan = 4 * 60 * 60;
    params.fPowAllowMinDifficultyBlocks = false;
    params.enforce_BIP94 = false;
    params.fPowNoRetargeting = false;
    params.nNewPowDiffHeight = 144000;
    params.nPowAveragingWindow = 17;
    params.nPowMaxAdjustDown = 32;
    params.nPowMaxAdjustUp = 16;
    return params;
}

//! Makes the same numbers as the generator in the Python implementation.
struct TimeGenerator {
    uint64_t x;
    int64_t Next(int64_t low, int64_t span)
    {
        x = (x * 1103515245 + 12345) % (uint64_t{1} << 31);
        return low + static_cast<int64_t>(x % span);
    }
};

//! Blocks 0 to nPowAveragingWindow have initial_bits; later blocks get the bits the new algorithm asks for.
void CheckNewAlgorithmChain(uint64_t seed, int64_t low, int64_t span, uint32_t initial_bits, const std::vector<uint32_t>& expected)
{
    const auto params{BellsRetargetParams()};
    const size_t window{static_cast<size_t>(params.nPowAveragingWindow)};
    TimeGenerator generator{seed};
    std::vector<CBlockIndex> blocks(window + 1 + expected.size());
    for (size_t i = 0; i < blocks.size(); ++i) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = i ? blocks[i - 1].nTime + generator.Next(low, span) : 1383509530;
        if (i <= window) {
            blocks[i].nBits = initial_bits;
        } else {
            blocks[i].nBits = GetNextWorkRequiredNew(&blocks[i - 1], nullptr, params);
            BOOST_CHECK_MESSAGE(blocks[i].nBits == expected[i - window - 1],
                                strprintf("height %d: got %08x, expected %08x", i, blocks[i].nBits, expected[i - window - 1]));
        }
    }
}

//! Every block gets the bits the old algorithm asks for; expected lists the heights at which they change.
void CheckOldAlgorithmChain(uint64_t seed, int64_t low, int64_t span, uint32_t initial_bits, const std::vector<std::pair<int, uint32_t>>& expected)
{
    const auto params{BellsRetargetParams()};
    TimeGenerator generator{seed};
    std::vector<CBlockIndex> blocks(1500);
    std::vector<std::pair<int, uint32_t>> changes;
    for (size_t i = 0; i < blocks.size(); ++i) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        if (i == 0) {
            blocks[i].nTime = 1383509530;
            blocks[i].nBits = initial_bits;
            continue;
        }
        blocks[i].BuildSkip();
        CBlockHeader header;
        blocks[i].nBits = GetNextWorkRequiredOld(&blocks[i - 1], &header, params);
        if (blocks[i].nBits != blocks[i - 1].nBits) changes.emplace_back(i, blocks[i].nBits);
        blocks[i].nTime = blocks[i - 1].nTime + generator.Next(low, span);
    }
    BOOST_CHECK_EQUAL(changes.size(), expected.size());
    for (size_t i = 0; i < std::min(changes.size(), expected.size()); ++i) {
        BOOST_CHECK_EQUAL(changes[i].first, expected[i].first);
        BOOST_CHECK_MESSAGE(changes[i].second == expected[i].second,
                            strprintf("height %d: got %08x, expected %08x", changes[i].first, changes[i].second, expected[i].second));
    }
}
} // namespace

BOOST_AUTO_TEST_CASE(bells_new_algorithm_slow_blocks)
{
    // Blocks 60 to 179 seconds apart: the difficulty falls.
    CheckNewAlgorithmChain(1, 60, 120, 0x1d00ffff, {
        0x1d011554, 0x1d011b7a, 0x1d0121d4, 0x1d01238b, 0x1d012c54, 0x1d01322b,
        0x1d013ec9, 0x1d01450a, 0x1d0152d3, 0x1d01595a, 0x1d016644, 0x1d016935,
        0x1d017170, 0x1d017799, 0x1d017dce, 0x1d0189fd, 0x1d019022, 0x1d019438,
        0x1d01971f, 0x1d01a1cd, 0x1d01aa0f, 0x1d01b542, 0x1d01c346, 0x1d01cc0e,
        0x1d01cd98, 0x1d01d454, 0x1d01dedb, 0x1d01eb59, 0x1d01f3cb, 0x1d020214,
        0x1d021089, 0x1d021a7a, 0x1d022672, 0x1d023c0a, 0x1d024b3d, 0x1d02587f,
        0x1d026a6a, 0x1d027a8b, 0x1d0287b9, 0x1d02970e, 0x1d02ae00, 0x1d02c164,
        0x1d02d129, 0x1d02e2a3, 0x1d02fbb1, 0x1d031560, 0x1d0320fb, 0x1d033392,
        0x1d0348f9, 0x1d035bd4, 0x1d03727d, 0x1d038386, 0x1d03a18f, 0x1d03c072,
        0x1d03de55, 0x1d03f728, 0x1d040be6, 0x1d041e32, 0x1d0433f4, 0x1d045ea3,
        0x1d047a22, 0x1d0491ab, 0x1d04a9b5, 0x1d04d6a8, 0x1d04e114, 0x1d050b6a,
        0x1d052616, 0x1d054104, 0x1d057646, 0x1d05a74e, 0x1d05c21d, 0x1d05f3bd,
        0x1d062291, 0x1d0645ad, 0x1d06608e, 0x1d06a2b7, 0x1d06d3d2, 0x1d071794,
        0x1d074fd1, 0x1d079693, 0x1d07b4a2, 0x1d080c8a, 0x1d08444b, 0x1d088d27,
        0x1d08b4d3, 0x1d08f28e, 0x1d092408, 0x1d095be9, 0x1d09a48f, 0x1d09fcda,
        0x1d0a5741, 0x1d0aa208, 0x1d0ad244, 0x1d0b0a29, 0x1d0b47fb, 0x1d0b8daa,
        0x1d0bebb2, 0x1d0c3b0e, 0x1d0c9577, 0x1d0cd153, 0x1d0d565f, 0x1d0db98b,
    });
}

BOOST_AUTO_TEST_CASE(bells_new_algorithm_fast_blocks)
{
    // Blocks 1 to 40 seconds apart: the difficulty rises.
    CheckNewAlgorithmChain(2, 1, 40, 0x1d00ffff, {
        0x1d00d6d6, 0x1d00d4cd, 0x1d00d2ab, 0x1d00d06f, 0x1d00ce16, 0x1d00cb9f,
        0x1d00c909, 0x1d00c652, 0x1d00c379, 0x1d00c0b6, 0x1d00bf5a, 0x1d00bc21,
        0x1d00b9d0, 0x1d00b574, 0x1d00b28d, 0x1d00ad0f, 0x1d00a859, 0x1d00a401,
        0x1d00a23d, 0x1d009fb9, 0x1d009be9, 0x1d009952, 0x1d0096b7, 0x1d00941a,
        0x1d00917d, 0x1d008ee2, 0x1d008c49, 0x1d0089b2, 0x1d00870c, 0x1d00846e,
        0x1d0081cb, 0x1c7f3e8d, 0x1c7cb629, 0x1c7a532b, 0x1c780d8d, 0x1c75e21e,
        0x1c73b193, 0x1c718528, 0x1c6f6d72, 0x1c6d5c06, 0x1c6b5164, 0x1c694dfb,
        0x1c675228, 0x1c65b923, 0x1c63b25a, 0x1c61d105, 0x1c60de80, 0x1c5f17da,
        0x1c5daf00, 0x1c5bca3a, 0x1c598521, 0x1c584caa, 0x1c569d7e, 0x1c55410d,
        0x1c53bbe0, 0x1c526fad, 0x1c50e446, 0x1c4fd5bf, 0x1c4ed093, 0x1c4e0262,
        0x1c4c1d1b, 0x1c4ad2a8, 0x1c491068, 0x1c47a8d8, 0x1c4651b9, 0x1c44ec75,
        0x1c433883, 0x1c4201a7, 0x1c40c4c8, 0x1c3f9b69, 0x1c3e78a4, 0x1c3d58b9,
        0x1c3c3dcc, 0x1c3b254f, 0x1c3a127e, 0x1c38ff77, 0x1c37ebc0, 0x1c36d49b,
        0x1c35c7a3, 0x1c34bdb4, 0x1c33bcdf, 0x1c32c11b, 0x1c31c9da, 0x1c30d808,
        0x1c2fefca, 0x1c2f0b6f, 0x1c2e2b71, 0x1c2d4f14, 0x1c2c7630, 0x1c2badd9,
        0x1c2acf7e, 0x1c2a010e, 0x1c2935fe, 0x1c286e7c, 0x1c27aabc, 0x1c26eb1b,
        0x1c262f4b, 0x1c257756, 0x1c24c2fa, 0x1c241224, 0x1c2364c9, 0x1c22f920,
    });
}

BOOST_AUTO_TEST_CASE(bells_new_algorithm_times_go_backwards)
{
    // Block times between 30 seconds before and 149 seconds after the previous
    // one, starting near the limit, so that the limit is reached.
    CheckNewAlgorithmChain(3, -30, 180, 0x1e0ffff0, {
        0x1e0f7768, 0x1e0f3788, 0x1e0f643f, 0x1e0fab23, 0x1e0fddf8, 0x1e0fe3ef,
        0x1e0fffff, 0x1e0fffff, 0x1e0fffff, 0x1e0fffff, 0x1e0fffff, 0x1e0fffff,
        0x1e0faa99, 0x1e0f5e1c, 0x1e0f58d6, 0x1e0f7aca, 0x1e0f634e, 0x1e0f898c,
        0x1e0fdd54, 0x1e0fffff, 0x1e0fc0f4, 0x1e0f96b0, 0x1e0f82b9, 0x1e0f713f,
        0x1e0f497a, 0x1e0f5a8a, 0x1e0f4928, 0x1e0f5a01, 0x1e0f38fb, 0x1e0f9687,
        0x1e0f89ad, 0x1e0fe9a0, 0x1e0fffff, 0x1e0fffff, 0x1e0fffff, 0x1e0fffff,
        0x1e0fffff, 0x1e0fffff, 0x1e0fffff, 0x1e0fffff, 0x1e0fffff, 0x1e0fffff,
        0x1e0fd370, 0x1e0fffff, 0x1e0fe955, 0x1e0fffff, 0x1e0ff58e, 0x1e0fffff,
        0x1e0fffff, 0x1e0fffff, 0x1e0fe35c, 0x1e0fc19c, 0x1e0fce03, 0x1e0fcf1a,
        0x1e0fa440, 0x1e0fb6ec, 0x1e0faab3, 0x1e0fbdab, 0x1e0fd5ad, 0x1e0ffafd,
        0x1e0fc992, 0x1e0fc267, 0x1e0f6c9f, 0x1e0f544f, 0x1e0f925f, 0x1e0f1d56,
        0x1e0f108a, 0x1e0f0adf, 0x1e0f2d94, 0x1e0f406f, 0x1e0efdd3, 0x1e0f1103,
        0x1e0f2b76, 0x1e0ef8db, 0x1e0edf43, 0x1e0eb3d9, 0x1e0e7961, 0x1e0e3261,
        0x1e0e6008, 0x1e0e4c25, 0x1e0e7422, 0x1e0e3a93, 0x1e0e2af0, 0x1e0dd703,
        0x1e0d8e7c, 0x1e0d811d, 0x1e0db612, 0x1e0db5c4, 0x1e0deb37, 0x1e0db6a8,
        0x1e0dafc2, 0x1e0d95fa, 0x1e0dc292, 0x1e0e2f2f, 0x1e0e892d, 0x1e0eb507,
        0x1e0ec853, 0x1e0ed715, 0x1e0eba0d, 0x1e0efa5d, 0x1e0f4a9d, 0x1e0f5b32,
    });
}

BOOST_AUTO_TEST_CASE(bells_new_algorithm_start_of_chain)
{
    const auto params{BellsRetargetParams()};
    const uint32_t limit{UintToArith256(params.powLimit).GetCompact()};
    BOOST_CHECK_EQUAL(limit, 0x1e0fffffU);

    // The block after height h has the limit as its target while fewer than
    // nPowAveragingWindow + 1 blocks exist.
    std::vector<CBlockIndex> blocks(40);
    for (size_t i = 0; i < blocks.size(); ++i) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = 1383509530 + i * 60;
        blocks[i].nBits = 0x1d00ffff;
    }
    const size_t window{static_cast<size_t>(params.nPowAveragingWindow)};
    for (size_t i = 0; i < window; ++i) {
        BOOST_CHECK_EQUAL(GetNextWorkRequiredNew(&blocks[i], nullptr, params), limit);
    }
    BOOST_CHECK_NE(GetNextWorkRequiredNew(&blocks[window], nullptr, params), limit);
    // With blocks exactly on schedule the target stays, except for the loss of
    // precision of the division. This needs enough blocks for a full median
    // time past at both ends of the window.
    arith_uint256 unchanged;
    unchanged.SetCompact(0x1d00ffff);
    unchanged /= params.AveragingWindowTimespan();
    unchanged *= params.AveragingWindowTimespan();
    BOOST_CHECK_EQUAL(GetNextWorkRequiredNew(&blocks.back(), nullptr, params), unchanged.GetCompact());

    // No retargeting, as on regtest.
    auto no_retargeting{params};
    no_retargeting.fPowNoRetargeting = true;
    blocks.back().nBits = 0x1c123456;
    BOOST_CHECK_EQUAL(GetNextWorkRequiredNew(&blocks.back(), nullptr, no_retargeting), 0x1c123456U);
}

BOOST_AUTO_TEST_CASE(bells_new_algorithm_limits)
{
    const auto params{BellsRetargetParams()};
    BOOST_CHECK_EQUAL(params.AveragingWindowTimespan(), 1020);
    BOOST_CHECK_EQUAL(params.MinActualTimespan(), 856);
    BOOST_CHECK_EQUAL(params.MaxActualTimespan(), 1346);

    arith_uint256 average;
    average.SetCompact(0x1c0ffff0);
    const auto expect{[&](int64_t timespan) {
        arith_uint256 target{average};
        target /= 1020;
        target *= timespan;
        return target.GetCompact();
    }};
    // The measured time is damped: a quarter of its difference from 1020 counts.
    BOOST_CHECK_EQUAL(CalculateNextWorkRequiredNew(average, 1020, 0, params), expect(1020));
    BOOST_CHECK_EQUAL(CalculateNextWorkRequiredNew(average, 1024, 0, params), expect(1021));
    BOOST_CHECK_EQUAL(CalculateNextWorkRequiredNew(average, 1023, 0, params), expect(1020));
    BOOST_CHECK_EQUAL(CalculateNextWorkRequiredNew(average, 1017, 0, params), expect(1020));
    BOOST_CHECK_EQUAL(CalculateNextWorkRequiredNew(average, 1016, 0, params), expect(1019));
    // Limits: 856 and 1346 seconds.
    BOOST_CHECK_EQUAL(CalculateNextWorkRequiredNew(average, 368, 0, params), expect(857));
    BOOST_CHECK_EQUAL(CalculateNextWorkRequiredNew(average, 364, 0, params), expect(856));
    BOOST_CHECK_EQUAL(CalculateNextWorkRequiredNew(average, 0, 0, params), expect(856));
    BOOST_CHECK_EQUAL(CalculateNextWorkRequiredNew(average, -100000, 0, params), expect(856));
    BOOST_CHECK_EQUAL(CalculateNextWorkRequiredNew(average, 2320, 0, params), expect(1345));
    BOOST_CHECK_EQUAL(CalculateNextWorkRequiredNew(average, 2324, 0, params), expect(1346));
    BOOST_CHECK_EQUAL(CalculateNextWorkRequiredNew(average, 100000, 0, params), expect(1346));
}

BOOST_AUTO_TEST_CASE(bells_old_algorithm_fast_blocks)
{
    // Blocks 1 to 20 seconds apart. The first step is limited to 16 times.
    CheckOldAlgorithmChain(4, 1, 20, 0x1e0ffff0, {
        {240, 0x1e02cec7},
        {480, 0x1d7f2f04},
        {720, 0x1d1638c8},
        {960, 0x1d03fb3d},
        {1200, 0x1d00af89},
        {1440, 0x1c200900},
    });
}

BOOST_AUTO_TEST_CASE(bells_old_algorithm_slow_blocks)
{
    // Blocks 100 to 399 seconds apart. Every step is limited to 4 times.
    CheckOldAlgorithmChain(5, 100, 300, 0x1c0fffff, {
        {240, 0x1c3ffffc},
        {480, 0x1d00ffff},
        {720, 0x1d03fffc},
        {960, 0x1d0ffff0},
        {1200, 0x1d3fffc0},
        {1440, 0x1e00ffff},
    });
}

BOOST_AUTO_TEST_CASE(bells_old_algorithm_steps)
{
    const auto params{BellsRetargetParams()};
    struct Step {
        int last_height;
        uint32_t last_bits;
        int64_t actual_timespan;
        uint32_t expected_bits;
    };
    // The limit on a rise in difficulty depends on the height of the new block:
    // 16 times up to 5,000, 8 times up to 10,000, 4 times after.
    const std::vector<Step> steps{
        {239, 0x1b0404cb, 1, 0x1a404cb0},
        {239, 0x1e0ffff0, 1, 0x1e00ffff},
        {239, 0x1b0404cb, 900, 0x1a404cb0},
        {239, 0x1e0ffff0, 900, 0x1e00ffff},
        {239, 0x1b0404cb, 901, 0x1a405efa},
        {239, 0x1e0ffff0, 901, 0x1e010047},
        {239, 0x1b0404cb, 1800, 0x1b008099},
        {239, 0x1e0ffff0, 1800, 0x1e01fffe},
        {239, 0x1b0404cb, 3600, 0x1b010132},
        {239, 0x1e0ffff0, 3600, 0x1e03fffc},
        {239, 0x1b0404cb, 14399, 0x1b0404b8},
        {239, 0x1e0ffff0, 14399, 0x1e0fffa7},
        {239, 0x1b0404cb, 14400, 0x1b0404cb},
        {239, 0x1e0ffff0, 14400, 0x1e0ffff0},
        {239, 0x1b0404cb, 14401, 0x1b0404dd},
        {239, 0x1e0ffff0, 14401, 0x1e0fffff},
        {239, 0x1b0404cb, 57600, 0x1b10132c},
        {239, 0x1e0ffff0, 57600, 0x1e0fffff},
        {239, 0x1b0404cb, 57601, 0x1b10132c},
        {239, 0x1e0ffff0, 57601, 0x1e0fffff},
        {239, 0x1b0404cb, 1440000, 0x1b10132c},
        {239, 0x1e0ffff0, 1440000, 0x1e0fffff},
        {239, 0x1b0404cb, -5, 0x1a404cb0},
        {239, 0x1e0ffff0, -5, 0x1e00ffff},
        {4799, 0x1b0404cb, 1, 0x1a404cb0},
        {4799, 0x1e0ffff0, 1, 0x1e00ffff},
        {4799, 0x1b0404cb, 900, 0x1a404cb0},
        {4799, 0x1e0ffff0, 900, 0x1e00ffff},
        {4799, 0x1b0404cb, 901, 0x1a405efa},
        {4799, 0x1e0ffff0, 901, 0x1e010047},
        {4799, 0x1b0404cb, 1800, 0x1b008099},
        {4799, 0x1e0ffff0, 1800, 0x1e01fffe},
        {4799, 0x1b0404cb, 3600, 0x1b010132},
        {4799, 0x1e0ffff0, 3600, 0x1e03fffc},
        {4799, 0x1b0404cb, 14399, 0x1b0404b8},
        {4799, 0x1e0ffff0, 14399, 0x1e0fffa7},
        {4799, 0x1b0404cb, 14400, 0x1b0404cb},
        {4799, 0x1e0ffff0, 14400, 0x1e0ffff0},
        {4799, 0x1b0404cb, 14401, 0x1b0404dd},
        {4799, 0x1e0ffff0, 14401, 0x1e0fffff},
        {4799, 0x1b0404cb, 57600, 0x1b10132c},
        {4799, 0x1e0ffff0, 57600, 0x1e0fffff},
        {4799, 0x1b0404cb, 57601, 0x1b10132c},
        {4799, 0x1e0ffff0, 57601, 0x1e0fffff},
        {4799, 0x1b0404cb, 1440000, 0x1b10132c},
        {4799, 0x1e0ffff0, 1440000, 0x1e0fffff},
        {4799, 0x1b0404cb, -5, 0x1a404cb0},
        {4799, 0x1e0ffff0, -5, 0x1e00ffff},
        {4999, 0x1b0404cb, 1, 0x1a404cb0},
        {4999, 0x1e0ffff0, 1, 0x1e00ffff},
        {4999, 0x1b0404cb, 900, 0x1a404cb0},
        {4999, 0x1e0ffff0, 900, 0x1e00ffff},
        {4999, 0x1b0404cb, 901, 0x1a405efa},
        {4999, 0x1e0ffff0, 901, 0x1e010047},
        {4999, 0x1b0404cb, 1800, 0x1b008099},
        {4999, 0x1e0ffff0, 1800, 0x1e01fffe},
        {4999, 0x1b0404cb, 3600, 0x1b010132},
        {4999, 0x1e0ffff0, 3600, 0x1e03fffc},
        {4999, 0x1b0404cb, 14399, 0x1b0404b8},
        {4999, 0x1e0ffff0, 14399, 0x1e0fffa7},
        {4999, 0x1b0404cb, 14400, 0x1b0404cb},
        {4999, 0x1e0ffff0, 14400, 0x1e0ffff0},
        {4999, 0x1b0404cb, 14401, 0x1b0404dd},
        {4999, 0x1e0ffff0, 14401, 0x1e0fffff},
        {4999, 0x1b0404cb, 57600, 0x1b10132c},
        {4999, 0x1e0ffff0, 57600, 0x1e0fffff},
        {4999, 0x1b0404cb, 57601, 0x1b10132c},
        {4999, 0x1e0ffff0, 57601, 0x1e0fffff},
        {4999, 0x1b0404cb, 1440000, 0x1b10132c},
        {4999, 0x1e0ffff0, 1440000, 0x1e0fffff},
        {4999, 0x1b0404cb, -5, 0x1a404cb0},
        {4999, 0x1e0ffff0, -5, 0x1e00ffff},
        {5039, 0x1b0404cb, 1, 0x1b008099},
        {5039, 0x1e0ffff0, 1, 0x1e01fffe},
        {5039, 0x1b0404cb, 900, 0x1b008099},
        {5039, 0x1e0ffff0, 900, 0x1e01fffe},
        {5039, 0x1b0404cb, 901, 0x1b008099},
        {5039, 0x1e0ffff0, 901, 0x1e01fffe},
        {5039, 0x1b0404cb, 1800, 0x1b008099},
        {5039, 0x1e0ffff0, 1800, 0x1e01fffe},
        {5039, 0x1b0404cb, 3600, 0x1b010132},
        {5039, 0x1e0ffff0, 3600, 0x1e03fffc},
        {5039, 0x1b0404cb, 14399, 0x1b0404b8},
        {5039, 0x1e0ffff0, 14399, 0x1e0fffa7},
        {5039, 0x1b0404cb, 14400, 0x1b0404cb},
        {5039, 0x1e0ffff0, 14400, 0x1e0ffff0},
        {5039, 0x1b0404cb, 14401, 0x1b0404dd},
        {5039, 0x1e0ffff0, 14401, 0x1e0fffff},
        {5039, 0x1b0404cb, 57600, 0x1b10132c},
        {5039, 0x1e0ffff0, 57600, 0x1e0fffff},
        {5039, 0x1b0404cb, 57601, 0x1b10132c},
        {5039, 0x1e0ffff0, 57601, 0x1e0fffff},
        {5039, 0x1b0404cb, 1440000, 0x1b10132c},
        {5039, 0x1e0ffff0, 1440000, 0x1e0fffff},
        {5039, 0x1b0404cb, -5, 0x1b008099},
        {5039, 0x1e0ffff0, -5, 0x1e01fffe},
        {9839, 0x1b0404cb, 1, 0x1b008099},
        {9839, 0x1e0ffff0, 1, 0x1e01fffe},
        {9839, 0x1b0404cb, 900, 0x1b008099},
        {9839, 0x1e0ffff0, 900, 0x1e01fffe},
        {9839, 0x1b0404cb, 901, 0x1b008099},
        {9839, 0x1e0ffff0, 901, 0x1e01fffe},
        {9839, 0x1b0404cb, 1800, 0x1b008099},
        {9839, 0x1e0ffff0, 1800, 0x1e01fffe},
        {9839, 0x1b0404cb, 3600, 0x1b010132},
        {9839, 0x1e0ffff0, 3600, 0x1e03fffc},
        {9839, 0x1b0404cb, 14399, 0x1b0404b8},
        {9839, 0x1e0ffff0, 14399, 0x1e0fffa7},
        {9839, 0x1b0404cb, 14400, 0x1b0404cb},
        {9839, 0x1e0ffff0, 14400, 0x1e0ffff0},
        {9839, 0x1b0404cb, 14401, 0x1b0404dd},
        {9839, 0x1e0ffff0, 14401, 0x1e0fffff},
        {9839, 0x1b0404cb, 57600, 0x1b10132c},
        {9839, 0x1e0ffff0, 57600, 0x1e0fffff},
        {9839, 0x1b0404cb, 57601, 0x1b10132c},
        {9839, 0x1e0ffff0, 57601, 0x1e0fffff},
        {9839, 0x1b0404cb, 1440000, 0x1b10132c},
        {9839, 0x1e0ffff0, 1440000, 0x1e0fffff},
        {9839, 0x1b0404cb, -5, 0x1b008099},
        {9839, 0x1e0ffff0, -5, 0x1e01fffe},
        {9999, 0x1b0404cb, 1, 0x1b008099},
        {9999, 0x1e0ffff0, 1, 0x1e01fffe},
        {9999, 0x1b0404cb, 900, 0x1b008099},
        {9999, 0x1e0ffff0, 900, 0x1e01fffe},
        {9999, 0x1b0404cb, 901, 0x1b008099},
        {9999, 0x1e0ffff0, 901, 0x1e01fffe},
        {9999, 0x1b0404cb, 1800, 0x1b008099},
        {9999, 0x1e0ffff0, 1800, 0x1e01fffe},
        {9999, 0x1b0404cb, 3600, 0x1b010132},
        {9999, 0x1e0ffff0, 3600, 0x1e03fffc},
        {9999, 0x1b0404cb, 14399, 0x1b0404b8},
        {9999, 0x1e0ffff0, 14399, 0x1e0fffa7},
        {9999, 0x1b0404cb, 14400, 0x1b0404cb},
        {9999, 0x1e0ffff0, 14400, 0x1e0ffff0},
        {9999, 0x1b0404cb, 14401, 0x1b0404dd},
        {9999, 0x1e0ffff0, 14401, 0x1e0fffff},
        {9999, 0x1b0404cb, 57600, 0x1b10132c},
        {9999, 0x1e0ffff0, 57600, 0x1e0fffff},
        {9999, 0x1b0404cb, 57601, 0x1b10132c},
        {9999, 0x1e0ffff0, 57601, 0x1e0fffff},
        {9999, 0x1b0404cb, 1440000, 0x1b10132c},
        {9999, 0x1e0ffff0, 1440000, 0x1e0fffff},
        {9999, 0x1b0404cb, -5, 0x1b008099},
        {9999, 0x1e0ffff0, -5, 0x1e01fffe},
        {10079, 0x1b0404cb, 1, 0x1b010132},
        {10079, 0x1e0ffff0, 1, 0x1e03fffc},
        {10079, 0x1b0404cb, 900, 0x1b010132},
        {10079, 0x1e0ffff0, 900, 0x1e03fffc},
        {10079, 0x1b0404cb, 901, 0x1b010132},
        {10079, 0x1e0ffff0, 901, 0x1e03fffc},
        {10079, 0x1b0404cb, 1800, 0x1b010132},
        {10079, 0x1e0ffff0, 1800, 0x1e03fffc},
        {10079, 0x1b0404cb, 3600, 0x1b010132},
        {10079, 0x1e0ffff0, 3600, 0x1e03fffc},
        {10079, 0x1b0404cb, 14399, 0x1b0404b8},
        {10079, 0x1e0ffff0, 14399, 0x1e0fffa7},
        {10079, 0x1b0404cb, 14400, 0x1b0404cb},
        {10079, 0x1e0ffff0, 14400, 0x1e0ffff0},
        {10079, 0x1b0404cb, 14401, 0x1b0404dd},
        {10079, 0x1e0ffff0, 14401, 0x1e0fffff},
        {10079, 0x1b0404cb, 57600, 0x1b10132c},
        {10079, 0x1e0ffff0, 57600, 0x1e0fffff},
        {10079, 0x1b0404cb, 57601, 0x1b10132c},
        {10079, 0x1e0ffff0, 57601, 0x1e0fffff},
        {10079, 0x1b0404cb, 1440000, 0x1b10132c},
        {10079, 0x1e0ffff0, 1440000, 0x1e0fffff},
        {10079, 0x1b0404cb, -5, 0x1b010132},
        {10079, 0x1e0ffff0, -5, 0x1e03fffc},
        {1000079, 0x1b0404cb, 1, 0x1b010132},
        {1000079, 0x1e0ffff0, 1, 0x1e03fffc},
        {1000079, 0x1b0404cb, 900, 0x1b010132},
        {1000079, 0x1e0ffff0, 900, 0x1e03fffc},
        {1000079, 0x1b0404cb, 901, 0x1b010132},
        {1000079, 0x1e0ffff0, 901, 0x1e03fffc},
        {1000079, 0x1b0404cb, 1800, 0x1b010132},
        {1000079, 0x1e0ffff0, 1800, 0x1e03fffc},
        {1000079, 0x1b0404cb, 3600, 0x1b010132},
        {1000079, 0x1e0ffff0, 3600, 0x1e03fffc},
        {1000079, 0x1b0404cb, 14399, 0x1b0404b8},
        {1000079, 0x1e0ffff0, 14399, 0x1e0fffa7},
        {1000079, 0x1b0404cb, 14400, 0x1b0404cb},
        {1000079, 0x1e0ffff0, 14400, 0x1e0ffff0},
        {1000079, 0x1b0404cb, 14401, 0x1b0404dd},
        {1000079, 0x1e0ffff0, 14401, 0x1e0fffff},
        {1000079, 0x1b0404cb, 57600, 0x1b10132c},
        {1000079, 0x1e0ffff0, 57600, 0x1e0fffff},
        {1000079, 0x1b0404cb, 57601, 0x1b10132c},
        {1000079, 0x1e0ffff0, 57601, 0x1e0fffff},
        {1000079, 0x1b0404cb, 1440000, 0x1b10132c},
        {1000079, 0x1e0ffff0, 1440000, 0x1e0fffff},
        {1000079, 0x1b0404cb, -5, 0x1b010132},
        {1000079, 0x1e0ffff0, -5, 0x1e03fffc},
    };
    for (const auto& step : steps) {
        CBlockIndex last;
        last.nHeight = step.last_height;
        last.nBits = step.last_bits;
        last.nTime = 2'000'000'000 + step.actual_timespan;
        const uint32_t bits{CalculateNextWorkRequiredOld(&last, 2'000'000'000, params)};
        BOOST_CHECK_MESSAGE(bits == step.expected_bits,
                            strprintf("last height %d, bits %08x, timespan %d: got %08x, expected %08x",
                                      step.last_height, step.last_bits, step.actual_timespan, bits, step.expected_bits));
    }
}

BOOST_AUTO_TEST_CASE(bells_old_algorithm_min_difficulty)
{
    auto params{BellsRetargetParams()};
    params.fPowAllowMinDifficultyBlocks = true;
    const uint32_t limit{UintToArith256(params.powLimit).GetCompact()};

    std::vector<CBlockIndex> blocks(10);
    for (size_t i = 0; i < blocks.size(); ++i) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = 1383509530 + i * 60;
        blocks[i].nBits = i < 5 ? 0x1c0ffff0 : limit;
    }
    CBlockHeader next;
    // More than four target spacings after the last block: the limit.
    next.nTime = blocks.back().nTime + 241;
    BOOST_CHECK_EQUAL(GetNextWorkRequiredOld(&blocks.back(), &next, params), limit);
    // Otherwise the bits of the last block that was not a minimum-difficulty block.
    next.nTime = blocks.back().nTime + 240;
    BOOST_CHECK_EQUAL(GetNextWorkRequiredOld(&blocks.back(), &next, params), 0x1c0ffff0U);

    // Without the rule the bits of the last block stay.
    params.fPowAllowMinDifficultyBlocks = false;
    next.nTime = blocks.back().nTime + 100000;
    BOOST_CHECK_EQUAL(GetNextWorkRequiredOld(&blocks.back(), &next, params), limit);
    BOOST_CHECK_EQUAL(GetNextWorkRequiredOld(&blocks[3], &next, params), 0x1c0ffff0U);
}

BOOST_AUTO_TEST_SUITE_END()
