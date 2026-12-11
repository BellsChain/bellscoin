// Copyright (c) 2026 The Bells developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <headerssync.h>
#include <pow.h>
#include <primitives/block.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <algorithm>
#include <cstddef>
#include <memory>
#include <span>
#include <vector>

#include <boost/test/unit_test.hpp>

using State = HeadersSyncState::State;

namespace {

//! Height up to which the test chain uses the old difficulty algorithm.
constexpr int SWITCH_HEIGHT{700};
constexpr int CHAIN_LENGTH{1500};
//! Headers per message, as on the network.
constexpr size_t MESSAGE_SIZE{2000};

/**
 * A chain of headers without proof of work (HeadersSyncState does not check
 * it), with the difficulty that GetNextWorkRequired() gives on a block index
 * of the same chain.
 */
struct TestChain {
    Consensus::Params params;
    std::vector<uint256> hashes;
    std::vector<std::unique_ptr<CBlockIndex>> index;
    //! Header at height h is headers[h - 1]; the genesis block has no entry.
    std::vector<CBlockHeader> headers;

    explicit TestChain(const Consensus::Params& mainnet) : params{mainnet}
    {
        // Everything else is the mainnet value.
        params.nNewPowDiffHeight = SWITCH_HEIGHT;
        BOOST_REQUIRE(!params.fPowNoRetargeting);
        BOOST_REQUIRE(!params.fPowAllowMinDifficultyBlocks);

        hashes.reserve(CHAIN_LENGTH + 1);

        CBlockHeader genesis;
        genesis.nVersion = 1;
        genesis.nTime = 1'700'000'000;
        genesis.nBits = UintToArith256(params.powLimit).GetCompact();
        Add(genesis);

        for (int height{1}; height <= CHAIN_LENGTH; ++height) {
            CBlockHeader header;
            header.nVersion = 1;
            header.hashPrevBlock = hashes.back();
            header.hashMerkleRoot = uint256{static_cast<uint8_t>(height % 251)};
            header.nTime = static_cast<uint32_t>(int64_t{index.back()->nTime} + Spacing(height));
            header.nBits = GetNextWorkRequired(index.back().get(), &header, params);
            Add(header);
            headers.push_back(header);
        }
    }

    //! Seconds between the block at this height and the one before it.
    static int Spacing(int height)
    {
        // Old algorithm. Fast blocks, so that the target falls at the adjustment intervals.
        if (height <= 240) return 3;
        if (height <= 480) return 10;
        if (height <= SWITCH_HEIGHT) return 90;
        // New algorithm.
        if (height <= 900) return 60;
        // One long gap, then fast blocks. When the gap leaves the averaging
        // window, the target falls by more than a third in one step.
        if (height == 901) return 45 * 60;
        if (height <= 1000) return 20;
        // Timestamps that go back and forth; the median time past still advances.
        if (height <= 1200) return height % 3 == 0 ? -30 : 120;
        return 60;
    }

    void Add(const CBlockHeader& header)
    {
        hashes.push_back(header.GetHash());
        auto entry{std::make_unique<CBlockIndex>(header)};
        entry->phashBlock = &hashes.back();
        if (!index.empty()) {
            entry->pprev = index.back().get();
            entry->nHeight = entry->pprev->nHeight + 1;
            entry->nChainWork = entry->pprev->nChainWork + GetBlockProof(*entry);
            entry->BuildSkip();
        } else {
            entry->nChainWork = GetBlockProof(*entry);
        }
        index.push_back(std::move(entry));
    }

    arith_uint256 Target(int height) const
    {
        arith_uint256 target;
        target.SetCompact(index.at(height)->nBits);
        return target;
    }

    //! The headers above the given height.
    std::vector<CBlockHeader> HeadersFrom(int start_height) const
    {
        return {headers.begin() + start_height, headers.end()};
    }

    HeadersSyncState CreateState(int start_height) const
    {
        return {/*id=*/0,
                params,
                HeadersSyncParams{.commitment_period = 50, .redownload_buffer_size = 100},
                *index.at(start_height),
                /*minimum_required_work=*/index.back()->nChainWork};
    }
};

//! Give the headers to the sync state in messages of MESSAGE_SIZE. Returns the last result.
HeadersSyncState::ProcessingResult Feed(HeadersSyncState& hss, std::span<const CBlockHeader> headers, std::vector<CBlockHeader>& accepted)
{
    HeadersSyncState::ProcessingResult result;
    while (!headers.empty()) {
        const size_t count{std::min(MESSAGE_SIZE, headers.size())};
        // Every message but the last is full.
        result = hss.ProcessNextHeaders(headers.first(count), /*full_headers_message=*/count == MESSAGE_SIZE);
        accepted.insert(accepted.end(), result.pow_validated_headers.begin(), result.pow_validated_headers.end());
        if (!result.success || !result.request_more) break;
        headers = headers.subspan(count);
    }
    return result;
}

//! A copy of the header with a target that differs in the last place.
CBlockHeader WithOtherTarget(CBlockHeader header, int change)
{
    header.nBits = static_cast<uint32_t>(int64_t{header.nBits} + change);
    return header;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(headers_sync_difficulty_tests, BasicTestingSetup)

// The chain has the features the tests below rely on.
BOOST_AUTO_TEST_CASE(test_chain_properties)
{
    const TestChain chain{Params().GetConsensus()};
    const int interval{static_cast<int>(chain.params.DifficultyAdjustmentInterval())};
    BOOST_CHECK_EQUAL(interval, 240);

    // Old algorithm: the target changes at the adjustment interval, and only there.
    for (int height{1}; height <= SWITCH_HEIGHT + 1; ++height) {
        if (height % interval != 0) {
            BOOST_CHECK_EQUAL(chain.index[height]->nBits, chain.index[height - 1]->nBits);
        }
    }
    // 239 blocks in 717 seconds where 14400 are expected: the limit of 16 applies.
    BOOST_CHECK_EQUAL(chain.index[240]->nBits, arith_uint256{chain.Target(239) / 16}.GetCompact());
    // From block 239 to block 479: 3 + 239 * 10 seconds. No limit applies.
    BOOST_CHECK_EQUAL(chain.index[480]->nBits, arith_uint256{chain.Target(479) * 2393 / 14400}.GetCompact());

    // New algorithm: the target changes from block to block.
    int changes{0};
    for (int height{SWITCH_HEIGHT + 2}; height <= CHAIN_LENGTH; ++height) {
        changes += chain.index[height]->nBits != chain.index[height - 1]->nBits;
    }
    BOOST_CHECK_GT(changes, 400);

    // A valid step that is outside (100 - nPowMaxAdjustUp)^2 percent of the
    // previous target. A check of the step against the previous target alone,
    // with that bound, refuses this chain.
    bool large_step{false};
    for (int height{SWITCH_HEIGHT + 2}; height <= CHAIN_LENGTH; ++height) {
        if (chain.Target(height) * 10000 < chain.Target(height - 1) * (84 * 84)) large_step = true;
    }
    BOOST_CHECK(large_step);
}

// A valid chain passes both downloads, from the genesis block and from blocks
// in the middle of the chain, where the algorithms read the block index below
// the starting point.
BOOST_AUTO_TEST_CASE(valid_chain)
{
    const TestChain chain{Params().GetConsensus()};

    for (const int start_height : {0, 1, 235, 239, 240, 479, SWITCH_HEIGHT - 1, SWITCH_HEIGHT, SWITCH_HEIGHT + 1, SWITCH_HEIGHT + 20, 905, 917, 918, 1100}) {
        BOOST_TEST_CONTEXT("start_height=" << start_height) {
            const auto headers{chain.HeadersFrom(start_height)};
            HeadersSyncState hss{chain.CreateState(start_height)};
            std::vector<CBlockHeader> accepted;

            auto result{Feed(hss, headers, accepted)};
            BOOST_CHECK(result.success);
            BOOST_REQUIRE(hss.GetState() == State::REDOWNLOAD);
            BOOST_CHECK(accepted.empty());

            result = Feed(hss, headers, accepted);
            BOOST_CHECK(result.success);
            BOOST_CHECK(hss.GetState() == State::FINAL);
            BOOST_REQUIRE_EQUAL(accepted.size(), headers.size());
            for (size_t i{0}; i < headers.size(); ++i) {
                BOOST_REQUIRE(accepted[i].GetHash() == headers[i].GetHash());
            }
        }
    }
}

// A header whose target differs in the last place ends the sync, at any
// height, in the first download.
BOOST_AUTO_TEST_CASE(wrong_difficulty_presync)
{
    const TestChain chain{Params().GetConsensus()};

    for (const int height : {1, 2, 100, 239, 240, 241, 480, SWITCH_HEIGHT, SWITCH_HEIGHT + 1, SWITCH_HEIGHT + 2, SWITCH_HEIGHT + 18, 900, 918, 919, 1150, CHAIN_LENGTH}) {
        for (const int change : {-1, +1}) {
            BOOST_TEST_CONTEXT("height=" << height << " change=" << change) {
                HeadersSyncState hss{chain.CreateState(/*start_height=*/0)};
                std::vector<CBlockHeader> accepted;

                // The headers below it are fine.
                if (height > 1) {
                    const auto result{hss.ProcessNextHeaders(std::span{chain.headers}.first(height - 1), /*full_headers_message=*/true)};
                    BOOST_CHECK(result.success);
                    BOOST_CHECK(result.request_more);
                    BOOST_REQUIRE(hss.GetState() == State::PRESYNC);
                }

                const CBlockHeader bad{WithOtherTarget(chain.headers[height - 1], change)};
                ASSERT_DEBUG_LOG(strprintf("invalid difficulty transition at height=%i (presync phase)", height));
                const auto result{hss.ProcessNextHeaders({{bad}}, /*full_headers_message=*/true)};
                BOOST_CHECK(!result.success);
                BOOST_CHECK(!result.request_more);
                BOOST_CHECK(result.pow_validated_headers.empty());
                BOOST_CHECK(hss.GetState() == State::FINAL);
            }
        }
    }
}

// The same in the second download, after a first download of the valid chain.
BOOST_AUTO_TEST_CASE(wrong_difficulty_redownload)
{
    const TestChain chain{Params().GetConsensus()};

    for (const int height : {1, 240, SWITCH_HEIGHT + 1, 919, CHAIN_LENGTH}) {
        BOOST_TEST_CONTEXT("height=" << height) {
            HeadersSyncState hss{chain.CreateState(/*start_height=*/0)};
            std::vector<CBlockHeader> accepted;
            BOOST_CHECK(Feed(hss, chain.headers, accepted).success);
            BOOST_REQUIRE(hss.GetState() == State::REDOWNLOAD);

            if (height > 1) {
                const auto result{hss.ProcessNextHeaders(std::span{chain.headers}.first(height - 1), /*full_headers_message=*/true)};
                BOOST_CHECK(result.success);
                BOOST_REQUIRE(hss.GetState() == State::REDOWNLOAD);
            }

            const CBlockHeader bad{WithOtherTarget(chain.headers[height - 1], +1)};
            ASSERT_DEBUG_LOG(strprintf("invalid difficulty transition at height=%i (redownload phase)", height));
            const auto result{hss.ProcessNextHeaders({{bad}}, /*full_headers_message=*/true)};
            BOOST_CHECK(!result.success);
            BOOST_CHECK(hss.GetState() == State::FINAL);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
