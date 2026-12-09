// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POW_H
#define BITCOIN_POW_H

#include <arith_uint256.h>
#include <consensus/params.h>

#include <cstdint>
#include <optional>

class CBlockHeader;
class CBlockIndex;
class uint256;

/**
 * Convert nBits value to target.
 *
 * @param[in] nBits     compact representation of the target
 * @param[in] pow_limit PoW limit (consensus parameter)
 *
 * @return              the proof-of-work target or nullopt if the nBits value
 *                      is invalid (due to overflow or exceeding pow_limit)
 */
std::optional<arith_uint256> DeriveTarget(unsigned int nBits, uint256 pow_limit);

/**
 * The nBits the block after pindexLast must have: by the old algorithm up to
 * and including the block at height nNewPowDiffHeight + 1, by the new one
 * after it.
 */
unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params&);

/**
 * The old Bells difficulty algorithm: the target changes once per
 * DifficultyAdjustmentInterval(), by the ratio of the time the interval took
 * to nPowTargetTimespan.
 */
unsigned int GetNextWorkRequiredOld(const CBlockIndex* pindexLast, const CBlockHeader* pblock, const Consensus::Params&);
unsigned int CalculateNextWorkRequiredOld(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params&);

/**
 * The new Bells difficulty algorithm: the target changes every block. It is
 * the average target of the last nPowAveragingWindow blocks, scaled by a
 * damped ratio of the time those blocks took (between median times past) to
 * AveragingWindowTimespan().
 */
unsigned int GetNextWorkRequiredNew(const CBlockIndex* pindexLast, const CBlockHeader* pblock, const Consensus::Params&);
unsigned int CalculateNextWorkRequiredNew(arith_uint256 bnAvg, int64_t nLastBlockTime, int64_t nFirstBlockTime, const Consensus::Params&);

/** Check whether a hash satisfies the proof-of-work requirement specified by nBits */
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params&);
/**
 * Check the proof of work of a block header: the chain ID in its version, that
 * it has an auxpow exactly when its version says so, and then either its own
 * scrypt hash, or the auxpow and the scrypt hash of the parent block.
 * Does not depend on the block's height.
 */
bool CheckProofOfWork(const CBlockHeader& block, const Consensus::Params&);

/** The outcome of the proof of work check of a block header. */
enum class ProofOfWorkResult {
    VALID,
    //! The 80 bytes of the header decide it: no auxpow makes this header valid.
    INVALID_HEADER,
    //! The auxpow that came with the header is refused, or one is missing or
    //! not expected. The block hash does not cover the auxpow, so the same
    //! header can be valid with another one.
    INVALID_AUXPOW,
};
/** CheckProofOfWork for a header, with the part that failed. */
ProofOfWorkResult CheckHeaderProofOfWork(const CBlockHeader& block, const Consensus::Params&);
bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params&);

#endif // BITCOIN_POW_H
