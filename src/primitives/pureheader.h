// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Copyright (c) 2026 The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_PUREHEADER_H
#define BITCOIN_PRIMITIVES_PUREHEADER_H

#include <serialize.h>
#include <uint256.h>
#include <util/time.h>

#include <cstdint>

/**
 * The 80 bytes of a block header, without auxpow data.
 *
 * A block header (CBlockHeader) can carry an auxpow, and an auxpow contains
 * the header of the parent chain's block. That parent header has no auxpow
 * of its own, so it is a pure header. Keeping the two classes apart avoids a
 * cyclic dependency between them.
 *
 * The version field holds more than a version number:
 *
 *     bit 8         auxpow flag: the header is followed by an auxpow
 *     bits 16-20    chain ID for merged mining (16 for Bells)
 *     bits 28-30    left to the base version, as BIP9 uses bit 29
 *
 * The functions below are consensus code. They reproduce the behavior of
 * Bells 3.x exactly, including where it is not what the names suggest; see
 * the notes on GetBaseVersion() and GetChainId().
 */
class CPureBlockHeader
{
public:
    /** The Bells chain ID. Equal to Consensus::Params::nAuxpowChainId on every network. */
    static constexpr int32_t CHAINID{16};

private:
    /** Version flag: the header is followed by an auxpow. */
    static constexpr int32_t VERSION_AUXPOW{1 << 8};
    /** Position of the chain ID in the version. */
    static constexpr uint8_t VERSION_START_BIT{16};
    /** Base versions, without the bits of VERSIONAUXPOW_TOP_MASK, are below this value. */
    static constexpr int32_t VERSION_CHAIN_START{1 << VERSION_START_BIT};
    /** Bits of the base version that may be set above the chain ID. */
    static constexpr int32_t VERSIONAUXPOW_TOP_MASK{(1 << 28) + (1 << 29) + (1 << 30)};
    /** The bits GetChainId() reads. */
    static constexpr int32_t MASK_AUXPOW_CHAINID_SHIFTED{0x001f << VERSION_START_BIT};
    /** The Bells chain ID at its position in the version. */
    static constexpr int32_t VERSION_AUXPOW_CHAINID_SHIFTED{CHAINID << VERSION_START_BIT};

public:
    // header
    int32_t nVersion;
    uint256 hashPrevBlock;
    uint256 hashMerkleRoot;
    uint32_t nTime;
    uint32_t nBits;
    uint32_t nNonce;

    CPureBlockHeader()
    {
        SetNull();
    }

    SERIALIZE_METHODS(CPureBlockHeader, obj) { READWRITE(obj.nVersion, obj.hashPrevBlock, obj.hashMerkleRoot, obj.nTime, obj.nBits, obj.nNonce); }

    void SetNull()
    {
        nVersion = 0;
        hashPrevBlock.SetNull();
        hashMerkleRoot.SetNull();
        nTime = 0;
        nBits = 0;
        nNonce = 0;
    }

    bool IsNull() const
    {
        return (nBits == 0);
    }

    /** The block hash: double SHA256 of the 80 header bytes. It identifies the block. */
    uint256 GetHash() const;

    /** The proof-of-work hash: scrypt of the 80 header bytes. It is compared with the target. */
    uint256 GetPoWHash() const;

    NodeSeconds Time() const
    {
        return NodeSeconds{std::chrono::seconds{nTime}};
    }

    int64_t GetBlockTime() const
    {
        return (int64_t)nTime;
    }

    /**
     * The version without the auxpow flag and without the Bells chain ID.
     *
     * Clears bit 8 and bit 20 (the Bells chain ID, 16 << 16). It does not
     * clear the other chain ID bits (16-19).
     */
    int32_t GetBaseVersion() const
    {
        return GetBaseVersion(nVersion);
    }
    static int32_t GetBaseVersion(int32_t ver)
    {
        return (ver & ~VERSION_AUXPOW) & ~VERSION_AUXPOW_CHAINID_SHIFTED;
    }

    /**
     * Set the version from a base version and a chain ID. Only for a header
     * without the auxpow flag, to initialise a block.
     */
    void SetBaseVersion(int32_t nBaseVersion, int32_t nChainId);

    /**
     * The chain ID in the version.
     *
     * Returns 0 for every version without the auxpow flag, whatever the
     * chain ID bits hold.
     */
    int32_t GetChainId() const
    {
        return GetChainId(nVersion);
    }
    static int32_t GetChainId(int32_t ver)
    {
        if ((ver & VERSION_AUXPOW) > 0) {
            return (ver & MASK_AUXPOW_CHAINID_SHIFTED) >> VERSION_START_BIT;
        }
        return 0;
    }

    /** Whether SetBaseVersion() accepts this base version. */
    static bool IsValidBaseVersion(int32_t nBaseVersion)
    {
        return (nBaseVersion & ~VERSIONAUXPOW_TOP_MASK) < VERSION_CHAIN_START;
    }

    /** Replace everything above bit 15 with the chain ID. Only for tests. */
    void SetChainId(int32_t chainId)
    {
        nVersion %= VERSION_CHAIN_START;
        nVersion |= chainId * VERSION_CHAIN_START;
    }

    /** Whether the auxpow flag is set in the version. */
    bool IsAuxpow() const
    {
        return nVersion & VERSION_AUXPOW;
    }

    /** Set or clear the auxpow flag. */
    void SetAuxpowVersion(bool auxpow)
    {
        if (auxpow) {
            nVersion |= VERSION_AUXPOW;
        } else {
            nVersion &= ~VERSION_AUXPOW;
        }
    }

    /** Whether this is a "legacy" block, from before chain IDs: version 1 exactly. */
    bool IsLegacy() const
    {
        return nVersion == 1;
    }
};

#endif // BITCOIN_PRIMITIVES_PUREHEADER_H
