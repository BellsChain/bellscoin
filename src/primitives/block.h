// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_BLOCK_H
#define BITCOIN_PRIMITIVES_BLOCK_H

#include <auxpow.h>
#include <primitives/pureheader.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <uint256.h>
#include <util/time.h>

#include <cassert>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

/** Nodes collect new transactions into a block, hash them into a hash tree,
 * and scan through nonce values to make the block's hash satisfy proof-of-work
 * requirements.  When they solve the proof-of-work, they broadcast the block
 * to everyone and the block is added to the block chain.  The first transaction
 * in the block is a special one that creates a new coin owned by the creator
 * of the block.
 */
class CBlockHeader : public CPureBlockHeader
{
private:
    //! Whether a stream carries the parameters that say how to serialize transactions.
    template <typename Stream>
    static constexpr bool HAS_TX_PARAMS{requires(const Stream& s) { s.template GetParams<TransactionSerParams>(); }};

public:
    //! The auxpow, if this is a merge-mined block. Present exactly when the auxpow flag is set in the version.
    std::shared_ptr<CAuxPow> auxpow;

    CBlockHeader()
    {
        SetNull();
    }

    // The 80 header bytes, followed by the auxpow if the version has the
    // auxpow flag. The auxpow holds a transaction. It is serialized as the
    // stream says (as for the transactions of a block), and with its witness
    // if the stream does not say, as when only headers are serialized.
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << AsBase<CPureBlockHeader>(*this);
        if (IsAuxpow()) {
            assert(auxpow != nullptr);
            if constexpr (HAS_TX_PARAMS<Stream>) {
                s << *auxpow;
            } else {
                s << TX_WITH_WITNESS(*auxpow);
            }
        }
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> AsBase<CPureBlockHeader>(*this);
        if (IsAuxpow()) {
            auxpow = std::make_shared<CAuxPow>();
            if constexpr (HAS_TX_PARAMS<Stream>) {
                s >> *auxpow;
            } else {
                s >> TX_WITH_WITNESS(*auxpow);
            }
        } else {
            auxpow.reset();
        }
    }

    void SetNull()
    {
        CPureBlockHeader::SetNull();
        auxpow.reset();
    }

    /** Set the block's auxpow (or unset it). This takes care of updating the version accordingly. */
    void SetAuxpow(std::unique_ptr<CAuxPow> apow);
};


class CBlock : public CBlockHeader
{
public:
    // network and disk
    std::vector<CTransactionRef> vtx;

    // Memory-only flags for caching expensive checks
    mutable bool fChecked;                            // CheckBlock()
    mutable bool m_checked_witness_commitment{false}; // CheckWitnessCommitment()
    mutable bool m_checked_merkle_root{false};        // CheckMerkleRoot()

    CBlock()
    {
        SetNull();
    }

    CBlock(const CBlockHeader &header)
    {
        SetNull();
        *(static_cast<CBlockHeader*>(this)) = header;
    }

    SERIALIZE_METHODS(CBlock, obj)
    {
        READWRITE(AsBase<CBlockHeader>(obj), obj.vtx);
    }

    void SetNull()
    {
        CBlockHeader::SetNull();
        vtx.clear();
        fChecked = false;
        m_checked_witness_commitment = false;
        m_checked_merkle_root = false;
    }

    std::string ToString() const;
};

/** Describes a place in the block chain to another node such that if the
 * other node doesn't have the same branch, it can find a recent common trunk.
 * The further back it is, the further before the fork it may be.
 */
struct CBlockLocator
{
    /** Historically CBlockLocator's version field has been written to network
     * streams as the negotiated protocol version and to disk streams as the
     * client version, but the value has never been used.
     *
     * Hard-code to the highest protocol version ever written to a network stream.
     * SerParams can be used if the field requires any meaning in the future,
     **/
    static constexpr int DUMMY_VERSION = 70016;

    std::vector<uint256> vHave;

    CBlockLocator() = default;

    explicit CBlockLocator(std::vector<uint256>&& have) : vHave(std::move(have)) {}

    SERIALIZE_METHODS(CBlockLocator, obj)
    {
        int nVersion = DUMMY_VERSION;
        READWRITE(nVersion);
        READWRITE(obj.vHave);
    }

    void SetNull()
    {
        vHave.clear();
    }

    bool IsNull() const
    {
        return vHave.empty();
    }
};

#endif // BITCOIN_PRIMITIVES_BLOCK_H
