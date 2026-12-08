// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Copyright (c) 2026 The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <primitives/pureheader.h>

#include <crypto/scrypt.h>
#include <hash.h>
#include <span.h>
#include <streams.h>

#include <array>
#include <cassert>
#include <cstddef>

uint256 CPureBlockHeader::GetHash() const
{
    return (HashWriter{} << *this).GetHash();
}

uint256 CPureBlockHeader::GetPoWHash() const
{
    // Hash the serialized header, so that the result does not depend on the
    // layout of the object or on the byte order of the machine.
    std::array<std::byte, 80> header;
    SpanWriter{header} << *this;
    uint256 hash;
    scrypt_1024_1_1_256(reinterpret_cast<const char*>(header.data()), reinterpret_cast<char*>(hash.begin()));
    return hash;
}

void CPureBlockHeader::SetBaseVersion(int32_t nBaseVersion, int32_t nChainId)
{
    const int32_t without_top_mask{nBaseVersion & ~VERSIONAUXPOW_TOP_MASK};
    assert(without_top_mask >= 0 && without_top_mask < VERSION_CHAIN_START);
    assert(!IsAuxpow());
    nVersion = nBaseVersion | (nChainId << VERSION_START_BIT);
}
