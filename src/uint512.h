// Copyright (c) 2024-present The Tidecoin developers
// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_UINT512_H
#define BITCOIN_UINT512_H

#include <uint256.h>

#include <optional>
#include <span>
#include <string_view>

/** 512-bit opaque blob.
 * @note Like uint256, this is an opaque blob of bits and has no integer operations.
 */
class uint512 : public base_blob<512> {
public:
    static std::optional<uint512> FromHex(std::string_view str) { return detail::FromHex<uint512>(str); }
    constexpr uint512() = default;
    consteval explicit uint512(std::string_view hex_str) : base_blob<512>(hex_str) {}
    constexpr explicit uint512(std::span<const unsigned char> vch) : base_blob<512>(vch) {}
};

#endif // BITCOIN_UINT512_H
