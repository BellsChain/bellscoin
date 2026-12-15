// Copyright (c) 2026-present The Bells Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/quantum.h>

#include <chainparams.h>
#include <key_io.h>
#include <pq/pqhd_params.h>
#include <script/descriptor.h>
#include <script/signingprovider.h>
#include <tinyformat.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/time.h>

#include <array>

namespace wallet {
namespace {
constexpr std::array<uint8_t, 5> QUANTUM_SCHEMES{
    pq::kSchemePrefixFalcon512,
    pq::kSchemePrefixFalcon1024,
    pq::kSchemePrefixMLDSA44,
    pq::kSchemePrefixMLDSA65,
    pq::kSchemePrefixMLDSA87,
};

/** Lower case, without '-', '_' and ' '. */
std::string Normalized(std::string_view text)
{
    std::string out;
    out.reserve(text.size());
    for (const char ch : text) {
        if (ch == '-' || ch == '_' || ch == ' ') continue;
        out.push_back(ToLower(ch));
    }
    return out;
}
} // namespace

void QuantumRestoreInfo::AppendWarnings(std::vector<bilingual_str>& warnings) const
{
    if (!has_quantum) return;
    if (encrypted) {
        if (height) {
            warnings.push_back(strprintf(_("This wallet has post-quantum addresses and is encrypted. Payments to post-quantum addresses given out after this backup may be missing until the wallet is unlocked and the blockchain is scanned again: unlock the wallet, then run \"rescanblockchain %d\"."), *height));
        } else {
            warnings.push_back(_("This wallet has post-quantum addresses and is encrypted. Payments to post-quantum addresses given out after this backup may be missing until the wallet is unlocked and the blockchain is scanned again: unlock the wallet, then run \"rescanblockchain\"; without a height it scans the whole blockchain."));
        }
        if (pruned) warnings.push_back(_("This node has pruned the blocks needed for that scan; use a node that still has them."));
    }
    warnings.push_back(_("Payments to post-quantum addresses given out after this backup with a signature scheme that is not the selected one may be missing. To find them, note the selected schemes, select that scheme (\"setquantumscheme\"), refill its key pool (\"keypoolrefill\"), select the noted schemes again and scan the blockchain again."));
}

bilingual_str QuantumNotActiveError()
{
    return _("Error: Post-quantum addresses are not given before the deployment quantum_bells is active on the block chain. Until then anyone could spend the coins sent to them");
}

bilingual_str QuantumPaymentNotActiveError()
{
    return _("Error: The wallet does not pay to post-quantum addresses before the deployment quantum_bells is active on the block chain. Until then anyone could spend the coins sent to them");
}

bool IsQuantumDestination(const CTxDestination& dest)
{
    return std::holds_alternative<WitnessV2ScriptHash>(dest);
}

std::string QuantumSchemeName(uint8_t scheme_prefix)
{
    const pq::SchemeInfo* info{pq::SchemeFromPrefix(scheme_prefix)};
    if (!info) return "unknown";
    return ToLower(info->name);
}

std::string FormatAllQuantumSchemes()
{
    return util::Join(QUANTUM_SCHEMES, ", ", [](const uint8_t prefix) { return "\"" + QuantumSchemeName(prefix) + "\""; });
}

std::optional<uint8_t> ParseQuantumScheme(std::string_view text)
{
    const std::string wanted{Normalized(text)};
    if (wanted.empty()) return std::nullopt;
    for (const uint8_t prefix : QUANTUM_SCHEMES) {
        if (wanted == Normalized(QuantumSchemeName(prefix))) return prefix;
    }
    // A number is read as it is written: "1-1" is not 11.
    if (const auto number{ToIntegral<uint8_t>(text)}; number && pq::SchemeFromPrefix(*number)) return *number;
    return std::nullopt;
}

WalletDescriptor GenerateQuantumWalletDescriptor(const uint256& seed_id, uint8_t scheme_prefix, OutputType type, bool internal, const CExtPubKey* master_key)
{
    Assert(IsQuantumOutputType(type));
    Assert(pq::SchemeFromPrefix(scheme_prefix));
    const uint32_t coin_type{Params().IsTestChain() ? pqhd::COIN_TYPE_TEST : pqhd::COIN_TYPE_MAIN};
    const int change{internal ? 1 : 0};

    std::string desc_str;
    if (type == OutputType::QUANTUM) {
        desc_str = strprintf("qsh(pk(pqhd(%s)/%uh/%uh/%uh/0h/%dh/*h))", seed_id.ToString(), pqhd::PURPOSE_QUANTUM, coin_type, scheme_prefix, change);
    } else {
        Assert(master_key);
        desc_str = strprintf("qsh(and(%s/%uh/%uh/0h/%d/*,pqhd(%s)/%uh/%uh/%uh/0h/%dh/*h))",
                             EncodeExtPubKey(*master_key), pqhd::PURPOSE_QUANTUM_HYBRID, coin_type, change,
                             seed_id.ToString(), pqhd::PURPOSE_QUANTUM_HYBRID, coin_type, scheme_prefix, change);
    }

    FlatSigningProvider keys;
    std::string error;
    std::vector<std::unique_ptr<Descriptor>> desc{Parse(desc_str, keys, error, /*require_checksum=*/false)};
    CHECK_NONFATAL(desc.size() == 1);
    return WalletDescriptor(std::move(desc.at(0)), GetTime(), /*range_start=*/0, /*range_end=*/0, /*next_index=*/0);
}

} // namespace wallet
