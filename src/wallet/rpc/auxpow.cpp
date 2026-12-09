// Copyright (c) 2013-2026 The Bells developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <interfaces/chain.h>
#include <rpc/protocol.h>
#include <rpc/request.h>
#include <rpc/util.h>
#include <script/script.h>
#include <sync.h>
#include <uint256.h>
#include <util/check.h>
#include <wallet/rpc/util.h>
#include <wallet/wallet.h>
#include <wallet/walletutil.h>

#include <univalue.h>

#include <string>

namespace wallet {
/**
 * The script that the blocks of getauxblock pay to: the one in use, or one
 * for a new address of the wallet if a block with the last one was accepted.
 */
static CScript GetAuxMiningScript(CWallet& wallet)
{
    LOCK(wallet.cs_wallet);
    if (wallet.m_aux_mining_script) return wallet.m_aux_mining_script->script;

    ReserveDestination reserved{&wallet, wallet.m_default_address_type};
    const auto destination{reserved.GetReservedDestination(/*internal=*/false)};
    if (!destination) {
        throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first");
    }
    reserved.KeepDestination();

    wallet.m_aux_mining_script.emplace();
    wallet.m_aux_mining_script->script = GetScriptForDestination(*destination);
    return wallet.m_aux_mining_script->script;
}

RPCMethod getauxblock()
{
    return RPCMethod{
        "getauxblock",
        "Creates or submits a merge-mined block.\n"
        "\nWithout arguments, creates a new block that pays to an address of this wallet and returns\n"
        "information required to merge-mine it. With arguments, submits a solved\n"
        "auxpow for a previously returned block.\n",
        {
            {"hash", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Hash of the block to submit"},
            {"auxpow", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Serialised auxpow found"},
        },
        {
            RPCResult{"without arguments",
                RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::STR_HEX, "hash", "hash of the created block"},
                    {RPCResult::Type::NUM, "chainid", "chain ID for this block"},
                    {RPCResult::Type::STR_HEX, "previousblockhash", "hash of the previous block"},
                    {RPCResult::Type::NUM, "coinbasevalue", "value of the block's coinbase"},
                    {RPCResult::Type::STR, "bits", "compressed target of the block"},
                    {RPCResult::Type::NUM, "height", "height of the block"},
                    {RPCResult::Type::STR_HEX, "_target", "target in reversed byte order, deprecated"},
                },
            },
            RPCResult{"with arguments",
                RPCResult::Type::BOOL, "", "whether the submitted block was correct"
            },
        },
        RPCExamples{
            HelpExampleCli("getauxblock", "")
            + HelpExampleCli("getauxblock", "\"hash\" \"serialised auxpow\"")
            + HelpExampleRpc("getauxblock", "")
            + HelpExampleRpc("getauxblock", "\"hash\", \"serialised auxpow\"")
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    if (pwallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: Private keys are disabled for this wallet");
    }
    if (request.params[0].isNull() != request.params[1].isNull()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "getauxblock takes either no arguments, or the hash and the auxpow");
    }

    // The wallet lock is not held during the calls to the node.
    if (request.params[0].isNull()) {
        const CScript script{GetAuxMiningScript(*pwallet)};
        UniValue result{pwallet->chain().createAuxBlock(script)};
        LOCK(pwallet->cs_wallet);
        if (pwallet->m_aux_mining_script && pwallet->m_aux_mining_script->script == script) {
            auto& mining_script{*pwallet->m_aux_mining_script};
            // Blocks for an earlier tip can no longer be submitted.
            const uint256 tip{*CHECK_NONFATAL(uint256::FromHex(result["previousblockhash"].get_str()))};
            if (mining_script.tip != tip) {
                mining_script.block_hashes.clear();
                mining_script.tip = tip;
            }
            mining_script.block_hashes.insert(*CHECK_NONFATAL(uint256::FromHex(result["hash"].get_str())));
        }
        return result;
    }

    const std::string& hash{request.params[0].get_str()};
    const bool accepted{pwallet->chain().submitAuxBlock(hash, request.params[1].get_str())};
    if (accepted) {
        // The address has received a payment; the next block gets a new one.
        // The node reads the hash as a number, in any letter case, so the
        // comparison here is of numbers too.
        const uint256 block_hash{*CHECK_NONFATAL(uint256::FromHex(hash))};
        LOCK(pwallet->cs_wallet);
        if (pwallet->m_aux_mining_script && pwallet->m_aux_mining_script->block_hashes.contains(block_hash)) {
            pwallet->m_aux_mining_script.reset();
        }
    }
    return accepted;
},
    };
}
} // namespace wallet
