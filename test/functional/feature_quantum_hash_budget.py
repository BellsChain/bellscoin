#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The hashing budget of a PQ input in the mempool and in a block."""

from test_framework.blocktools import (
    COINBASE_MATURITY,
    MAX_STANDARD_TX_WEIGHT,
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.messages import (
    MAX_BLOCK_WEIGHT,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    sha256,
)
from test_framework.script import (
    CScript,
    OP_0,
    OP_1,
    OP_2,
    OP_2DROP,
    OP_3DUP,
    OP_CAT,
    OP_DROP,
    OP_DUP,
    OP_SHA256,
    OP_SHA512,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

HASH_ERROR = "PQ script exceeded its hashing budget"
VALUE = 20_000
INPUTS = 1089
LARGE_ITEM = [OP_1, OP_SHA512] + [OP_DUP, OP_CAT] * 7


def spend(funding, count, stack):
    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(funding.txid_int, i)) for i in range(count)]
    fee = 150_000 if count > 1 else 1000
    tx.vout = [CTxOut(VALUE * count - fee, CScript([OP_0, bytes(20)]))]
    for _ in tx.vin:
        witness = CTxInWitness()
        witness.scriptWitness.stack = list(stack)
        tx.wit.vtxinwit.append(witness)
    assert tx.get_weight() <= MAX_STANDARD_TX_WEIGHT
    return tx


class QuantumHashBudgetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-acceptnonstdtxn=0", "-par=1"]]

    def fund(self, script, count):
        tx = self.wallet.create_self_transfer_multi(fee_per_output=0)["tx"]
        change = tx.vout[0]
        change.nValue -= VALUE * count + 120_000
        assert change.nValue > 0
        tx.vout = [CTxOut(VALUE, CScript([OP_2, sha256(script)])) for _ in range(count)] + [change]
        self.node.sendrawtransaction(tx.serialize().hex(), 0)
        self.generate(self.node, 1)
        return tx

    def refused(self, txs):
        result = self.node.testmempoolaccept([txs[0].serialize().hex()])[0]
        assert_equal(result["allowed"], False)
        assert_equal(result["reject-reason"], f"mempool-script-verify-flag-failed ({HASH_ERROR})")
        assert "input 0 of " in result["reject-details"], result

        tip = self.node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(self.node.getblockcount() + 1),
                             ntime=self.node.getblockheader(tip)["time"] + 1, txlist=txs)
        add_witness_commitment(block)
        assert block.get_weight() <= MAX_BLOCK_WEIGHT
        block.solve()
        assert_equal(self.node.submitblock(block.serialize().hex()), f"block-script-verify-flag-failed ({HASH_ERROR})")
        assert_equal(self.node.getbestblockhash(), tip)

    def run_test(self):
        self.node = self.nodes[0]
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, COINBASE_MATURITY + 20)

        self.log.info("Move one byte from the padding to the last hash, keeping the witness size fixed")
        # The first four hashes use 65 + 3 * 8256 = 24,833. The last has 67 left.
        script = CScript(LARGE_ITEM + [OP_DUP, OP_DUP] + [OP_SHA256, OP_DROP] * 3 + [OP_DROP, OP_SHA256])
        funding = self.fund(script, 1)

        def at_limit(size):
            # One byte for the item count and one for each of the three lengths.
            padding = 249 - 4 - len(script) - size
            tx = spend(funding, 1, [bytes(size), bytes(padding), bytes(script)])
            assert_equal(len(tx.wit.vtxinwit[0].serialize()), 249)
            return tx

        self.refused([at_limit(4)])
        good = at_limit(3)
        txid = self.node.sendrawtransaction(good.serialize().hex())
        assert txid in self.node.getrawmempool()
        block = self.generate(self.node, 1)[0]
        assert txid in self.node.getblock(block)["tx"]

        self.log.info("Reject the first input of a 1,089-input transaction and a block of ten such transactions")
        attack = CScript(LARGE_ITEM + [OP_DUP, OP_DUP] + ([OP_3DUP] + [OP_SHA512, OP_DROP] * 3) * 26 + [OP_2DROP])
        assert_equal(len(attack), 201)
        self.refused([spend(self.fund(attack, INPUTS), INPUTS, [bytes(attack)]) for _ in range(10)])


if __name__ == "__main__":
    QuantumHashBudgetTest(__file__).main()
