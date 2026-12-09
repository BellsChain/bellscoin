#!/usr/bin/env python3
# Copyright (c) 2019 Daniel Kraft
# Copyright (c) 2026 The Bells developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test a valid block that arrives with an invalid auxpow.

The block must not be accepted, but its hash must not be marked as invalid
either: the hash does not cover the auxpow. The same block with a valid
auxpow must be accepted afterwards.
"""

import copy

from test_framework.blocktools import (
    create_block,
    create_coinbase,
)
from test_framework.messages import (
    CTxInWitness,
    create_auxpow,
    uint256_from_compact,
)
from test_framework.p2p import P2PDataStore
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class AuxpowInvalidPoWTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-whitelist=127.0.0.1"]]

    def run_test(self):
        node = self.nodes[0]
        node.add_p2p_connection(P2PDataStore())

        self.log.info("Sending block with invalid auxpow over P2P...")
        tip = node.getbestblockhash()
        blk, blk_hash = self.create_block()
        blk = self.add_auxpow(blk, blk_hash, False)
        node.p2ps[0].send_blocks_and_test([blk], node, force_send=True, success=False, reject_reason="high-hash")
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("Sending the same block with valid auxpow...")
        blk = self.add_auxpow(blk, blk_hash, True)
        node.p2ps[0].send_blocks_and_test([blk], node, success=True)
        assert_equal(node.getbestblockhash(), blk_hash)

        self.log.info("Submitting block with invalid auxpow...")
        tip = node.getbestblockhash()
        blk, blk_hash = self.create_block()
        blk = self.add_auxpow(blk, blk_hash, False)
        assert_equal(node.submitblock(blk.serialize().hex()), "high-hash")
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("Submitting block with valid auxpow...")
        blk = self.add_auxpow(blk, blk_hash, True)
        assert_equal(node.submitblock(blk.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), blk_hash)

        self.log.info("Submitting a valid auxpow block with standard parent witness...")
        blk, blk_hash = self.create_block()
        blk = self.add_auxpow(blk, blk_hash, True)
        witnessed = self.add_parent_witness(blk, 32)
        assert_equal(node.submitblock(witnessed.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), blk_hash)

        self.log.info("Sending an overweight mutation over P2P...")
        tip = node.getbestblockhash()
        blk, blk_hash = self.create_block()
        blk = self.add_auxpow(blk, blk_hash, True)
        mutated = self.add_parent_witness(blk, 3_999_000)
        node.p2ps[0].send_blocks_and_test([mutated], node, force_send=True, success=False, reject_reason="bad-blk-weight")
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("Sending the compact form after the P2P mutation...")
        node.p2ps[0].send_blocks_and_test([blk], node, success=True)
        assert_equal(node.getbestblockhash(), blk_hash)

        self.log.info("Submitting an overweight mutation of a valid auxpow block...")
        tip = node.getbestblockhash()
        blk, blk_hash = self.create_block()
        blk = self.add_auxpow(blk, blk_hash, True)
        mutated = self.add_parent_witness(blk, 3_999_000)
        assert_equal(node.submitblock(mutated.serialize().hex()), "bad-blk-weight")
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("Restarting before submitting the compact form...")
        self.restart_node(0)
        node = self.nodes[0]
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("Submitting the compact form after the mutation and restart...")
        assert_equal(node.submitblock(blk.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), blk_hash)

    def create_block(self):
        """A new block that is valid for the current tip. Its version says
        that it is merge-mined, but the auxpow is not yet filled in."""
        best_hash = self.nodes[0].getbestblockhash()
        best_block = self.nodes[0].getblock(best_hash)
        block = create_block(int(best_hash, 16), create_coinbase(best_block["height"] + 1), ntime=best_block["time"] + 1, use_auxpow=True)
        assert block.is_auxpow()
        return block, block.hash_hex

    def add_auxpow(self, block, blk_hash, ok):
        """Fill in the auxpow of the block, valid (ok) or with insufficient work."""
        block.auxpow = create_auxpow(blk_hash, uint256_from_compact(block.nBits), valid=ok)
        assert_equal(block.has_valid_pow(), ok)
        return block

    def add_parent_witness(self, block, size):
        """Add a witness that nothing commits to to the coinbase of the block of the other chain."""
        witnessed = copy.deepcopy(block)
        witnessed.auxpow.coinbase_tx.wit.vtxinwit = [CTxInWitness()]
        witnessed.auxpow.coinbase_tx.wit.vtxinwit[0].scriptWitness.stack = [b'\x00' * size]
        assert_equal(witnessed.hash_hex, block.hash_hex)
        assert_equal(witnessed.auxpow.coinbase_tx.txid_hex, block.auxpow.coinbase_tx.txid_hex)
        assert len(witnessed.serialize()) > len(block.serialize()) + size
        return witnessed


if __name__ == '__main__':
    AuxpowInvalidPoWTest(__file__).main()
