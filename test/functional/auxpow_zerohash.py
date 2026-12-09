#!/usr/bin/env python3
# Copyright (c) 2019 Daniel Kraft
# Copyright (c) 2026 The Bells developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that blocks whose auxpow has a zero hashBlock field are accepted and
are served with their auxpow by RPC and P2P.

The field is not used. The node writes it as zero, and so does the test
framework.
"""

from io import BytesIO

from test_framework.blocktools import (
    create_block,
    create_coinbase,
)
from test_framework.messages import (
    CBlock,
    CInv,
    MSG_BLOCK,
    msg_getdata,
)
from test_framework.p2p import (
    P2PDataStore,
    P2PInterface,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class P2PBlockGetter(P2PInterface):
    """Requests blocks from the node to see how they are sent."""

    def on_block(self, message):
        self.block = message.block

    def get_block(self, blk_hash):
        self.block = None
        inv = CInv(t=MSG_BLOCK, h=int(blk_hash, 16))
        self.send_without_ping(msg_getdata(inv=[inv]))
        self.wait_until(lambda: self.block is not None)
        return self.block


class AuxpowZeroHashTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-whitelist=127.0.0.1"]]

    def run_test(self):
        node = self.nodes[0]
        p2p_store = node.add_p2p_connection(P2PDataStore())
        p2p_getter = node.add_p2p_connection(P2PBlockGetter())

        self.log.info("Adding a block with auxpow...")
        blk, blk_hash = self.create_block()
        blk_hex = blk.serialize().hex()
        # The hashBlock field follows the coinbase transaction of the auxpow
        coinbase = blk.auxpow.coinbase_tx.serialize()
        offset = 80 + len(coinbase)
        assert_equal(blk.serialize()[80:offset], coinbase)
        assert_equal(blk.serialize()[offset:offset + 32], bytes(32))
        assert_equal(node.submitblock(blk_hex), None)
        assert_equal(node.getbestblockhash(), blk_hash)

        self.log.info("Retrieving block through RPC...")
        got_hex = node.getblock(blk_hash, 0)
        assert_equal(got_hex, blk_hex)
        got_blk = CBlock()
        got_blk.deserialize(BytesIO(bytes.fromhex(got_hex)))
        assert got_blk.auxpow is not None

        self.log.info("Retrieving block through P2P...")
        got_blk = p2p_getter.get_block(blk_hash)
        assert got_blk.auxpow is not None
        assert_equal(got_blk.hash_hex, blk_hash)
        assert_equal(got_blk.auxpow.serialize(), blk.auxpow.serialize())

        self.log.info("Submitting another auxpow block through RPC...")
        blk, blk_hash = self.create_block()
        assert_equal(node.submitblock(blk.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), blk_hash)

        self.log.info("Submitting auxpow block through P2P...")
        blk, blk_hash = self.create_block()
        p2p_store.send_blocks_and_test([blk], node, success=True)
        assert_equal(node.getbestblockhash(), blk_hash)

    def create_block(self):
        """Create and mine a new block with auxpow."""
        best_hash = self.nodes[0].getbestblockhash()
        best_block = self.nodes[0].getblock(best_hash)
        block = create_block(int(best_hash, 16), create_coinbase(best_block["height"] + 1), ntime=best_block["time"] + 1, use_auxpow=True)
        block.solve()
        assert block.auxpow is not None
        return block, block.hash_hex


if __name__ == '__main__':
    AuxpowZeroHashTest(__file__).main()
