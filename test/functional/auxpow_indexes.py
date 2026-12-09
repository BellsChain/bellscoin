#!/usr/bin/env python3
# Copyright (c) 2026 The Bells developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the optional indexes with merge-mined blocks.

In a block file the header of a merge-mined block is followed by its auxpow,
so the transactions of such a block do not start at a fixed offset. The
indexes that store positions of transactions must find them all the same:
when a block is indexed as it arrives, when the index is built later, and
after a restart.
"""

from test_framework.messages import create_auxpow
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet

INDEXES = ["-txindex", "-txospenderindex", "-coinstatsindex", "-blockfilterindex"]
INDEX_NAMES = ["txindex", "txospenderindex", "coinstatsindex", "basic block filter index"]


class AuxpowIndexesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        # Node 0 indexes blocks as they arrive, node 1 has no index at first,
        # node 2 downloads the chain later
        self.extra_args = [INDEXES, [], INDEXES]

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def mine_auxpow_block(self, node):
        work = node.createauxblock(self.wallet.get_address())
        target = int.from_bytes(bytes.fromhex(work["_target"]), "little")
        assert_equal(node.submitauxblock(work["hash"], create_auxpow(work["hash"], target).serialize().hex()), True)
        assert_equal(node.getbestblockhash(), work["hash"])
        return work["hash"]

    def wait_for_indexes(self, node):
        height = node.getblockcount()
        self.wait_until(lambda: all(node.getindexinfo().get(name, {}).get("synced") and node.getindexinfo()[name]["best_block_height"] == height for name in INDEX_NAMES))

    def check_indexes(self, node):
        self.wait_for_indexes(node)
        for block_hash, txs in self.blocks.items():
            header = node.getblockheader(block_hash, False)
            merge_mined = len(header) > 160
            block = node.getblock(block_hash, 2)
            assert_equal("auxpow" in block, merge_mined)
            assert_equal([tx["txid"] for tx in block["tx"][1:]], [tx["txid"] for tx in txs])
            # Every transaction of the block through the transaction index
            for tx in block["tx"]:
                found = node.getrawtransaction(tx["txid"], True)
                assert_equal(found["hex"], tx["hex"])
                assert_equal(found["blockhash"], block_hash)
            # The spender of every input through the spender index
            for tx in txs:
                for tx_in in tx["tx"].vin:
                    prevout = {"txid": f"{tx_in.prevout.hash:064x}", "vout": tx_in.prevout.n}
                    assert_equal(node.gettxspendingprevout([prevout], return_spending_tx=True),
                                 [{**prevout, "spendingtxid": tx["txid"], "blockhash": block_hash, "spendingtx": tx["hex"]}])
            # The block filter covers the outputs of the block
            assert_greater_than(len(node.getblockfilter(block_hash)["filter"]), 2)
            # Coin statistics of the block from the index and from the coin set
            height = block["height"]
            assert_equal(node.gettxoutsetinfo("muhash", height)["block_info"]["new_outputs_ex_coinbase"] > 0, len(txs) > 0)
        indexed = node.gettxoutsetinfo("muhash", None, True)
        scanned = node.gettxoutsetinfo("muhash", None, False)
        for field in ("height", "bestblock", "txouts", "muhash", "total_amount"):
            assert_equal(indexed[field], scanned[field])

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, 60, sync_fun=lambda: self.sync_blocks(self.nodes[:2]))

        self.log.info("Blocks with transactions: merge-mined and not, in turn")
        self.blocks = {}
        for i in range(6):
            txs = [self.wallet.send_self_transfer(from_node=node) for _ in range(1 + i)]
            # One transaction that spends an output of this same block
            txs.append(self.wallet.send_self_transfer(from_node=node, utxo_to_spend=txs[-1]["new_utxo"]))
            if i % 2 == 0:
                block_hash = self.mine_auxpow_block(node)
            else:
                block_hash = self.generate(node, 1, sync_fun=self.no_op)[0]
            assert_equal(node.getrawmempool(), [])
            mined = node.getblock(block_hash)["tx"][1:]
            self.blocks[block_hash] = sorted(txs, key=lambda tx: mined.index(tx["txid"]))
        # A merge-mined block with the coinbase only
        self.blocks[self.mine_auxpow_block(node)] = []
        self.sync_blocks(self.nodes[:2])
        merge_mined = [h for h in self.blocks if len(node.getblockheader(h, False)) > 160]
        assert_equal(len(merge_mined), 4)

        self.log.info("Indexes that followed the blocks as they arrived")
        self.check_indexes(node)

        self.log.info("The same after a restart")
        self.restart_node(0)
        self.check_indexes(node)

        self.log.info("Indexes built later for blocks that were already there")
        assert_raises_rpc_error(-5, "No such mempool transaction. Use -txindex", self.nodes[1].getrawtransaction, self.blocks[merge_mined[0]][0]["txid"])
        self.restart_node(1, extra_args=INDEXES)
        self.check_indexes(self.nodes[1])

        self.log.info("Indexes of a node that downloads the chain")
        self.connect_nodes(1, 2)
        self.sync_blocks(self.nodes[1:])
        self.check_indexes(self.nodes[2])

        self.log.info("A reorg away from merge-mined blocks and back")
        tip = node.getbestblockhash()
        first = next(iter(self.blocks))
        node.invalidateblock(first)
        assert_equal(node.getblockcount(), 60)
        node.reconsiderblock(first)
        assert_equal(node.getbestblockhash(), tip)
        self.check_indexes(node)


if __name__ == '__main__':
    AuxpowIndexesTest(__file__).main()
