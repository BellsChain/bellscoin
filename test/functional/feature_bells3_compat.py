#!/usr/bin/env python3
# Copyright (c) 2026 The Bells developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Run this build and a Bells 3.x node on one regtest network.

Node 0 and node 2 are this build, node 1 is Bells 3.x. The nodes are connected
in a line, so node 2 gets everything through the 3.x node.

The test needs the directory of a Bells 3.x build with bellsd and bells-cli:

    feature_bells3_compat.py --bells3-bindir=/path/to/bells-3/bin

or the environment variable BELLS3_BINDIR. Without it the test is skipped.
"""

import os

from test_framework.blocktools import (
    COINBASE_MATURITY,
    create_block,
    create_coinbase,
    get_block_subsidy,
)
from test_framework.messages import (
    CHAIN_ID,
    COIN,
    VERSION_AUXPOW,
    VERSION_CHAIN_START,
    create_auxpow,
    uint256_from_compact,
)
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import (
    Binaries,
    assert_equal,
    assert_greater_than,
)
from test_framework.wallet import MiniWallet

# What TestNode needs to know to leave out options that 3.x does not have.
BELLS3_BASE_VERSION = 280000


class Bells3CompatTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--bells3-bindir", dest="bells3_bindir", default=os.getenv("BELLS3_BINDIR"),
                            help="Directory with bellsd and bells-cli of Bells 3.x (default: $BELLS3_BINDIR)")

    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        # A reorg below must not be refused as too deep for a peer's fork point check
        self.extra_args = [[], [], []]

    def skip_test_if_missing_module(self):
        if not self.options.bells3_bindir:
            raise SkipTest("no Bells 3.x binaries given (--bells3-bindir or BELLS3_BINDIR)")

    def setup_nodes(self):
        self.extra_init = [{}, {"binaries": Binaries(self.binary_paths, self.options.bells3_bindir)}, {}]
        self.add_nodes(self.num_nodes, self.extra_args, versions=[None, BELLS3_BASE_VERSION, None])
        self.start_nodes()

    def assert_same_chain(self):
        """All nodes are at the same block and agree on what the chain and the coin set are."""
        self.sync_blocks()
        new, old = self.nodes[0], self.nodes[1]
        tip = new.getbestblockhash()
        header_new, header_old = new.getblockheader(tip), old.getblockheader(tip)
        for field in ("hash", "height", "version", "merkleroot", "time", "mediantime", "nonce", "bits", "difficulty", "chainwork", "previousblockhash"):
            assert_equal(header_new[field], header_old[field])
        # The block as serialized, with its auxpow if it has one
        assert_equal(new.getblock(tip, 0), old.getblock(tip, 0))
        set_new, set_old = new.gettxoutsetinfo(), old.gettxoutsetinfo()
        for field in ("height", "bestblock", "txouts", "hash_serialized_3", "total_amount"):
            assert_equal(set_new[field], set_old[field])
        assert_equal(self.nodes[2].getbestblockhash(), tip)
        return header_new["height"]

    def coinbase_value(self, node, height):
        block = node.getblock(node.getblockhash(height), 2)
        return sum(out["value"] for out in block["tx"][0]["vout"])

    def mine_auxpow_block_on_bells3(self):
        """Have the 3.x node build a block and give it a proof of work from another chain."""
        old = self.nodes[1]
        work = old.createauxblock(old.get_deterministic_priv_key().address)
        assert_equal(work["chainid"], CHAIN_ID)
        auxpow = create_auxpow(work["hash"], uint256_from_compact(int(work["bits"], 16)))
        assert_equal(old.submitauxblock(work["hash"], auxpow.serialize().hex()), True)
        assert_equal(old.getbestblockhash(), work["hash"])
        return work["hash"]

    def run_test(self):
        new, old, new_behind_old = self.nodes
        wallet = MiniWallet(new)

        self.log.info("Versions")
        self.log.info(f"  node 0 and 2: {new.getnetworkinfo()['subversion']}")
        self.log.info(f"  node 1: {old.getnetworkinfo()['subversion']}")
        # 10000 * major + 100 * minor + build
        assert_greater_than(new.getnetworkinfo()["version"], 39999)
        assert_greater_than(40000, old.getnetworkinfo()["version"])
        assert_greater_than(old.getnetworkinfo()["version"], 29999)
        assert_equal(new.getblockhash(0), old.getblockhash(0))
        assert_equal(new.getblock(new.getblockhash(0), 0), old.getblock(old.getblockhash(0), 0))

        self.log.info("Blocks mined by this build, through the heights where the subsidy is drawn")
        self.generate(wallet, 130)
        assert_equal(self.assert_same_chain(), 130)

        self.log.info("Blocks mined by 3.x, across the adjustment interval")
        self.generate(old, 130)
        assert_equal(self.assert_same_chain(), 260)

        self.log.info("Both pay the subsidy of the height")
        for height in list(range(95, 135)) + list(range(225, 261)):
            subsidy = get_block_subsidy(height)
            assert_equal(self.coinbase_value(old, height), subsidy)
            assert_equal(self.coinbase_value(new, height), subsidy)
        # Several different amounts were drawn
        assert_greater_than(len({get_block_subsidy(h) for h in range(101, 261)}), 3)

        self.log.info("Both offer the same block to miners")
        template_new = new.getblocktemplate({"rules": ["segwit"]})
        template_old = old.getblocktemplate({"rules": ["segwit"]})
        for field in ("version", "previousblockhash", "height", "bits", "target", "coinbasevalue", "mintime", "sigoplimit", "sizelimit", "weightlimit", "transactions"):
            assert_equal(template_new[field], template_old[field])
        assert_equal(template_new["version"] & (0x1f * VERSION_CHAIN_START), CHAIN_ID * VERSION_CHAIN_START)
        assert_equal(template_new["coinbasevalue"], get_block_subsidy(261) * COIN)

        self.log.info("Both let a coinbase be spent after the same number of blocks")
        coinbase_block = self.generate(wallet, 1)[0]
        coinbase_txid = new.getblock(coinbase_block)["tx"][0]
        self.generate(old, COINBASE_MATURITY - 2)
        spend = wallet.create_self_transfer(utxo_to_spend=wallet.get_utxo(txid=coinbase_txid))
        for node in (new, old):
            result = node.testmempoolaccept([spend["hex"]])[0]
            assert_equal(result["allowed"], False)
            assert_equal(result["reject-reason"], "bad-txns-premature-spend-of-coinbase")
        self.generate(old, 1)
        for node in (new, old):
            assert_equal(node.testmempoolaccept([spend["hex"]])[0]["allowed"], True)

        self.log.info("A transaction sent to this build reaches the other one through 3.x, and 3.x mines it")
        new.sendrawtransaction(spend["hex"])
        self.sync_mempools()
        assert_equal(new_behind_old.getrawmempool(), [spend["txid"]])
        block = self.generate(old, 1)[0]
        assert spend["txid"] in new_behind_old.getblock(block)["tx"]
        self.assert_same_chain()

        self.log.info("Reorg to a longer chain mined by 3.x, then to a longer one mined by this build")
        self.disconnect_nodes(0, 1)
        short = self.generate(new, 3, sync_fun=self.no_op)
        long = self.generate(old, 5, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        self.assert_same_chain()
        assert_equal(new.getbestblockhash(), long[-1])
        assert_equal(old.getblockheader(short[-1])["confirmations"], -1)

        self.disconnect_nodes(0, 1)
        short = self.generate(old, 2, sync_fun=self.no_op)
        long = self.generate(new, 4, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        self.assert_same_chain()
        assert_equal(old.getbestblockhash(), long[-1])
        assert_equal(new_behind_old.getbestblockhash(), long[-1])

        self.log.info("A merge-mined block made by 3.x")
        auxpow_block = self.mine_auxpow_block_on_bells3()
        height = self.assert_same_chain()
        for node in (new, new_behind_old):
            header = node.getblockheader(auxpow_block)
            assert_equal(header["height"], height)
            assert header["version"] & VERSION_AUXPOW
            assert_equal(header["version"] & (0x1f * VERSION_CHAIN_START), CHAIN_ID * VERSION_CHAIN_START)
        # The header as peers get it carries the auxpow
        assert_greater_than(len(new.getblockheader(auxpow_block, False)), 160)
        assert_equal(new.getblockheader(auxpow_block, False), old.getblockheader(auxpow_block, False))

        self.log.info("Blocks on top of it by this build, then more merge-mined blocks")
        self.generate(new, 2)
        self.assert_same_chain()
        for _ in range(5):
            self.mine_auxpow_block_on_bells3()
        self.assert_same_chain()

        self.log.info("A merge-mined block that 3.x gets from this build")
        tip = new.getbestblockhash()
        height = new.getblockcount() + 1
        block = create_block(int(tip, 16), create_coinbase(height), ntime=new.getblockheader(tip)["time"] + 1, use_auxpow=True)
        block.solve()
        assert_equal(new.submitblock(block.serialize().hex()), None)
        assert_equal(new.getbestblockhash(), block.hash_hex)
        assert_equal(self.assert_same_chain(), height)
        assert old.getblockheader(block.hash_hex)["version"] & VERSION_AUXPOW

        self.log.info("This build reads the chain back from its block files")
        tip = new.getbestblockhash()
        self.restart_node(0, extra_args=["-reindex"])
        self.wait_until(lambda: new.getbestblockhash() == tip)
        self.connect_nodes(0, 1)

        self.log.info("A new node of this build downloads the chain from 3.x, with the merge-mined blocks")
        self.stop_node(2)
        self.nodes[2].chain_path.joinpath("blocks").rename(self.nodes[2].chain_path / "blocks.old")
        self.nodes[2].chain_path.joinpath("chainstate").rename(self.nodes[2].chain_path / "chainstate.old")
        self.start_node(2)
        assert_equal(new_behind_old.getblockcount(), 0)
        self.connect_nodes(1, 2)
        self.assert_same_chain()

        self.log.info("3.x downloads the chain from this build")
        self.stop_node(1)
        old.chain_path.joinpath("blocks").rename(old.chain_path / "blocks.old")
        old.chain_path.joinpath("chainstate").rename(old.chain_path / "chainstate.old")
        self.start_node(1)
        assert_equal(old.getblockcount(), 0)
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        self.assert_same_chain()

        self.log.info("Both still build on the same chain")
        self.generate(old, 1)
        self.generate(new, 1)
        self.assert_same_chain()


if __name__ == '__main__':
    Bells3CompatTest(__file__).main()
