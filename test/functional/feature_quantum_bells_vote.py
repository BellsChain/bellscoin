#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The vote for "quantum_bells" in a network with Bells 3.x nodes.

This build votes on bit 3. Bells 3.1 has a deployment of its own on bit 2 (the
opcodes without the post-quantum rules, named "opcat"), and Bells 3.0 has
neither. The test walks one chain through the vote, the lock-in and the
activation, as mainnet will see them, and checks at every step that all nodes
are on the same block:

- node 0, this build with the deployment on a schedule, makes the blocks, with
  the two mining interfaces a pool uses (a plain template and createauxblock);
- node 1, Bells 3.1 with its deployment on the same schedule: it must not take
  the votes for its own, and it must never activate;
- node 2, Bells 3.0.0.

    --bells31-bindir=DIR  the directory of the Bells 3.1 bellsd (or $BELLS31_BINDIR)
    --bells30-bindir=DIR  the directory of the Bells 3.0.0 bellsd (or $BELLS30_BINDIR)

Without a directory the node is this build with the deployment turned off. It
then stands for a node that does not know the deployment at all.

After the activation node 0 refuses a block that breaks a rule of the opcodes
and one that breaks a post-quantum rule. The 3.x nodes take both, as nodes
from before a soft fork do, and come back when the chain of node 0 has more
work.
"""

import os

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import (
    CHAIN_ID,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    VERSION_AUXPOW,
    VERSION_CHAIN_START,
    create_auxpow,
)
from test_framework.script import CScript, OP_2, OP_CHECKTEMPLATEVERIFY, OP_DROP, OP_RETURN, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import Binaries, assert_equal

PERIOD = 144
THRESHOLD = 108
MIN_HEIGHT = 3 * PERIOD
NEVER = 9223372036854775807
SCHEDULE = f"-vbparams=quantum_bells:0:{NEVER}:{MIN_HEIGHT}"
# The deployment of Bells 3.1, with the same times and the same minimum height
SCHEDULE_31 = f"-vbparams=opcat:0:{NEVER}:{MIN_HEIGHT}"
OFF = f"-vbparams=quantum_bells:-2:{NEVER}"
TOP_BITS = 0x20000000
VOTE_BIT = 1 << 3
BIT_OF_3_1 = 1 << 2
OPCODE_FLAGS = {"OP_CAT", "DEFAULT_CHECK_TEMPLATE_VERIFY_HASH", "INTERNALKEY", "CHECKSIGFROMSTACK"}
# What TestNode needs to know to leave out options that 3.x does not have.
BELLS3_BASE_VERSION = 280000
TEMPLATE_MISMATCH = "block-script-verify-flag-failed (Script failed an OP_CHECKTEMPLATEVERIFY operation)"
EMPTY_WITNESS = "block-script-verify-flag-failed (Witness program was passed an empty witness)"


class QuantumBellsVoteTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--bells31-bindir", dest="bells31_bindir", default=os.getenv("BELLS31_BINDIR"),
                            help="Directory with the bellsd of Bells 3.1 for node 1 (default: $BELLS31_BINDIR)")
        parser.add_argument("--bells30-bindir", dest="bells30_bindir", default=os.getenv("BELLS30_BINDIR"),
                            help="Directory with the bellsd of Bells 3.0.0 for node 2 (default: $BELLS30_BINDIR)")

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.bind_to_localhost_only = False
        # Start with the wallet if there is one, but do not create wallets
        self.uses_wallet = None
        isolated = ["-listen=0", "-connect=0", "-dnsseed=0", "-fixedseeds=0", "-discover=0"]
        # Without the test deployment of regtest, so that the versions are those of mainnet
        self.extra_args = [isolated + [SCHEDULE, f"-vbparams=testdummy:-2:{NEVER}"],
                           isolated + [SCHEDULE_31 if self.options.bells31_bindir else OFF],
                           isolated + ([] if self.options.bells30_bindir else [OFF])]

    def setup_network(self):
        self.extra_init = [{} for _ in range(self.num_nodes)]
        versions = [None] * self.num_nodes
        for index, directory in ((1, self.options.bells31_bindir), (2, self.options.bells30_bindir)):
            if directory:
                self.extra_init[index] = {"binaries": Binaries(self.binary_paths, directory)}
                versions[index] = BELLS3_BASE_VERSION
        self.add_nodes(self.num_nodes, self.extra_args, versions=versions)
        self.start_nodes()

    def hand_on(self, block_hashes):
        """Give blocks of node 0 to the other nodes; all nodes are then on the last one."""
        for block_hash in block_hashes:
            raw = self.nodes[0].getblock(block_hash, 0)
            for node in self.nodes[1:]:
                # (3.0.0 answers submitblock by another hash than the block's; the tips are what counts)
                node.submitblock(raw)
        self.same_tip()

    def same_tip(self):
        tips = [node.getbestblockhash() for node in self.nodes]
        assert_equal(tips, [tips[0]] * self.num_nodes)
        return tips[0]

    def versions(self, block_hashes):
        return [self.nodes[0].getblockheader(block_hash)["version"] for block_hash in block_hashes]

    def mine(self, count):
        """Blocks from the plain template of node 0."""
        hashes = self.generatetoaddress(self.nodes[0], count, self.address, sync_fun=self.no_op)
        self.hand_on(hashes)
        return hashes

    def mine_merged(self, count):
        """Blocks from createauxblock of node 0, as a merged mining pool makes them."""
        node = self.nodes[0]
        hashes = []
        for _ in range(count):
            work = node.createauxblock(self.address)
            target = int.from_bytes(bytes.fromhex(work["_target"]), "little")
            assert_equal(node.submitauxblock(work["hash"], create_auxpow(work["hash"], target).serialize().hex()), True)
            assert_equal(node.getbestblockhash(), work["hash"])
            hashes.append(work["hash"])
        self.hand_on(hashes)
        return hashes

    def block(self, version, *, txs=(), outputs=(), label=b""):
        """A block of the test on the tip of node 0."""
        node = self.nodes[0]
        tip = node.getbestblockhash()
        coinbase = create_coinbase(node.getblockcount() + 1, extra_output_script=CScript([OP_RETURN, label]))
        coinbase.vout.extend(CTxOut(0, script) for script in outputs)
        block = create_block(int(tip, 16), coinbase, ntime=node.getblockheader(tip)["time"] + 1, version=version,
                             txlist=list(txs), use_auxpow=bool(version & VERSION_AUXPOW))
        block.solve()
        assert_equal(block.nVersion, version)
        return block

    def to_all(self, block):
        raw = block.serialize().hex()
        return [node.submitblock(raw) for node in self.nodes]

    def deployment(self, index=0):
        node = self.nodes[index]
        info = node.getdeploymentinfo()
        name = "quantum_bells" if node.version is None else "opcat"
        return info["deployments"][name]["bip9"], set(info["script_flags"])

    def expect(self, status, status_next, *, votes=None):
        bip9, flags = self.deployment()
        assert_equal((bip9["status"], bip9["status_next"]), (status, status_next))
        if votes is not None:
            assert_equal((bip9["statistics"]["count"], bip9["statistics"]["elapsed"]), (votes, PERIOD))
        active = status == "active"
        assert_equal(flags & (OPCODE_FLAGS | {"QUANTUM"}), OPCODE_FLAGS | {"QUANTUM"} if active else set())
        assert_equal(bip9.get("bit", 3), 3)

    def expect_3_1(self, status, status_next, *, votes=None):
        """The deployment of the opcodes in the Bells 3.1 node, which nothing here votes for but the test."""
        if not self.options.bells31_bindir:
            return
        bip9, flags = self.deployment(1)
        assert_equal((bip9["status"], bip9["status_next"]), (status, status_next))
        assert_equal(bip9.get("bit", 2), 2)
        if votes is not None:
            assert_equal((bip9["statistics"]["count"], bip9["statistics"]["elapsed"]), (votes, PERIOD))
        assert_equal(flags & OPCODE_FLAGS, set())

    def run_test(self):
        node = self.nodes[0]
        self.address = node.get_deterministic_priv_key().address
        if self.options.bells31_bindir:
            assert_equal(self.nodes[1].getnetworkinfo()["version"] // 100, 301)
        if self.options.bells30_bindir:
            assert_equal(self.nodes[2].getnetworkinfo()["version"], 30000)
        for peer in self.nodes:
            assert_equal(peer.getpeerinfo(), [])
        merged = TOP_BITS | VERSION_AUXPOW | CHAIN_ID * VERSION_CHAIN_START
        assert_equal(merged, 0x20100100)  # the version of the blocks of mainnet today
        # A block of this build that is not merge-mined has the chain ID too
        plain = TOP_BITS | CHAIN_ID * VERSION_CHAIN_START

        self.log.info("Before the start: no block of this build votes")
        # Two outputs for later: one that an opcode rule protects once it is in force, one that a
        # post-quantum rule protects. Before that anyone can spend either.
        ctv_script = CScript([bytes(32), OP_CHECKTEMPLATEVERIFY, OP_DROP, OP_TRUE])
        pq_script = CScript([OP_2, bytes(range(32))])
        funding = self.block(TOP_BITS, outputs=[ctv_script, pq_script], label=b"funding")
        self.to_all(funding)
        self.same_tip()
        made = self.mine(100) + self.mine_merged(PERIOD - 2 - 100)
        assert_equal(node.getblockcount(), PERIOD - 1)
        assert_equal(set(self.versions(made)), {plain, merged})
        self.expect("defined", "started")
        self.expect_3_1("defined", "started")

        self.log.info("The vote: blocks of this build have bit 3 and not bit 2, with and without merged mining")
        made = self.mine(70) + self.mine_merged(THRESHOLD - 70 - 1)
        assert_equal(set(self.versions(made)), {plain | VOTE_BIT, merged | VOTE_BIT})
        template = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(template["version"], plain | VOTE_BIT)
        assert_equal(template["vbavailable"], {"quantum_bells": 3})
        assert "quantum_bells" not in template["rules"]
        # Blocks of others: a miner with Bells 3.1 votes on bit 2, an old miner does not vote, and a
        # version without the marker of version bits is no vote whatever its bits are
        others = [TOP_BITS | BIT_OF_3_1] * 10 + [merged | BIT_OF_3_1] * 10 + [TOP_BITS, merged, 0x00100100, 0x00100108]
        others += [TOP_BITS] * (PERIOD - (THRESHOLD - 1) - len(others) - 1)
        for version in others:
            assert_equal(self.to_all(self.block(version))[0], None)
            self.same_tip()
        # One block is left in the period, and one vote is missing
        assert_equal(node.getblockcount() % PERIOD, PERIOD - 2)
        self.log.info("One vote less than the threshold is not enough")
        undecided = node.getbestblockhash()
        last = self.block(TOP_BITS)
        assert_equal(self.to_all(last)[0], None)
        self.same_tip()
        self.expect("started", "started", votes=THRESHOLD - 1)
        self.expect_3_1("started", "started", votes=20)
        # The same place with a vote in the last block: the other branch, with more work by one more block
        for peer in self.nodes:
            peer.invalidateblock(last.hash_hex)
            assert_equal(peer.getbestblockhash(), undecided)
        self.mine_merged(1)
        self.expect("started", "locked_in", votes=THRESHOLD)
        self.expect_3_1("started", "started", votes=20)

        self.log.info("Locked in: the blocks keep the bit, and nothing changes in the rules yet")
        made = self.mine(100) + self.mine_merged(PERIOD - 100)
        assert_equal(set(self.versions(made)), {plain | VOTE_BIT, merged | VOTE_BIT})
        assert_equal(node.getblockcount(), MIN_HEIGHT - 1)
        self.expect("locked_in", "active")
        # For Bells 3.1 a whole period went by without a vote for its deployment
        self.expect_3_1("started", "started", votes=0)

        self.log.info("Active: the rules are in force in this build and in no 3.x node, and the bit is free again")
        made = self.mine(1) + self.mine_merged(1)
        assert_equal(self.versions(made), [plain, merged])
        self.expect("active", "active")
        self.expect_3_1("started", "started")
        template = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(template["version"], plain)
        assert "quantum_bells" in template["rules"]
        assert_equal(template["vbavailable"], {})

        funding_txid = funding.vtx[0].txid_hex
        cases = ((2, "an opcode rule", TEMPLATE_MISMATCH), (3, "a post-quantum rule", EMPTY_WITNESS))
        for vout, what, reason in cases:
            self.log.info("A block that breaks %s: refused here, taken by the 3.x nodes until this chain has more work", what)
            good_tip = self.same_tip()
            spend = CTransaction()
            spend.vin = [CTxIn(COutPoint(funding.vtx[0].txid_int, vout))]
            spend.vout = [CTxOut(0, CScript([OP_TRUE]))]
            bad = self.block(merged, txs=[spend], label=b"bad")
            assert_equal(self.to_all(bad)[0], reason)
            assert_equal(node.getbestblockhash(), good_tip)
            for old in self.nodes[1:]:
                assert_equal(old.getbestblockhash(), bad.hash_hex)
                assert_equal(old.gettxout(funding_txid, vout, False), None)
            # Two blocks of this build on its own tip: more work than the other branch
            hashes = self.generatetoaddress(node, 2, self.address, sync_fun=self.no_op)
            self.hand_on(hashes)
            for peer in self.nodes:
                assert peer.gettxout(funding_txid, vout, False) is not None
            assert_equal(node.submitblock(bad.serialize().hex()), "duplicate-invalid")

        self.log.info("After a restart every node is where it was")
        tip = self.same_tip()
        for index in range(self.num_nodes):
            self.restart_node(index)
        assert_equal(self.same_tip(), tip)
        self.expect("active", "active")
        self.expect_3_1("started", "started")
        self.mine_merged(1)


if __name__ == "__main__":
    QuantumBellsVoteTest(__file__).main()
