#!/usr/bin/env python3
# Copyright (c) 2026 The Bellscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Exercise activation reorgs and automatic old/new chain convergence.

Node 0 has the rules before the "quantum_bells" deployment, node 1 is this build with
the deployment on a schedule.

    --bells30-bindir=DIR  node 0 is the Bells 3.0.0 bellsd of that directory
                          (or $BELLS30_BINDIR); without it node 0 is this
                          build with the deployment turned off
    --bells31-bindir=DIR  adds node 2, the Bells 3.1 bellsd of that directory
                          (or $BELLS31_BINDIR) with the schedule of node 1; at
                          every step it has to be on the block node 1 is on

Blocks are delivered by RPC to isolated nodes; chain selection uses real work.
No invalidateblock, reconsiderblock, or preciousblock calls are used.
"""

import hashlib
import json
import os
from pathlib import Path

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.script import CScript, OP_CHECKTEMPLATEVERIFY, OP_DROP, OP_RETURN, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import Binaries, assert_equal


SCHEDULE = "-vbparams=quantum_bells:0:9223372036854775807:432"
# Bells 3.1 has the same deployment under its old name
SCHEDULE_31 = "-vbparams=opcat:0:9223372036854775807:432"
# A block that votes for the deployment: bit 3, where this build has it, and bit 2, where
# Bells 3.1 has its deployment of the opcodes. With both, the two activate at the same block.
VOTE = 0x2000000c


def deployment_name(node):
    """The name of the deployment in a 4.0 or a 3.1 node."""
    return "quantum_bells" if node.version is None else "opcat"
OPCODE_FLAGS = {"OP_CAT", "DEFAULT_CHECK_TEMPLATE_VERIFY_HASH", "INTERNALKEY", "CHECKSIGFROMSTACK"}
# What TestNode needs to know to leave out options that 3.x does not have.
BELLS3_BASE_VERSION = 280000
# What submitblock answers for a block that spends against a template hash it
# does not match: this build names the script error, Bells 3.1 does not.
TEMPLATE_MISMATCH = "block-script-verify-flag-failed (Script failed an OP_CHECKTEMPLATEVERIFY operation)"
TEMPLATE_MISMATCH_3_1 = "block-validation-failed"


class OpcodeReorgTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--bells30-bindir", dest="bells30_bindir", default=os.getenv("BELLS30_BINDIR"),
                            help="Directory with the bellsd of Bells 3.0.0 for node 0 (default: $BELLS30_BINDIR)")
        parser.add_argument("--bells31-bindir", dest="bells31_bindir", default=os.getenv("BELLS31_BINDIR"),
                            help="Directory with the bellsd of Bells 3.1 for a third node (default: $BELLS31_BINDIR)")
        parser.add_argument("--evidence-dir", type=Path, help="New directory for block bytes and JSON results, outside node datadirs")

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3 if self.options.bells31_bindir else 2
        self.bind_to_localhost_only = False
        # Start with the wallet if there is one, but do not create wallets
        self.uses_wallet = None
        isolated = ["-listen=0", "-connect=0", "-dnsseed=0", "-fixedseeds=0", "-discover=0"]
        reference_args = [] if self.options.bells30_bindir else ["-vbparams=quantum_bells:-2:9223372036854775807"]
        self.extra_args = [isolated + reference_args, isolated + [SCHEDULE]]
        if self.options.bells31_bindir:
            self.extra_args.append(isolated + [SCHEDULE_31])

    def setup_network(self):
        self.extra_init = [{} for _ in range(self.num_nodes)]
        versions = [None] * self.num_nodes
        if self.options.bells30_bindir:
            self.extra_init[0] = {"binaries": Binaries(self.binary_paths, self.options.bells30_bindir)}
            versions[0] = BELLS3_BASE_VERSION
        if self.options.bells31_bindir:
            self.extra_init[2] = {"binaries": Binaries(self.binary_paths, self.options.bells31_bindir)}
            versions[2] = BELLS3_BASE_VERSION
        self.add_nodes(self.num_nodes, self.extra_args, versions=versions)
        self.start_nodes()
        # The nodes with the deployment on the schedule, and all of them
        self.scheduled = list(range(1, self.num_nodes))
        self.everyone = tuple(range(self.num_nodes))

    def restart_scheduled(self):
        for index in self.scheduled:
            self.restart_node(index)

    def template_mismatch(self, responses):
        """Every node with the schedule refused the block for its template hash."""
        assert_equal(responses[1], TEMPLATE_MISMATCH)
        if self.options.bells31_bindir:
            assert_equal(responses[2], TEMPLATE_MISMATCH_3_1)

    def block(self, parent, label, *, signal=False, txs=(), funding=False, auxpow=False):
        header = self.headers[parent]
        coinbase = create_coinbase(header["height"] + 1, extra_output_script=CScript([OP_RETURN, label.encode()]))
        if funding:
            # This succeeds as NOP4 before activation, but its zero template
            # hash cannot match the spending transaction after activation.
            coinbase.vout.append(CTxOut(0, CScript([bytes(32), OP_CHECKTEMPLATEVERIFY, OP_DROP, OP_TRUE])))
        block = create_block(int(parent, 16), coinbase, ntime=header["time"] + 1,
                             version=0x00100100 if auxpow else (VOTE if signal else 0x20000000),
                             txlist=txs, use_auxpow=auxpow)
        block.solve()
        self.headers[block.hash_hex] = {"height": header["height"] + 1, "time": block.nTime}
        return block

    def submit(self, block, *, targets=None):
        if targets is None:
            targets = self.everyone
        raw = block.serialize()
        row = {"hash": block.hash_hex, "height": self.headers[block.hash_hex]["height"],
               "parent": f"{block.hashPrevBlock:064x}", "sha256": hashlib.sha256(raw).hexdigest(),
               "responses": {}, "tips": {}}
        self.results["blocks"].append(row)
        if self.options.evidence_dir:
            (self.options.evidence_dir / "blocks" / (block.hash_hex + ".bin")).write_bytes(raw)
        for index in targets:
            # 3.0.0 submitblock's state catcher uses the PoW hash instead of
            # the block hash. Assert actual chain tips separately below.
            row["responses"][index] = self.nodes[index].submitblock(raw.hex())
        row["tips"] = [node.getbestblockhash() for node in self.nodes]
        return row["responses"]

    def expect_tips(self, reference, dev):
        assert_equal(self.nodes[0].getbestblockhash(), reference)
        for index in self.scheduled:
            assert_equal(self.nodes[index].getbestblockhash(), dev)

    def state(self, label, tip, status, *, next_status=None):
        self.expect_tips(tip, tip)
        for index in self.scheduled:
            info = self.nodes[index].getdeploymentinfo()
            deployment = info["deployments"][deployment_name(self.nodes[index])]
            assert_equal(deployment["bip9"]["status"], status)
            if next_status is not None:
                assert_equal(deployment["bip9"]["status_next"], next_status)
            flags = set(info["script_flags"])
            assert_equal(flags & OPCODE_FLAGS, OPCODE_FLAGS if status == "active" else set())
        info = self.nodes[1].getdeploymentinfo()
        deployment = info["deployments"]["quantum_bells"]
        chains = [node.getblockchaininfo() for node in self.nodes]
        for chain in chains:
            assert_equal(chain["chainwork"], chains[0]["chainwork"])
        self.results["checkpoints"].append({"label": label, "tip": tip, "height": info["height"],
                                            "chainwork": chains[0]["chainwork"], "deployment": deployment,
                                            "script_flags": info["script_flags"]})
        self.log.info("%s: height %d, state %s, shared tip %s", label, info["height"], status, tip)

    def work(self, block_hash):
        return int(self.nodes[0].getblockheader(block_hash)["chainwork"], 16)

    def run_test(self):
        if self.options.evidence_dir:
            self.options.evidence_dir.mkdir(parents=True, exist_ok=False)
            (self.options.evidence_dir / "blocks").mkdir()
        self.results = {"passed": False, "reference_mode": "3.0.0" if self.options.bells30_bindir else "current-disabled",
                        "scheduled_3_1_node": bool(self.options.bells31_bindir), "schedule": SCHEDULE, "binaries": [], "blocks": [], "checkpoints": []}
        try:
            for node in self.nodes:
                binary = Path(node.args[0]).resolve()
                digest = hashlib.sha256()
                with binary.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1 << 20), b""):
                        digest.update(chunk)
                network = node.getnetworkinfo()
                self.results["binaries"].append({"path": str(binary), "sha256": digest.hexdigest(),
                                                "version": network["version"], "subversion": network["subversion"]})
                assert_equal(node.getpeerinfo(), [])
            if self.options.bells30_bindir:
                assert_equal(self.nodes[0].getnetworkinfo()["version"], 30000)
            if self.options.bells31_bindir:
                assert_equal(self.nodes[2].getnetworkinfo()["version"] // 100, 301)
            self.run_scenarios()
            self.results["passed"] = True
        finally:
            if self.options.evidence_dir:
                (self.options.evidence_dir / "result.json").write_text(json.dumps(self.results, indent=2, default=str) + "\n")

    def run_scenarios(self):
        reference, dev = self.nodes[0], self.nodes[1]
        genesis = dev.getblockhash(0)
        assert_equal(reference.getblockhash(0), genesis)
        self.headers = {genesis: dev.getblockheader(genesis)}
        funding = self.block(genesis, "funding", funding=True)
        self.submit(funding)
        self.expect_tips(funding.hash_hex, funding.hash_hex)
        outpoint = COutPoint(funding.vtx[0].txid_int, 2)
        funding_txid = funding.vtx[0].txid_hex
        spend = CTransaction()
        spend.vin = [CTxIn(outpoint)]
        spend.vout = [CTxOut(0, CScript([OP_TRUE]))]
        parent = funding.hash_hex
        for height in range(2, 144):
            block = self.block(parent, f"common-{height}")
            self.submit(block)
            self.expect_tips(block.hash_hex, block.hash_hex)
            parent = block.hash_hex
        fork = parent
        self.state("common fork", fork, "defined", next_status="started")

        self.log.info("Branch A signals, locks in and activates")
        for height in range(144, 436):
            block = self.block(parent, f"A-{height}", signal=height < 288)
            self.submit(block)
            self.expect_tips(block.hash_hex, block.hash_hex)
            parent = block.hash_hex
            if height == 287:
                self.state("A locks in next", parent, "started", next_status="locked_in")
            if height == 431:
                self.state("A activates next", parent, "locked_in", next_status="active")
        a_tip = parent
        self.state("A active", a_tip, "active")
        probe = self.block(a_tip, "active-probe", txs=[spend], auxpow=True)
        self.template_mismatch(self.submit(probe, targets=self.scheduled))
        self.expect_tips(a_tip, a_tip)

        self.log.info("A heavier non-signaling branch undoes activation and accepts the same CTV spend")
        parent = fork
        for height in range(144, 437):
            block = self.block(parent, f"B-{height}", txs=[spend] if height == 432 else [])
            self.submit(block)
            parent = block.hash_hex
            if height <= 435:
                self.expect_tips(a_tip, a_tip)
                assert self.work(parent) <= self.work(a_tip)
            else:
                assert self.work(parent) > self.work(a_tip)
        b_tip = parent
        self.state("B wins; activation undone", b_tip, "started")
        for node in self.nodes:
            assert_equal(node.gettxout(funding_txid, 2, False), None)
        self.restart_scheduled()
        self.state("B after dev restart", b_tip, "started")

        self.log.info("Extending A past B restores activation and undoes B's CTV spend")
        parent = a_tip
        for height in (436, 437):
            block = self.block(parent, f"A-{height}")
            self.submit(block)
            parent = block.hash_hex
            if height == 436:
                assert_equal(self.work(parent), self.work(b_tip))
                self.expect_tips(b_tip, b_tip)
            else:
                assert self.work(parent) > self.work(b_tip)
        a_tip = parent
        self.state("A wins again; activation restored", a_tip, "active")
        for node in self.nodes:
            assert node.gettxout(funding_txid, 2, False) is not None

        self.log.info("Old node follows three blocks on a branch violating activated CTV")
        bad = self.block(a_tip, "old-only-438", txs=[spend], auxpow=True)
        self.template_mismatch(self.submit(bad))
        self.expect_tips(bad.hash_hex, a_tip)
        invalid_tip = bad.hash_hex
        for height in (439, 440):
            block = self.block(invalid_tip, f"old-only-{height}")
            responses = self.submit(block)
            for index in self.scheduled:
                assert responses[index] in ("bad-prevblk", "prev-blk-not-found"), responses
            invalid_tip = block.hash_hex
            self.expect_tips(invalid_tip, a_tip)
        assert self.work(invalid_tip) > self.work(a_tip)
        self.results["divergence"] = {"reference_tip": invalid_tip, "dev_tip": a_tip,
                                      "reference_chainwork": reference.getblockchaininfo()["chainwork"],
                                      "dev_chainwork": dev.getblockchaininfo()["chainwork"]}
        self.restart_node(0)
        self.restart_scheduled()
        self.expect_tips(invalid_tip, a_tip)
        for index in self.scheduled:
            assert_equal(self.nodes[index].submitblock(bad.serialize().hex()), "duplicate-invalid")

        self.log.info("The enforcing branch overtakes the old-only branch without administrative RPCs")
        parent = a_tip
        for height in range(438, 442):
            block = self.block(parent, f"valid-{height}", auxpow=True)
            self.submit(block)
            parent = block.hash_hex
            if height <= 440:
                self.expect_tips(invalid_tip, parent)
                assert self.work(parent) <= self.work(invalid_tip)
            else:
                assert self.work(parent) > self.work(invalid_tip)
        self.state("automatic convergence", parent, "active")
        assert any(tip["hash"] == invalid_tip and tip["status"] == "valid-fork" for tip in reference.getchaintips())
        for index in self.scheduled:
            assert any(tip["hash"] == bad.hash_hex and tip["status"] == "invalid" for tip in self.nodes[index].getchaintips())
        for node in self.nodes:
            assert node.gettxout(funding_txid, 2, False) is not None
        self.restart_node(0)
        self.restart_scheduled()
        self.state("convergence persists after restart", parent, "active")
        for index in self.scheduled:
            assert_equal(self.nodes[index].submitblock(bad.serialize().hex()), "duplicate-invalid")
        final = self.block(parent, "shared-progress", auxpow=True)
        self.submit(final)
        self.state("shared progress", final.hash_hex, "active")
        for node in self.nodes:
            assert_equal(node.getpeerinfo(), [])


if __name__ == "__main__":
    OpcodeReorgTest(__file__).main()
