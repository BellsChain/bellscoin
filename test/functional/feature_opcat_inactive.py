#!/usr/bin/env python3
# Copyright (c) 2026 The Bells developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The opcodes of the "quantum_bells" deployment where the deployment is not active.

Node 0 never starts the deployment, which is the state of mainnet in this
build. Node 1 has it active, as regtest has by default. The nodes are not
connected.

Every spend below is valid under the new rules. So:
- the mempool of node 0 refuses each of them, with the reason for an opcode
  that is reserved for an upgrade;
- the mempool of node 1 accepts each of them;
- a block with all of them is valid for both nodes: before activation the
  opcodes do nothing (0xb3, 0xb4) or make the script succeed (tapscript).
"""

from test_framework.blocktools import (
    COINBASE_MATURITY,
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.key import compute_xonly_pubkey, sign_schnorr
from test_framework.messages import (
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
    OP_2DROP,
    OP_CAT,
    OP_CHECKSIGFROMSTACK,
    OP_CHECKTEMPLATEVERIFY,
    OP_DROP,
    OP_EQUAL,
    OP_INTERNALKEY,
    OP_NOP5,
    OP_TRUE,
    bip119_template_hash,
    taproot_construct,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

NEVER_ACTIVE = "-vbparams=quantum_bells:-2:9223372036854775807"
OPCODE_FLAGS = {"OP_CAT", "DEFAULT_CHECK_TEMPLATE_VERIFY_HASH", "INTERNALKEY", "CHECKSIGFROMSTACK"}
NOP_REASON = "mempool-script-verify-flag-failed (NOPx reserved for soft-fork upgrades)"
SUCCESS_REASON = "mempool-script-verify-flag-failed (OP_SUCCESSx reserved for soft-fork upgrades)"
# Value of every funded output and fee of every spend, in satoshis
VALUE = 100_000
FEE = 10_000


class OpcatInactiveTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [[NEVER_ACTIVE], []]

    def setup_network(self):
        self.setup_nodes()

    def submit(self, txs, coinbase=None):
        """A block with the transactions on top of the common tip is accepted by both nodes."""
        tip = self.nodes[0].getbestblockhash()
        assert_equal(self.nodes[1].getbestblockhash(), tip)
        height = self.nodes[0].getblockcount() + 1
        block = create_block(int(tip, 16), coinbase or create_coinbase(height),
                             ntime=self.nodes[0].getblockheader(tip)["time"] + 1, txlist=txs)
        if any(not tx.wit.is_null() for tx in txs):
            add_witness_commitment(block)
        block.solve()
        for node in self.nodes:
            assert_equal(node.submitblock(block.serialize().hex()), None)
            assert_equal(node.getbestblockhash(), block.hash_hex)
        return block

    def run_test(self):
        inactive, active = self.nodes
        # A deployment that never starts is not listed
        assert "quantum_bells" not in inactive.getdeploymentinfo()["deployments"]
        assert_equal(active.getdeploymentinfo()["deployments"]["quantum_bells"]["bip9"]["status"], "active")
        assert_equal(set(inactive.getdeploymentinfo()["script_flags"]) & OPCODE_FLAGS, set())
        assert_equal(set(active.getdeploymentinfo()["script_flags"]) & OPCODE_FLAGS, OPCODE_FLAGS)

        secret = (1).to_bytes(32, "big")
        pubkey = compute_xonly_pubkey(secret)[0]
        message = sha256(b"a message from the stack")
        signature = sign_schnorr(secret, message)

        # name, kind, script, inputs of the script, reason of the mempool of node 0
        cases = [
            ("cat", "tap", [b"a", b"b", OP_CAT, b"ab", OP_EQUAL], [], SUCCESS_REASON),
            ("internalkey", "tap", [OP_INTERNALKEY, pubkey, OP_EQUAL], [], SUCCESS_REASON),
            ("checksigfromstack", "tap", [OP_CHECKSIGFROMSTACK], [signature, message, pubkey], SUCCESS_REASON),
            ("checksigfromstackverify_tap", "tap", [OP_NOP5, OP_2DROP, OP_DROP, OP_TRUE], [signature, message, pubkey], NOP_REASON),
            ("checksigfromstackverify_p2wsh", "p2wsh", [OP_NOP5, OP_2DROP, OP_DROP, OP_TRUE], [signature, message, pubkey], NOP_REASON),
            # The template hash is filled in below
            ("checktemplateverify_p2wsh", "p2wsh", None, [], NOP_REASON),
            ("checktemplateverify_bare", "bare", None, [], NOP_REASON),
        ]

        # Every spend has one input and this one output, so one template hash fits all of them
        # (a standard output type: nothing but the opcode is to stand in the way)
        spend_outputs = [CTxOut(VALUE - FEE, CScript([OP_0, bytes(20)]))]
        template = CTransaction()
        template.vin = [CTxIn(COutPoint(0, 0))]
        template.vout = spend_outputs
        template_hash = bip119_template_hash(template, 0)

        self.log.info("Fund one output per case in a coinbase")
        height = inactive.getblockcount() + 1
        funding = create_coinbase(height)
        coins = []
        for name, kind, script, inputs, reason in cases:
            script = CScript(script if script is not None else [template_hash, OP_CHECKTEMPLATEVERIFY])
            if kind == "tap":
                info = taproot_construct(pubkey, [("leaf", script)])
                leaf = info.leaves["leaf"]
                control = bytes([leaf.version + info.negflag]) + info.internal_pubkey + leaf.merklebranch
                script_pubkey, witness = info.scriptPubKey, inputs + [bytes(script), control]
            elif kind == "p2wsh":
                script_pubkey, witness = CScript([OP_0, sha256(script)]), inputs + [bytes(script)]
            else:
                assert_equal(kind, "bare")
                script_pubkey, witness = script, []
            funding.vout[0].nValue -= VALUE
            funding.vout.append(CTxOut(VALUE, script_pubkey))
            coins.append((name, len(funding.vout) - 1, witness, reason))
        self.submit([], coinbase=funding)
        self.log.info("Let the coinbase mature")
        for _ in range(COINBASE_MATURITY):
            self.submit([])

        spends = []
        for name, index, witness, reason in coins:
            tx = CTransaction()
            tx.vin = [CTxIn(COutPoint(funding.txid_int, index))]
            tx.vout = spend_outputs
            if witness:
                tx.wit.vtxinwit = [CTxInWitness()]
                tx.wit.vtxinwit[0].scriptWitness.stack = witness
            assert_equal(bip119_template_hash(tx, 0), template_hash)
            spends.append(tx)

            self.log.info(f"{name}: refused by the mempool where the deployment is not active, accepted where it is")
            result = inactive.testmempoolaccept([tx.serialize().hex()])[0]
            assert_equal(result["allowed"], False)
            assert_equal(result["reject-reason"], reason)
            result = active.testmempoolaccept([tx.serialize().hex()])[0]
            assert_equal(result["allowed"], True)

        self.log.info("The spends are valid in a block for both nodes")
        self.submit(spends)
        for node in self.nodes:
            for name, index, witness, reason in coins:
                assert_equal(node.gettxout(funding.txid_hex, index), None)

        self.log.info("The bare template hash output has its own type, and no address")
        decoded = inactive.decodescript(CScript([template_hash, OP_CHECKTEMPLATEVERIFY]).hex())
        assert_equal(decoded["type"], "bare_default_ctv_hash")
        assert "address" not in decoded
        assert "p2sh" not in decoded
        assert "segwit" not in decoded


if __name__ == "__main__":
    OpcatInactiveTest(__file__).main()
