#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""signrawtransactionwithkey for PQ outputs (witness version 2, 32-byte program).

The keys in the scripts are elliptic-curve keys, which a PQ script accepts and which
have an import format. Signing with PQ keys is covered by the unit tests
(quantum_sign_tests) until the wallet holds such keys.

- one ECDSA key, one Schnorr key;
- two keys that both sign, and 2 of 3, each with one signer after the other;
- a hash type other than ALL;
- the checks of the witnessScript argument.
"""

from test_framework.address import program_to_witness
from test_framework.key import compute_xonly_pubkey
from test_framework.messages import COIN, sha256, tx_from_hex
from test_framework.script import (
    CScript,
    OP_2,
    OP_3,
    OP_CHECKMULTISIG,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet
from test_framework.wallet_util import bytes_to_wif, generate_keypair

AMOUNT = 1 * COIN
FEE = 20_000


class Key:
    """An elliptic-curve key, as an ECDSA key or as a Schnorr key of a PQ script."""
    def __init__(self, schnorr):
        secret, pubkey = generate_keypair()
        self.wif = bytes_to_wif(secret.get_bytes())
        self.script_key = compute_xonly_pubkey(secret.get_bytes())[0] if schnorr else pubkey


class SignRawTransactionQuantumTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def fund(self, script):
        """Pay to the PQ output of the script. Returns the entry for prevtxs."""
        program = sha256(script)
        script_pubkey = CScript([OP_2, program])
        sent = self.wallet.send_to(from_node=self.node, scriptPubKey=script_pubkey, amount=AMOUNT)
        return {
            "txid": sent["txid"],
            "vout": sent["sent_vout"],
            "scriptPubKey": script_pubkey.hex(),
            "witnessScript": script.hex(),
            "amount": AMOUNT / COIN,
        }

    def spend_hex(self, prevout):
        destination = program_to_witness(0, bytes(20))
        return self.node.createrawtransaction(
            [{"txid": prevout["txid"], "vout": prevout["vout"]}],
            [{destination: (AMOUNT - FEE) / COIN}],
        )

    def accept(self, signed_hex):
        txid = self.node.sendrawtransaction(signed_hex)
        block = self.generate(self.node, 1)[0]
        assert txid in self.node.getblock(block)["tx"]

    def run_test(self):
        self.node = self.nodes[0]
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, 110)

        ecdsa = [Key(schnorr=False) for _ in range(3)]
        schnorr = [Key(schnorr=True) for _ in range(2)]

        self.log.info("One key")
        # DER uses minimally encoded integers. Including the sighash byte,
        # IsValidSignatureEncoding permits 9 to 73 bytes. The node verifies
        # the signature when we submit and mine the transaction below.
        for key, sig_sizes in ((ecdsa[0], range(9, 74)), (schnorr[0], (65,))):
            prevout = self.fund(CScript([key.script_key, OP_CHECKSIG]))
            result = self.node.signrawtransactionwithkey(self.spend_hex(prevout), [key.wif], [prevout])
            assert_equal(result["complete"], True)
            witness = tx_from_hex(result["hex"]).wit.vtxinwit[0].scriptWitness.stack
            assert_equal(len(witness), 2)
            assert len(witness[0]) in sig_sizes, f"Unexpected signature size: {len(witness[0])}"
            assert_equal(witness[0][-1], 1)
            assert_equal(witness[1].hex(), prevout["witnessScript"])
            self.accept(result["hex"])

        self.log.info("Another key does not sign")
        prevout = self.fund(CScript([ecdsa[0].script_key, OP_CHECKSIG]))
        result = self.node.signrawtransactionwithkey(self.spend_hex(prevout), [ecdsa[1].wif], [prevout])
        assert_equal(result["complete"], False)
        assert_equal(result["errors"][0]["error"], "Witness program was passed an empty witness")
        assert_equal(tx_from_hex(result["hex"]).wit.is_null(), True)

        self.log.info("A hash type other than ALL")
        result = self.node.signrawtransactionwithkey(self.spend_hex(prevout), [ecdsa[0].wif], [prevout], "NONE|ANYONECANPAY")
        assert_equal(result["complete"], True)
        assert_equal(tx_from_hex(result["hex"]).wit.vtxinwit[0].scriptWitness.stack[0][-1], 0x82)
        self.accept(result["hex"])

        self.log.info("Two keys that both sign, one signer after the other")
        for first, second in ((ecdsa[0], schnorr[0]), (schnorr[0], ecdsa[0])):
            prevout = self.fund(CScript([ecdsa[0].script_key, OP_CHECKSIGVERIFY, schnorr[0].script_key, OP_CHECKSIG]))
            partial = self.node.signrawtransactionwithkey(self.spend_hex(prevout), [first.wif], [prevout])
            assert_equal(partial["complete"], False)
            assert_equal(len(partial["errors"]), 1)
            witness = tx_from_hex(partial["hex"]).wit.vtxinwit[0].scriptWitness.stack
            assert_equal([len(item) > 0 for item in witness], [first is schnorr[0], first is ecdsa[0], True])
            assert_raises_rpc_error(-26, "mempool-script-verify-flag-failed", self.node.sendrawtransaction, partial["hex"])
            result = self.node.signrawtransactionwithkey(partial["hex"], [second.wif], [prevout])
            assert_equal(result["complete"], True)
            self.accept(result["hex"])

        self.log.info("2 of 3, one signer after the other")
        keys = [ecdsa[1], schnorr[1], ecdsa[2]]
        script = CScript([OP_2] + [key.script_key for key in keys] + [OP_3, OP_CHECKMULTISIG])
        for a, b in ((0, 1), (2, 0), (1, 2)):
            prevout = self.fund(script)
            partial = self.node.signrawtransactionwithkey(self.spend_hex(prevout), [keys[a].wif], [prevout])
            assert_equal(partial["complete"], False)
            result = self.node.signrawtransactionwithkey(partial["hex"], [keys[b].wif], [prevout])
            assert_equal(result["complete"], True)
            witness = tx_from_hex(result["hex"]).wit.vtxinwit[0].scriptWitness.stack
            assert_equal(len(witness), 4)
            assert_equal(witness[0], b"")
            self.accept(result["hex"])
        # All three keys at once.
        prevout = self.fund(script)
        result = self.node.signrawtransactionwithkey(self.spend_hex(prevout), [key.wif for key in keys], [prevout])
        assert_equal(result["complete"], True)
        self.accept(result["hex"])

        self.log.info("The witnessScript argument")
        prevout = self.fund(CScript([ecdsa[0].script_key, OP_CHECKSIG]))
        spend = self.spend_hex(prevout)
        without = {k: v for k, v in prevout.items() if k != "witnessScript"}
        assert_raises_rpc_error(-8, "Missing witnessScript", self.node.signrawtransactionwithkey, spend, [ecdsa[0].wif], [without])
        other = dict(prevout, witnessScript=CScript([ecdsa[1].script_key, OP_CHECKSIG]).hex())
        assert_raises_rpc_error(-8, "witnessScript does not match scriptPubKey", self.node.signrawtransactionwithkey, spend, [ecdsa[0].wif], [other])
        as_redeem = dict(without, redeemScript=prevout["witnessScript"])
        assert_raises_rpc_error(-8, "Missing witnessScript", self.node.signrawtransactionwithkey, spend, [ecdsa[0].wif], [as_redeem])
        # Without prevtxs the script is not known, and nothing is signed.
        result = self.node.signrawtransactionwithkey(spend, [ecdsa[0].wif])
        assert_equal(result["complete"], False)
        result = self.node.signrawtransactionwithkey(spend, [ecdsa[0].wif], [prevout])
        assert_equal(result["complete"], True)
        self.accept(result["hex"])


if __name__ == '__main__':
    SignRawTransactionQuantumTest(__file__).main()
