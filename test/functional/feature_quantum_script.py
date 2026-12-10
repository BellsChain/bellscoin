#!/usr/bin/env python3
# Copyright (c) 2026 The Bells developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The PQ output type (witness version 2 with a 32-byte program) in blocks and in the mempool.

Node 0 never starts the "quantum_bells" deployment, which is the state of
mainnet in this build. Node 1 has it active, as regtest has by default. The
nodes are not connected: every block goes to every node by submitblock.

    --bells31-bindir=DIR  adds node 2, the Bells 3.1 bellsd of that directory
                          (or $BELLS31_BINDIR). It does not know the output
                          type, so it accepts what node 0 accepts.

The keys in the scripts are ECDSA and Schnorr keys, which a PQ script takes
besides the keys of the PQ schemes: this framework has no signer for those.
Signatures of the PQ schemes are covered by src/test/quantum_script_tests.cpp,
through the mempool and a block as well.

What is checked:
- spends that are valid under the new rules are valid in a block for every
  node; the mempool of node 1 takes the standard ones and names the relay rule
  for the others; the mempool of node 0 takes none;
- spends that are not valid under the new rules: node 1 refuses the block and
  names the script error, the other nodes accept it;
- the signature operations of PQ scripts count for the block limit of node 1.
"""

import os

import hashlib

from test_framework.address import program_to_witness
from test_framework.blocktools import (
    COINBASE_MATURITY,
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.key import ECKey, ORDER, compute_xonly_pubkey, sign_schnorr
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
    OP_1,
    OP_2,
    OP_2DROP,
    OP_3,
    OP_CAT,
    OP_CHECKMULTISIG,
    OP_CHECKSIG,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKSEQUENCEVERIFY,
    OP_CHECKSIGADD,
    OP_CHECKSIGFROMSTACK,
    OP_CHECKSIGVERIFY,
    OP_CHECKTEMPLATEVERIFY,
    OP_CODESEPARATOR,
    OP_DROP,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUAL,
    OP_EQUALVERIFY,
    OP_IF,
    OP_INTERNALKEY,
    OP_NOP,
    OP_NOP5,
    OP_NOT,
    OP_SHA512,
    OP_SIZE,
    OP_TRUE,
    OP_TUCK,
    OP_VERIFY,
    QuantumECMessage,
    QuantumMessageHash,
    QuantumSignatureHash,
    SIGHASH_ALL,
    SegwitV0SignatureHash,
    bip119_template_hash,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import Binaries, assert_equal

NEVER_ACTIVE = "-vbparams=quantum_bells:-2:9223372036854775807"
# What TestNode needs to know to leave out options that 3.x does not have.
BELLS3_BASE_VERSION = 280000
# Value of every funded output and fee of every spend, in satoshis
VALUE = 200_000
FEE = 50_000
MAX_BLOCK_SIGOPS_COST = 80_000
# What one signature operation of a PQ script counts towards it
QUANTUM_SIGOP_COST = 8
# The most that one relayed transaction may count
MAX_STANDARD_TX_SIGOPS_COST = MAX_BLOCK_SIGOPS_COST // 5
# Dust limit of a PQ output at the default dust rate
DUST_LIMIT = 3060

NOT_ACTIVE_REASON = "mempool-script-verify-flag-failed (Witness version reserved for soft-fork upgrades)"
WITNESS_REASON = "bad-witness-nonstandard"
KEY_REASON = "mempool-script-verify-flag-failed (Public key version reserved for soft-fork upgrades)"
SUCCESS_REASON = "mempool-script-verify-flag-failed (OP_SUCCESSx reserved for soft-fork upgrades)"
NOP_REASON = "mempool-script-verify-flag-failed (NOPx reserved for soft-fork upgrades)"

SIG_ERROR = "Signature must be zero for failed CHECK(MULTI)SIG operation"
KEY_ERROR = "Public key in a PQ script has a form that is not allowed"
IF_ERROR = "OP_IF/NOTIF argument must be minimal"
PUSH_ERROR = "Push value size limit exceeded"
SIZE_ERROR = "Script is too big"
COUNT_ERROR = "Operation limit exceeded"
STACK_ERROR = "Stack size limit exceeded"
STACK_OPERATION_ERROR = "Operation not valid with the current stack size"
DUMMY_ERROR = "Dummy CHECKMULTISIG argument must be zero"
MISMATCH_ERROR = "Witness program hash mismatch"
EMPTY_ERROR = "Witness program was passed an empty witness"
CLEAN_ERROR = "Stack size must be exactly one after execution"
TEMPLATE_ERROR = "Script failed an OP_CHECKTEMPLATEVERIFY operation"
LOCKTIME_ERROR = "Locktime requirement not satisfied"


def negate_s(der):
    """The same ECDSA signature with the other of the two S values."""
    r_len = der[3]
    r = der[4:4 + r_len]
    s = int.from_bytes(der[6 + r_len:], "big")
    s = ORDER - s
    sb = s.to_bytes((s.bit_length() + 8) // 8, "big")
    return bytes([0x30, 4 + r_len + len(sb), 2, r_len]) + r + bytes([2, len(sb)]) + sb


def script_of_size(size):
    """A script of exactly this size that leaves one true item."""
    script = CScript([bytes(8189), OP_DROP] * 7)
    assert_equal(len(script), 7 * 8193)
    script = CScript([bytes(8189), OP_DROP] * 7 + [bytes(size - len(script) - 5), OP_DROP, OP_TRUE])
    assert_equal(len(script), size)
    return script


class QuantumScriptTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--bells31-bindir", dest="bells31_bindir", default=os.getenv("BELLS31_BINDIR"),
                            help="Directory with the bellsd of Bells 3.1 for a third node (default: $BELLS31_BINDIR)")

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3 if self.options.bells31_bindir else 2
        self.bind_to_localhost_only = False
        # Start with the wallet if there is one, but do not create wallets
        self.uses_wallet = None
        # Serial script checking gives the precise script error of a refused block
        isolated = ["-listen=0", "-connect=0", "-dnsseed=0", "-fixedseeds=0", "-discover=0", "-par=1"]
        self.extra_args = [isolated + [NEVER_ACTIVE], isolated]
        if self.options.bells31_bindir:
            self.extra_args.append(isolated)

    def setup_network(self):
        self.extra_init = [{} for _ in range(self.num_nodes)]
        versions = [None] * self.num_nodes
        if self.options.bells31_bindir:
            self.extra_init[2] = {"binaries": Binaries(self.binary_paths, self.options.bells31_bindir)}
            versions[2] = BELLS3_BASE_VERSION
        self.add_nodes(self.num_nodes, self.extra_args, versions=versions)
        self.start_nodes()

    # Blocks

    def block(self, txs=(), coinbase=None):
        node = self.nodes[1]
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        block = create_block(int(tip, 16), coinbase or create_coinbase(height),
                             ntime=node.getblockheader(tip)["time"] + 1, txlist=txs)
        if any(not tx.wit.is_null() for tx in txs):
            add_witness_commitment(block)
        block.solve()
        return block

    def submit_to_all(self, txs=(), coinbase=None):
        """A block on the common tip that every node accepts."""
        tip = self.nodes[1].getbestblockhash()
        for node in self.nodes:
            assert_equal(node.getbestblockhash(), tip)
        block = self.block(txs, coinbase)
        for node in self.nodes:
            assert_equal(node.submitblock(block.serialize().hex()), None)
            assert_equal(node.getbestblockhash(), block.hash_hex)
        return block

    def refused_by_active(self, txs, error):
        """A block that node 1 refuses with this error. It does not go to the other nodes."""
        active = self.nodes[1]
        tip = active.getbestblockhash()
        block = self.block(txs)
        assert_equal(active.submitblock(block.serialize().hex()), error)
        assert_equal(active.getbestblockhash(), tip)
        return block

    # Coins

    def add_coin(self, name, script, witness, *, value=VALUE, version=OP_2):
        """Fund an output with this script. witness(spend) gives the witness items below the script."""
        script = CScript(script)
        self.funding.vout[0].nValue -= value
        self.funding.vout.append(CTxOut(value, CScript([version, sha256(script)])))
        self.coins[name] = (len(self.funding.vout) - 1, script, witness)

    def spend(self, names, script_bytes=None, outputs=None):
        """One transaction that spends these coins."""
        if isinstance(names, str):
            names = [names]
        tx = CTransaction()
        spent = []
        for name in names:
            index, script, witness = self.coins[name]
            tx.vin.append(CTxIn(COutPoint(self.funding.txid_int, index)))
            spent.append(self.funding.vout[index])
        tx.vout = outputs or [CTxOut(sum(out.nValue for out in spent) - FEE, CScript([OP_0, bytes(20)]))]
        for position, name in enumerate(names):
            index, script, witness = self.coins[name]

            def sighash(hash_type=SIGHASH_ALL, script_code=None, position=position, script=script):
                return QuantumSignatureHash(script_code if script_code is not None else script, tx, position, hash_type, spent)
            tx.wit.vtxinwit.append(CTxInWitness())
            stack = witness(sighash) if witness else []
            if stack is None:
                # The case of no witness at all
                continue
            tx.wit.vtxinwit[-1].scriptWitness.stack = list(stack) + [bytes(script) if script_bytes is None else script_bytes]
        return tx

    # Signatures. Each one ends with its hash type byte.

    def ecdsa(self, sighash, hash_type=SIGHASH_ALL, key=None):
        return (key or self.ecdsa_key).sign_ecdsa(QuantumECMessage(sighash), low_s=True) + bytes([hash_type])

    def schnorr(self, sighash, hash_type=SIGHASH_ALL):
        return sign_schnorr(self.schnorr_secret, QuantumECMessage(sighash)) + bytes([hash_type])

    # Signatures of a message for OP_CHECKSIGFROMSTACK. They have no hash type byte.

    def ecdsa_message(self, message, key=None):
        return (key or self.ecdsa_key).sign_ecdsa(QuantumECMessage(QuantumMessageHash(message)), low_s=True)

    def schnorr_message(self, message):
        return sign_schnorr(self.schnorr_secret, QuantumECMessage(QuantumMessageHash(message)))

    def build_coins(self):
        self.ecdsa_key = ECKey()
        self.ecdsa_key.set((1).to_bytes(32, "big"), True)
        second_key = ECKey()
        second_key.set((3).to_bytes(32, "big"), True)
        uncompressed_key = ECKey()
        uncompressed_key.set((1).to_bytes(32, "big"), False)
        self.schnorr_secret = (2).to_bytes(32, "big")
        ecdsa_pub = self.ecdsa_key.get_pubkey().get_bytes()
        second_pub = second_key.get_pubkey().get_bytes()
        uncompressed_pub = uncompressed_key.get_pubkey().get_bytes()
        assert_equal(len(uncompressed_pub), 65)
        schnorr_pub = compute_xonly_pubkey(self.schnorr_secret)[0]
        ecdsa, schnorr = self.ecdsa, self.schnorr

        # name: mempool reason of node 1 (None: accepted)
        self.valid = {}
        # name: script error of node 1 for a block
        self.invalid = {}

        def valid(name, script, witness, reason=None, **kwargs):
            self.add_coin(name, script, witness, **kwargs)
            self.valid[name] = reason

        def invalid(name, script, witness, error, **kwargs):
            self.add_coin(name, script, witness, **kwargs)
            self.invalid[name] = error

        single_ecdsa = [ecdsa_pub, OP_CHECKSIG]
        single_schnorr = [schnorr_pub, OP_CHECKSIG]
        two_of_three = [OP_2, ecdsa_pub, schnorr_pub, second_pub, OP_3, OP_CHECKMULTISIG]
        branches = [OP_IF, ecdsa_pub, OP_CHECKSIG, OP_ELSE, schnorr_pub, OP_CHECKSIG, OP_ENDIF]
        tail = CScript([schnorr_pub, OP_CHECKSIG])
        true_either_way = [OP_IF, OP_TRUE, OP_ELSE, OP_TRUE, OP_ENDIF]

        def changed(signature):
            return signature[:10] + bytes([signature[10] ^ 1]) + signature[11:]

        # Valid and standard
        valid("ecdsa", single_ecdsa, lambda h: [ecdsa(h())])
        valid("schnorr", single_schnorr, lambda h: [schnorr(h())])
        for hash_type in (0x02, 0x03, 0x81, 0x82, 0x83):
            valid(f"ecdsa_hash_type_{hash_type:02x}", single_ecdsa, lambda h, t=hash_type: [ecdsa(h(t), t)])
            valid(f"schnorr_hash_type_{hash_type:02x}", single_schnorr, lambda h, t=hash_type: [schnorr(h(t), t)])
        valid("multisig_first_and_second", two_of_three, lambda h: [b"", ecdsa(h()), schnorr(h())])
        valid("multisig_first_and_third", two_of_three, lambda h: [b"", ecdsa(h()), ecdsa(h(), key=second_key)])
        valid("multisig_second_and_third", two_of_three, lambda h: [b"", schnorr(h()), ecdsa(h(), key=second_key)])
        valid("branch_if", branches, lambda h: [ecdsa(h()), b"\x01"])
        valid("branch_else", branches, lambda h: [schnorr(h()), b""])
        valid("codeseparator", [ecdsa_pub, OP_CHECKSIGVERIFY, OP_CODESEPARATOR, schnorr_pub, OP_CHECKSIG],
              lambda h: [schnorr(h(script_code=tail)), ecdsa(h())])
        valid("no_signature_needed", [ecdsa_pub, OP_CHECKSIG, OP_DROP, OP_TRUE], lambda h: [b""])
        valid("items_of_5000_bytes", [OP_2DROP, bytes(8192), OP_DROP] + single_ecdsa, lambda h: [ecdsa(h()), bytes(5000), bytes(5000)])
        valid("items_100", [OP_2DROP] * 49 + [OP_DROP] + single_ecdsa, lambda h: [ecdsa(h())] + [b"\x01"] * 99)
        valid("script_20000_bytes", [bytes(8192), OP_DROP, bytes(8192), OP_DROP, bytes(3000), OP_DROP] + single_ecdsa, lambda h: [ecdsa(h())])

        # Valid, not relayed
        valid("item_of_5001_bytes", [OP_DROP] + single_ecdsa, lambda h: [ecdsa(h()), bytes(5001)], WITNESS_REASON)
        valid("item_of_8192_bytes", [OP_DROP] + single_ecdsa, lambda h: [ecdsa(h()), bytes(8192)], WITNESS_REASON)
        valid("items_101", [OP_2DROP] * 50 + single_ecdsa, lambda h: [ecdsa(h())] + [b"\x01"] * 100, WITNESS_REASON)
        valid("key_form_without_meaning", [b"\x0c" + bytes(1312), OP_CHECKSIG], lambda h: [b"\x01"], KEY_REASON)
        valid("key_form_without_meaning_large", [bytes(8192), OP_CHECKSIG], lambda h: [bytes(4000)], KEY_REASON)
        valid("reserved_opcode_checksigadd", [OP_CHECKSIGADD], None, SUCCESS_REASON)
        valid("reserved_opcode_internalkey", [OP_INTERNALKEY, OP_0], None, SUCCESS_REASON)
        valid("reserved_opcode_not_executed", [OP_TRUE, OP_IF, OP_TRUE, OP_ELSE, OP_INTERNALKEY, OP_ENDIF], None, SUCCESS_REASON)

        # OP_CAT and OP_SHA512 are opcodes of a PQ script
        valid("cat", [b"\x01\x02", b"\x03\x04", OP_CAT, b"\x01\x02\x03\x04", OP_EQUAL], None)
        valid("sha512", [b"abc", OP_SHA512, hashlib.sha512(b"abc").digest(), OP_EQUAL], None)
        # Two witness items joined to the largest item, 8192 bytes, and hashed
        valid("cat_sha512_largest_item", [OP_CAT, OP_SIZE, 8192, OP_EQUALVERIFY, OP_SHA512, hashlib.sha512(bytes(4096) + b"\x01" * 4096).digest(), OP_EQUAL],
              lambda h: [bytes(4096), b"\x01" * 4096])
        invalid("cat_too_long", [OP_CAT, OP_DROP, OP_TRUE], lambda h: [bytes(4096), bytes(4097)], PUSH_ERROR)
        invalid("cat_one_item", [OP_CAT, OP_TRUE], lambda h: [bytes(1)], STACK_OPERATION_ERROR)
        invalid("sha512_no_item", [OP_SHA512, OP_TRUE], None, STACK_OPERATION_ERROR)

        # OP_CHECKSIGFROMSTACK is an opcode of a PQ script: <signature> <message> <key>
        ecdsa_message, schnorr_message = self.ecdsa_message, self.schnorr_message
        message = b"A wins"
        from_stack_ecdsa = [ecdsa_pub, OP_CHECKSIGFROMSTACK]
        from_stack_schnorr = [schnorr_pub, OP_CHECKSIGFROMSTACK]
        valid("from_stack_ecdsa", from_stack_ecdsa, lambda h: [ecdsa_message(message), message])
        valid("from_stack_schnorr", from_stack_schnorr, lambda h: [schnorr_message(message), message])
        valid("from_stack_empty_message", from_stack_ecdsa, lambda h: [ecdsa_message(b""), b""])
        valid("from_stack_message_of_5000_bytes", from_stack_schnorr, lambda h: [schnorr_message(bytes(5000)), bytes(5000)])
        valid("from_stack_no_signature", from_stack_ecdsa + [OP_NOT], lambda h: [b"", message])
        valid("from_stack_key_form_without_meaning", [b"\x0c" + bytes(1312), OP_CHECKSIGFROMSTACK], lambda h: [b"\x01", message], KEY_REASON)
        # Delegation: the first key signs the second key, the second key signs the transaction
        delegation = [OP_TUCK, ecdsa_pub, OP_CHECKSIGFROMSTACK, OP_VERIFY, OP_CHECKSIG]
        valid("from_stack_delegation", delegation, lambda h: [schnorr(h()), ecdsa_message(schnorr_pub), schnorr_pub])
        valid("from_stack_delegation_to_another_key", delegation, lambda h: [ecdsa(h(), key=second_key), ecdsa_message(second_pub), second_pub])
        # A payment that a third key decides with a signed statement
        decided = [OP_IF, b"A wins", second_pub, OP_CHECKSIGFROMSTACK, OP_VERIFY, ecdsa_pub, OP_CHECKSIG,
                   OP_ELSE, b"B wins", second_pub, OP_CHECKSIGFROMSTACK, OP_VERIFY, schnorr_pub, OP_CHECKSIG, OP_ENDIF]
        valid("from_stack_decided_a", decided, lambda h: [ecdsa(h()), ecdsa_message(b"A wins", key=second_key), b"\x01"])
        valid("from_stack_decided_b", decided, lambda h: [schnorr(h()), ecdsa_message(b"B wins", key=second_key), b""])

        invalid("from_stack_other_message", from_stack_ecdsa, lambda h: [ecdsa_message(message), b"B wins"], SIG_ERROR)
        invalid("from_stack_changed", from_stack_schnorr, lambda h: [changed(schnorr_message(message)), message], SIG_ERROR)
        invalid("from_stack_other_key", from_stack_ecdsa, lambda h: [ecdsa_message(message, key=second_key), message], SIG_ERROR)
        invalid("from_stack_high_s", from_stack_ecdsa, lambda h: [negate_s(ecdsa_message(message)), message], SIG_ERROR)
        invalid("from_stack_with_hash_type", from_stack_schnorr, lambda h: [schnorr_message(message) + b"\x01", message], SIG_ERROR)
        # A signature of the transaction, with the signature hash as the message
        invalid("from_stack_transaction_signature", from_stack_ecdsa, lambda h: [ecdsa(h())[:-1], h()], SIG_ERROR)
        invalid("from_stack_transaction_signature_schnorr", from_stack_schnorr, lambda h: [schnorr(h())[:-1], QuantumECMessage(h())], SIG_ERROR)
        # A signature of the message itself, as the opcode checks it in tapscript
        invalid("from_stack_tapscript_signature", from_stack_schnorr, lambda h: [sign_schnorr(self.schnorr_secret, sha256(message)), sha256(message)], SIG_ERROR)
        # A signature of a message where the transaction has to be signed
        invalid("message_signature_for_checksig", single_ecdsa, lambda h: [ecdsa_message(h()) + b"\x01"], SIG_ERROR)
        invalid("from_stack_two_items", from_stack_ecdsa, lambda h: [message], STACK_OPERATION_ERROR)
        invalid("from_stack_key_uncompressed", [uncompressed_pub, OP_CHECKSIGFROMSTACK, OP_DROP, OP_TRUE], lambda h: [b"", message], KEY_ERROR)
        invalid("from_stack_delegation_key_not_signed", delegation, lambda h: [ecdsa(h(), key=second_key), ecdsa_message(schnorr_pub), second_pub], SIG_ERROR)
        invalid("from_stack_decided_other_statement", decided, lambda h: [ecdsa(h()), ecdsa_message(b"B wins", key=second_key), b"\x01"], SIG_ERROR)
        invalid("from_stack_decided_by_the_winner", decided, lambda h: [ecdsa(h()), ecdsa_message(b"A wins"), b"\x01"], SIG_ERROR)
        valid("nop5", [OP_NOP5, OP_TRUE], None, NOP_REASON)
        # OP_NOP5 is OP_CHECKSIGFROMSTACKVERIFY elsewhere; here it does not look at its three items
        valid("nop5_over_a_wrong_signature", [ecdsa_pub, OP_NOP5, OP_2DROP, OP_DROP, OP_TRUE], lambda h: [b"\x01", message], NOP_REASON)
        valid("script_65536_bytes", script_of_size(65536), None, "skip")
        valid("opcodes_201", [OP_NOP] * 201 + [OP_TRUE], None)

        # The opcodes that look at the transaction work as in other scripts. Every spend
        # with one input has the same template: version 2, lock time 0, sequence 0, one output.
        template = CTransaction()
        template.vin = [CTxIn(COutPoint(0, 0))]
        template.vout = [CTxOut(VALUE - FEE, CScript([OP_0, bytes(20)]))]
        template_hash = bip119_template_hash(template, 0)
        valid("checktemplateverify", [template_hash, OP_CHECKTEMPLATEVERIFY], None)
        valid("checklocktimeverify", [0, OP_CHECKLOCKTIMEVERIFY, OP_DROP] + single_ecdsa, lambda h: [ecdsa(h())])
        valid("checksequenceverify", [0, OP_CHECKSEQUENCEVERIFY, OP_DROP] + single_ecdsa, lambda h: [ecdsa(h())])

        # Not valid under the new rules
        invalid("ecdsa_changed", single_ecdsa, lambda h: [changed(ecdsa(h()))], SIG_ERROR)
        invalid("schnorr_changed", single_schnorr, lambda h: [changed(schnorr(h()))], SIG_ERROR)
        invalid("ecdsa_high_s", single_ecdsa, lambda h: [negate_s(ecdsa(h())[:-1]) + b"\x01"], SIG_ERROR)
        invalid("ecdsa_other_hash_type", single_ecdsa, lambda h: [ecdsa(h(), 0x02)], SIG_ERROR)
        invalid("ecdsa_unknown_hash_type", single_ecdsa, lambda h: [ecdsa(h(), 0x04)], SIG_ERROR)
        invalid("ecdsa_without_hash_type", single_ecdsa, lambda h: [ecdsa(h())[:-1]], SIG_ERROR)
        invalid("schnorr_without_hash_type", single_schnorr, lambda h: [schnorr(h())[:-1]], SIG_ERROR)
        invalid("schnorr_hash_type_0", single_schnorr, lambda h: [schnorr(h())[:-1] + b"\x00"], SIG_ERROR)
        invalid("ecdsa_signature_for_schnorr_key", single_schnorr, lambda h: [ecdsa(h())], SIG_ERROR)
        invalid("ecdsa_signs_the_hash_itself", single_ecdsa,
                lambda h: [self.ecdsa_key.sign_ecdsa(h()[:32], low_s=True) + b"\x01"], SIG_ERROR)
        invalid("ecdsa_witness_v0_signature", single_ecdsa, None, SIG_ERROR)
        invalid("multisig_wrong_order", two_of_three, lambda h: [b"", schnorr(h()), ecdsa(h())], SIG_ERROR)
        invalid("multisig_one_signature_missing", two_of_three, lambda h: [b"", ecdsa(h()), b""], SIG_ERROR)
        invalid("multisig_dummy", two_of_three, lambda h: [b"\x01", ecdsa(h()), schnorr(h())], DUMMY_ERROR)
        invalid("key_uncompressed", [uncompressed_pub, OP_CHECKSIG], lambda h: [ecdsa(h())], KEY_ERROR)
        invalid("key_empty", [b"", OP_CHECKSIG, OP_DROP, OP_TRUE], lambda h: [b""], KEY_ERROR)
        invalid("key_33_bytes_other_prefix", [b"\x04" + ecdsa_pub[1:], OP_CHECKSIG, OP_DROP, OP_TRUE], lambda h: [b""], KEY_ERROR)
        invalid("key_pq_prefix_wrong_length", [b"\x09" + bytes(1311), OP_CHECKSIG, OP_DROP, OP_TRUE], lambda h: [b""], KEY_ERROR)
        # Keys with the prefix and the length of a PQ scheme: the node runs the check of the scheme.
        invalid("falcon512_no_signature", [b"\x07" + bytes(897), OP_CHECKSIG], lambda h: [bytes(600) + b"\x01"], SIG_ERROR)
        invalid("mldsa44_no_signature", [b"\x09" + bytes(1312), OP_CHECKSIG], lambda h: [bytes(2420) + b"\x01"], SIG_ERROR)
        invalid("mldsa87_no_signature", [b"\x0b" + bytes(2592), OP_CHECKSIG], lambda h: [bytes(4627) + b"\x01"], SIG_ERROR)
        for argument in (b"\x00", b"\x02", b"\x01\x00"):
            invalid(f"if_argument_{argument.hex()}", true_either_way, lambda h, a=argument: [a], IF_ERROR)
        invalid("item_of_8193_bytes", [OP_DROP, OP_TRUE], lambda h: [bytes(8193)], PUSH_ERROR)
        invalid("push_of_8193_bytes", [bytes(8193), OP_DROP, OP_TRUE], None, PUSH_ERROR)
        invalid("script_65537_bytes", script_of_size(65537), None, SIZE_ERROR)
        invalid("opcodes_202", [OP_NOP] * 202 + [OP_TRUE], None, COUNT_ERROR)
        invalid("items_1001", [], lambda h: [b"\x01"] * 1001, STACK_ERROR)
        invalid("two_items_left", [OP_TRUE, OP_TRUE], None, CLEAN_ERROR)
        invalid("other_script", single_ecdsa, lambda h: [ecdsa(h())], MISMATCH_ERROR)
        invalid("no_witness", [OP_TRUE], lambda h: None, EMPTY_ERROR)
        invalid("checktemplateverify_other_hash", [sha256(b"another template"), OP_CHECKTEMPLATEVERIFY], None, TEMPLATE_ERROR)
        invalid("checklocktimeverify_later", [100, OP_CHECKLOCKTIMEVERIFY, OP_DROP, OP_TRUE], None, LOCKTIME_ERROR)
        invalid("checksequenceverify_later", [5, OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_TRUE], None, LOCKTIME_ERROR)

        # For the dust limit of the output
        for name in ("pays_dust", "pays_no_dust"):
            self.add_coin(name, single_ecdsa, lambda h: [ecdsa(h())])

        # Signature operations: 199 * 20 in each script of the first kind
        def sigops(count, from_stack=False):
            if from_stack:
                # One for each OP_CHECKSIGFROMSTACK
                ops = [OP_CHECKSIGFROMSTACK] * count
            else:
                assert count <= 199 * 20
                many, few = divmod(count, 20)
                ops = [OP_CHECKMULTISIG] * many + [OP_CHECKSIG] * few
            assert len(ops) <= 199
            return [OP_0, OP_IF] + ops + [OP_ENDIF, OP_TRUE]
        assert_equal(MAX_BLOCK_SIGOPS_COST % QUANTUM_SIGOP_COST, 0)
        most = MAX_BLOCK_SIGOPS_COST // QUANTUM_SIGOP_COST
        for group, total, from_stack in (("sigops_at_limit", most, False), ("sigops_over_limit", most + 1, False),
                                         ("from_stack_sigops_at_limit", most, True), ("from_stack_sigops_over_limit", most + 1, True),
                                         ("sigops_one_below_limit", most - 1, False)):
            names = []
            left = total
            while left:
                count = min(left, 199 if from_stack else 199 * 20)
                names.append(f"{group}_{len(names)}")
                self.add_coin(names[-1], sigops(count, from_stack), None, value=FEE + 1000)
                left -= count
            setattr(self, group, names)
        # The two kinds add up: with the 9,999 of sigops_one_below_limit, 1 or 2 of the second kind
        self.add_coin("sigops_one_from_stack", sigops(1, True), None, value=FEE + 1000)
        self.add_coin("sigops_two_from_stack", sigops(2, True), None, value=FEE + 1000)
        # The most of one relayed transaction, and one more
        self.add_coin("sigops_relayed", sigops(MAX_STANDARD_TX_SIGOPS_COST // QUANTUM_SIGOP_COST), None)
        self.add_coin("sigops_not_relayed", sigops(MAX_STANDARD_TX_SIGOPS_COST // QUANTUM_SIGOP_COST + 1), None)

    def run_test(self):
        inactive, active = self.nodes[0], self.nodes[1]
        old = self.nodes[2] if self.num_nodes == 3 else None
        assert "quantum_bells" not in inactive.getdeploymentinfo()["deployments"]
        assert_equal(active.getdeploymentinfo()["deployments"]["quantum_bells"]["bip9"]["status"], "active")
        assert "QUANTUM" not in inactive.getdeploymentinfo()["script_flags"]
        assert "QUANTUM" in active.getdeploymentinfo()["script_flags"]
        if old:
            assert_equal(old.getnetworkinfo()["version"] // 100, 301)
        for node in self.nodes:
            assert_equal(node.getpeerinfo(), [])

        self.log.info("Fund one output for each case in a coinbase, and let it mature")
        self.coins = {}
        self.funding = create_coinbase(1)
        self.build_coins()
        assert self.funding.vout[0].nValue > 0
        self.submit_to_all(coinbase=self.funding)
        for _ in range(COINBASE_MATURITY):
            self.submit_to_all()

        self.log.info("The output has a type and an address of its own form")
        index, script, _ = self.coins["ecdsa"]
        script_pubkey = self.funding.vout[index].scriptPubKey
        assert_equal(len(script_pubkey), 34)
        for node in (inactive, active):
            decoded = node.decodescript(script_pubkey.hex())
            assert_equal(decoded["type"], "witness_v2_scripthash")
            assert_equal(decoded["address"], program_to_witness(2, sha256(script)))
            info = node.validateaddress(decoded["address"])
            assert_equal(info["isvalid"], True)
            assert_equal(info["isscript"], True)
            assert_equal(info["iswitness"], True)
            assert_equal(info["witness_version"], 2)
            assert_equal(info["witness_program"], sha256(script).hex())
            assert_equal(info["scriptPubKey"], script_pubkey.hex())
            # A version 2 program of another size, and version 3, are witness programs without a meaning.
            for other in (program_to_witness(2, bytes(20)), program_to_witness(3, sha256(script))):
                info = node.validateaddress(other)
                assert_equal(info["isvalid"], True)
                assert "isscript" not in info
            assert_equal(node.gettxout(self.funding.txid_hex, index)["scriptPubKey"]["type"], "witness_v2_scripthash")

        self.log.info("Spends that are valid under the new rules, in the mempool")
        valid_spends = []
        for name, reason in self.valid.items():
            tx = self.spend(name)
            valid_spends.append(tx)
            if reason == "skip":
                continue
            raw = tx.serialize().hex()
            result = active.testmempoolaccept([raw])[0]
            if reason is None:
                assert result["allowed"], (name, result)
            else:
                assert_equal((name, result["allowed"], result["reject-reason"]), (name, False, reason))
            # Before the activation the mempool takes none of them: a block would not check them.
            result = inactive.testmempoolaccept([raw])[0]
            expected = WITNESS_REASON if reason == WITNESS_REASON else NOT_ACTIVE_REASON
            assert_equal((name, result["allowed"], result["reject-reason"]), (name, False, expected))
        standard = [name for name, reason in self.valid.items() if reason is None]
        self.log.info(f"{len(standard)} of {len(self.valid)} valid spends are relayed by node 1")

        self.log.info("A PQ output below 3,060 satoshis is dust: spending it takes a large input")
        pq_output = self.funding.vout[self.coins["ecdsa"][0]].scriptPubKey
        result = active.testmempoolaccept([self.spend("pays_dust", outputs=[CTxOut(DUST_LIMIT - 1, pq_output)]).serialize().hex()], 0)[0]
        assert_equal((result["allowed"], result["reject-reason"]), (False, "dust"))
        result = active.testmempoolaccept([self.spend("pays_no_dust", outputs=[CTxOut(DUST_LIMIT, pq_output)]).serialize().hex()], 0)[0]
        assert result["allowed"], result
        # Another witness output of the same size
        other_output = CScript([OP_3, bytes(32)])
        result = active.testmempoolaccept([self.spend("pays_no_dust", outputs=[CTxOut(330, other_output)]).serialize().hex()], 0)[0]
        assert result["allowed"], result

        self.log.info("A relayed transaction has at most 2,000 signature operations of PQ scripts, and they count for its size")
        pays = [CTxOut(VALUE - 2 * FEE, CScript([OP_0, bytes(20)]))]
        result = active.testmempoolaccept([self.spend("sigops_relayed", outputs=pays).serialize().hex()], 0)[0]
        assert result["allowed"], result
        # 20 weight units for each unit of the count, where the transaction itself is far smaller
        assert_equal(result["vsize"], MAX_STANDARD_TX_SIGOPS_COST * 20 // 4)
        result = active.testmempoolaccept([self.spend("sigops_not_relayed", outputs=pays).serialize().hex()], 0)[0]
        assert_equal((result["allowed"], result["reject-reason"]), (False, "bad-txns-too-many-sigops"))
        # One signature operation leaves the size of a transaction as it is
        single = self.spend("pays_no_dust")
        result = active.testmempoolaccept([single.serialize().hex()], 0)[0]
        assert result["allowed"], result
        assert_equal(result["vsize"], single.get_vsize())

        self.log.info("Spends that are not valid under the new rules: each one in a block of its own for node 1")
        invalid_spends = []
        for name, error in self.invalid.items():
            if name == "other_script":
                tx = self.spend(name, script_bytes=bytes(CScript([OP_TRUE])))
            else:
                tx = self.spend(name)
            if name == "ecdsa_witness_v0_signature":
                index, script, _ = self.coins[name]
                v0_hash = SegwitV0SignatureHash(script, tx, 0, SIGHASH_ALL, self.funding.vout[index].nValue)
                tx.wit.vtxinwit[0].scriptWitness.stack = [self.ecdsa_key.sign_ecdsa(v0_hash) + b"\x01", bytes(script)]
            invalid_spends.append(tx)
            self.refused_by_active([tx], f"block-script-verify-flag-failed ({error})")
            # The mempool gives the same script error, or a relay rule that comes first.
            result = active.testmempoolaccept([tx.serialize().hex()])[0]
            assert_equal(result["allowed"], False)
            assert result["reject-reason"] in (f"mempool-script-verify-flag-failed ({error})", WITNESS_REASON,
                                               "bad-txns-nonstandard-inputs", "tx-size"), (name, result)
            self.log.debug(f"{name}: {error}")
        self.log.info(f"{len(self.invalid)} spends are refused by node 1")

        self.log.info("All valid spends in one block: accepted by every node")
        self.submit_to_all(valid_spends)
        for node in self.nodes:
            for name in self.valid:
                assert_equal(node.gettxout(self.funding.txid_hex, self.coins[name][0]), None)

        self.log.info("Each signature operation of a PQ script counts 8 for the block limit: 10,000 fit, 10,001 do not")
        at_limit = self.spend(self.sigops_at_limit)
        over_limit = self.spend(self.sigops_over_limit)
        self.refused_by_active([over_limit], "bad-blk-sigops")
        self.submit_to_all([at_limit])

        self.log.info("OP_CHECKSIGFROMSTACK counts the same 8, alone and together with the other operations")
        from_stack_at_limit = self.spend(self.from_stack_sigops_at_limit)
        from_stack_over_limit = self.spend(self.from_stack_sigops_over_limit)
        self.refused_by_active([from_stack_over_limit], "bad-blk-sigops")
        self.submit_to_all([from_stack_at_limit])
        mixed_over_limit = self.spend(self.sigops_one_below_limit + ["sigops_two_from_stack"])
        self.refused_by_active([mixed_over_limit], "bad-blk-sigops")
        mixed_at_limit = self.spend(self.sigops_one_below_limit + ["sigops_one_from_stack"])
        self.submit_to_all([mixed_at_limit])

        self.log.info("Without the new rules every one of these blocks is valid")
        before = active.getbestblockhash()
        for txs in (invalid_spends, [over_limit], [from_stack_over_limit]):
            block = self.block(txs)
            for node in self.nodes:
                if node is active:
                    continue
                assert_equal(node.submitblock(block.serialize().hex()), None)
                assert_equal(node.getbestblockhash(), block.hash_hex)
                # Back to the common tip for the next block
                node.invalidateblock(block.hash_hex)
                assert_equal(node.getbestblockhash(), before)
        assert_equal(active.getbestblockhash(), before)

        self.log.info("Node 1 refuses the block with all of them too")
        result = active.submitblock(self.block(invalid_spends).serialize().hex())
        assert result.startswith("block-script-verify-flag-failed"), result
        assert_equal(active.getbestblockhash(), before)


if __name__ == "__main__":
    QuantumScriptTest(__file__).main()
