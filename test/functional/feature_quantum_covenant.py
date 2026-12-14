#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A PQ script that reads the transaction which spends it, and carries a state.

The coin of this test can be spent in one way only: by a transaction with this one
input and one output, which pays the amount less a fixed fee to the same script with
its counter increased by one. No key is involved: anyone can make that transaction,
and nobody can make another one.

How the script does it, with OP_CAT and OP_SHA512:

- it builds the 512-bit signature hash of its own spend from parts. The parts it has
  a rule for, it makes itself: the hash of the spent output scripts (from its own
  script), the amount, the hash of the outputs (from the script with the next
  counter and the amount less the fee). The other parts come from the witness as
  they are;
- it proves that what it built is the signature hash of the transaction, with
  OP_CHECKSIG under a Schnorr key that everybody knows: the generator point G, with
  G as the nonce as well. For that key and nonce the one valid signature is
  s = e + 1, where e is the BIP 340 challenge hash of the message. The script
  computes e from the hash it built and checks the signature made from it; that
  check passes only if the hash it built is the real one. The spender chooses the
  lock time so that e ends with the byte 01, and s is then e with the last byte 02.
  Nothing here rests on a secret, or on the security of the curve.

The script learns its own bytes from the witness and checks them through the hash
of the spent output scripts, which stands for this one script only when the
transaction has one input.

What is checked: two spends in a row, through the mempool and blocks; and that
every other way to spend the coin fails.
"""

import hashlib

from test_framework.blocktools import (
    COINBASE_MATURITY,
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    sha256,
)
from test_framework.script import (
    CScript,
    OP_1,
    OP_1ADD,
    OP_2,
    OP_4,
    OP_CAT,
    OP_CHECKSIG,
    OP_CODESEPARATOR,
    OP_DROP,
    OP_DUP,
    OP_EQUALVERIFY,
    OP_FROMALTSTACK,
    OP_OVER,
    OP_PICK,
    OP_SHA256,
    OP_SHA512,
    OP_SIZE,
    OP_SUB,
    OP_SWAP,
    OP_TOALTSTACK,
    OP_0,
    OP_TRUE,
    QUANTUM_SIGHASH_TAG,
    QuantumECMessage,
    QuantumSignatureHash,
    SIGHASH_ALL,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

AMOUNT = COIN // 2
FEE = 10_000
FIRST_COUNT = 1 << 24

# The x coordinate of the generator point of secp256k1: the public key, and the nonce.
G_X = bytes.fromhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
CHALLENGE_TAG = sha256(b"BIP0340/challenge")
CHALLENGE_PREFIX = CHALLENGE_TAG + CHALLENGE_TAG + G_X + G_X
# An output script of the PQ type in a transaction: its length, OP_2, a push of 32 bytes
OUTPUT_PREFIX = bytes([34, OP_2, 32])

SIG_ERROR = "Signature must be zero for failed CHECK(MULTI)SIG operation"
EQUAL_ERROR = "Script failed an OP_EQUALVERIFY operation"


def sha512(data):
    return hashlib.sha512(data).digest()


def number4(value):
    """A script number of exactly four bytes."""
    assert (1 << 24) <= value < (1 << 31)
    return value.to_bytes(4, "little")


def covenant_script(count, prefix=()):
    # Witness, from the bottom: e_prefix, tail, sequence, amount, middle, head, rest
    return CScript([
        number4(count),
        *prefix,
        # The script with the next counter, hashed: the program of the output
        OP_DUP, OP_1ADD, OP_SIZE, 4, OP_EQUALVERIFY,
        OP_4, OP_SWAP, OP_CAT, OP_2, OP_PICK, OP_CAT, OP_SHA256, OP_TOALTSTACK,
        # This script, hashed, as the one spent output script of the transaction
        OP_4, OP_SWAP, OP_CAT, OP_SWAP, OP_CAT, OP_SHA256,
        OUTPUT_PREFIX, OP_SWAP, OP_CAT, OP_SHA512,
        # head || that hash || middle || the script code (OP_CHECKSIG alone)
        OP_CAT, OP_SWAP, OP_CAT, bytes([1, OP_CHECKSIG]), OP_CAT,
        # The amount, of four bytes, and the amount less the fee
        OP_SWAP, OP_SIZE, 4, OP_EQUALVERIFY,
        OP_DUP, FEE, OP_SUB, OP_SIZE, 4, OP_EQUALVERIFY,
        # The hash of the one output: that amount to the script with the next counter
        bytes(4), OP_CAT, OUTPUT_PREFIX, OP_CAT, OP_FROMALTSTACK, OP_CAT, OP_SHA512, OP_TOALTSTACK,
        # ... || amount || sequence || hash of the outputs || tail
        bytes(4), OP_CAT, OP_CAT, OP_SWAP, OP_CAT, OP_FROMALTSTACK, OP_CAT, OP_SWAP, OP_CAT,
        # The signature hash, and what a Schnorr key signs of it
        OP_SHA512, OP_SHA256,
        # The challenge e. It has to be e_prefix || 01
        CHALLENGE_PREFIX, OP_SWAP, OP_CAT, OP_SHA256,
        OP_OVER, OP_1, OP_CAT, OP_EQUALVERIFY,
        # The signature: G || (e_prefix || 02) || hash type
        OP_2, OP_CAT, G_X, OP_SWAP, OP_CAT, OP_1, OP_CAT,
        G_X, OP_CODESEPARATOR, OP_CHECKSIG,
    ])


def output_script(script):
    return CScript([OP_2, sha256(script)])


class Spend:
    """A transaction that spends the coin of the script with this counter, and its witness."""

    def __init__(self, count, outpoint, amount, outputs, *, claimed_rest=None, inputs_before=(), more_inputs=(), sequence=0xffffffff, prefix=()):
        """inputs_before, more_inputs: (outpoint, spent output, witness script) of other inputs."""
        self.script = covenant_script(count, prefix)
        self.count = count
        self.amount = amount
        self.rest = bytes(self.script)[5:] if claimed_rest is None else claimed_rest
        self.position = len(inputs_before)
        others = list(inputs_before) + list(more_inputs)
        self.tx = CTransaction()
        self.tx.version = 2
        self.tx.vin = [CTxIn(o, nSequence=sequence) for o, _, _ in inputs_before] + [CTxIn(outpoint, nSequence=sequence)] + [CTxIn(o, nSequence=sequence) for o, _, _ in more_inputs]
        self.tx.vout = outputs
        self.spent = [out for _, out, _ in inputs_before] + [CTxOut(amount, output_script(self.script))] + [out for _, out, _ in more_inputs]
        # The lock time is chosen so that the challenge, as the script computes it, ends with 01.
        for lock_time in range(100_000):
            self.tx.nLockTime = lock_time
            challenge = self.challenge_of_script()
            if challenge[-1] == 1:
                break
        else:
            raise AssertionError("no lock time found")
        self.tx.wit.vtxinwit = [CTxInWitness() for _ in self.tx.vin]
        self.stack = [challenge[:31]] + self.parts() + [self.rest, bytes(self.script)]
        self.tx.wit.vtxinwit[self.position].scriptWitness.stack = self.stack
        for index, (_, _, script) in enumerate(others):
            self.tx.wit.vtxinwit[index + (index >= self.position)].scriptWitness.stack = [bytes(script)]

    def parts(self):
        """tail, sequence, amount, middle, head: the parts of the signature hash that the script takes as they are."""
        tx = self.tx
        tag_hash = sha512(QUANTUM_SIGHASH_TAG)
        head = tag_hash + tag_hash + tx.version.to_bytes(4, "little")
        head += sha512(b"".join(i.prevout.serialize() for i in tx.vin))
        head += sha512(b"".join(u.nValue.to_bytes(8, "little") for u in self.spent))
        this_input = tx.vin[self.position]
        middle = sha512(b"".join(i.nSequence.to_bytes(4, "little") for i in tx.vin)) + this_input.prevout.serialize()
        tail = tx.nLockTime.to_bytes(4, "little") + SIGHASH_ALL.to_bytes(4, "little")
        return [tail, this_input.nSequence.to_bytes(4, "little"), number4(self.amount), middle, head]

    def challenge_of_script(self):
        """The challenge as the script computes it: from its rules, not from the transaction."""
        tail, sequence, amount, middle, head = self.parts()
        this_program = sha256(bytes([4]) + number4(self.count) + self.rest)
        next_program = sha256(bytes([4]) + number4(self.count + 1) + self.rest)
        outputs_hash = sha512(number4(self.amount - FEE) + bytes(4) + OUTPUT_PREFIX + next_program)
        message = head + sha512(OUTPUT_PREFIX + this_program) + middle + bytes([1, OP_CHECKSIG])
        message += amount + bytes(4) + sequence + outputs_hash + tail
        return sha256(CHALLENGE_PREFIX + sha256(sha512(message)))

    def challenge_of_transaction(self):
        sighash = QuantumSignatureHash(CScript([OP_CHECKSIG]), self.tx, self.position, SIGHASH_ALL, self.spent)
        return sha256(CHALLENGE_PREFIX + QuantumECMessage(sighash))


class QuantumCovenantTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def fund(self, script_pubkey, amount=AMOUNT):
        sent = self.wallet.send_to(from_node=self.node, scriptPubKey=script_pubkey, amount=amount)
        return COutPoint(int(sent["txid"], 16), sent["sent_vout"])

    def refused(self, tx, error=SIG_ERROR, *, mempool=True):
        """Refused in a block with this script error, and by the mempool (unless a relay rule would refuse it first)."""
        if mempool:
            result = self.node.testmempoolaccept([tx.serialize().hex()], 0)[0]
            assert_equal((result["allowed"], result["reject-reason"]), (False, f"mempool-script-verify-flag-failed ({error})"))
        tip = self.node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(self.node.getblockcount() + 1),
                             ntime=self.node.getblockheader(tip)["time"] + 1, txlist=[tx])
        add_witness_commitment(block)
        block.solve()
        assert_equal(self.node.submitblock(block.serialize().hex()), f"block-script-verify-flag-failed ({error})")
        assert_equal(self.node.getbestblockhash(), tip)

    def refused_spend(self, spend, **kwargs):
        # What the script computes is not what the transaction is
        assert spend.challenge_of_script() != spend.challenge_of_transaction()
        self.refused(spend.tx, **kwargs)

    def accepted(self, spend):
        assert_equal(spend.challenge_of_script(), spend.challenge_of_transaction())
        txid = self.node.sendrawtransaction(spend.tx.serialize().hex())
        block = self.generate(self.node, 1)[0]
        assert txid in self.node.getblock(block)["tx"]
        return COutPoint(int(txid, 16), 0)

    def check_hash_budget(self, original):
        # Measure the seven hashes in the node. Insert work after the counter that
        # leaves the rest of the script just enough budget, then one byte too little.
        prefix = ([OP_TOALTSTACK, OP_DROP, OP_SHA256, OP_DROP, OP_1, OP_SHA512]
                  + [OP_DUP, OP_CAT] * 7 + [OP_DUP, OP_SHA256, OP_DROP] * 14
                  + [OP_DROP, OP_FROMALTSTACK])
        extra = len(CScript(prefix))
        coin = self.fund(output_script(covenant_script(FIRST_COUNT, prefix)))
        self.generate(self.node, 1)
        output = CTxOut(AMOUNT - FEE, output_script(covenant_script(FIRST_COUNT + 1, prefix)))
        spend = Spend(FIRST_COUNT, coin, AMOUNT, [output], prefix=prefix)
        assert_equal(spend.challenge_of_script(), spend.challenge_of_transaction())
        # Both the current and next scripts grow by the size of the prefix.
        # The two extra witness items are the last variable hash input and padding.
        spend.stack[-1:-1] = [bytes(17), bytes(31)]
        budget = 100 * len(spend.tx.wit.vtxinwit[0].serialize())
        prefix_cost = (64 + 17) + (64 + 1) + 14 * (64 + 8192)
        used = budget - prefix_cost - 2 * extra
        original_budget = 100 * len(original.tx.wit.vtxinwit[0].serialize())
        self.log.info(f"The covenant uses {used} of its {original_budget} hashing budget")
        assert_equal((used, original_budget), (1842, 99_900))
        assert used * 50 < original_budget
        result = self.node.testmempoolaccept([spend.tx.serialize().hex()])[0]
        assert result["allowed"], result
        spend.stack[-3:-1] = [bytes(18), bytes(30)]
        self.refused(spend.tx, "PQ script exceeded its hashing budget")

    def run_test(self):
        self.node = self.nodes[0]
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, COINBASE_MATURITY + 10)

        def coin_of(count, amount):
            return CTxOut(amount, output_script(covenant_script(count)))
        first = FIRST_COUNT
        script = covenant_script(first)
        self.log.info(f"The script has {len(script)} bytes")
        coin = self.fund(output_script(script))
        self.generate(self.node, 1)
        elsewhere = CScript([OP_2, bytes(32)])
        next_coin = coin_of(first + 1, AMOUNT - FEE)

        self.log.info("Every other way to spend the coin is refused, by the mempool and in a block")
        pay_out = CScript([OP_0, bytes(20)])
        # The same counter, a counter two higher, a much higher one
        for count in (first, first + 2, first + 1000):
            self.refused_spend(Spend(first, coin, AMOUNT, [coin_of(count, AMOUNT - FEE)]))
        # Another amount: less than the rule says, a little more or less, all of it
        for amount in (AMOUNT - 2 * FEE, AMOUNT - FEE + 1, AMOUNT - FEE - 1):
            self.refused_spend(Spend(first, coin, AMOUNT, [coin_of(first + 1, amount)]))
        self.refused_spend(Spend(first, coin, AMOUNT, [coin_of(first + 1, AMOUNT)]), mempool=False)
        # Another script
        self.refused_spend(Spend(first, coin, AMOUNT, [CTxOut(AMOUNT - FEE, elsewhere)]))
        self.refused_spend(Spend(first, coin, AMOUNT, [CTxOut(AMOUNT - FEE, pay_out)]))
        # A second output, with the first one as it has to be, or smaller
        self.refused_spend(Spend(first, coin, AMOUNT, [next_coin, CTxOut(FEE, elsewhere)]), mempool=False)
        self.refused_spend(Spend(first, coin, AMOUNT, [coin_of(first + 1, AMOUNT - 3 * FEE), CTxOut(FEE, elsewhere)]))
        # The output of the rule in the second place
        self.refused_spend(Spend(first, coin, AMOUNT, [CTxOut(FEE, elsewhere), coin_of(first + 1, AMOUNT - 2 * FEE)]))

        # The rest of the script, as the witness claims it: a script that pays anywhere. The
        # output is made for that claim, so the hash of the outputs fits; the hash of the spent
        # scripts does not.
        other_rest = bytes(CScript([OP_DROP, OP_TRUE]))
        claimed_output = CTxOut(AMOUNT - FEE, CScript([OP_2, sha256(bytes([4]) + number4(first + 1) + other_rest)]))
        self.refused_spend(Spend(first, coin, AMOUNT, [claimed_output], claimed_rest=other_rest))

        # A second input, after the coin or before it: the list of spent scripts then has two
        # scripts, not this one alone.
        anyone_script = CScript([OP_TRUE])
        helper_out = CTxOut(FEE * 10, output_script(anyone_script))
        helper = (self.fund(helper_out.scriptPubKey, amount=FEE * 10), helper_out, anyone_script)
        # The strongest form: the first input is a coin of a script that begins as this one, with the
        # same counter, and goes on as its maker likes. The witness claims that rest, and the output
        # is made for it. If the script took the first spent script for its own, the coin would be gone.
        bait_script = CScript(bytes([4]) + number4(first) + other_rest)
        bait_out = CTxOut(FEE * 10, output_script(bait_script))
        bait = (self.fund(bait_out.scriptPubKey, amount=FEE * 10), bait_out, bait_script)
        self.generate(self.node, 1)
        self.refused_spend(Spend(first, coin, AMOUNT, [next_coin], more_inputs=[helper]))
        self.refused_spend(Spend(first, coin, AMOUNT, [coin_of(first + 1, AMOUNT + FEE * 9)], more_inputs=[helper]))
        self.refused_spend(Spend(first, coin, AMOUNT, [next_coin], inputs_before=[helper]))
        self.refused_spend(Spend(first, coin, AMOUNT, [claimed_output], claimed_rest=other_rest, inputs_before=[bait]))
        self.refused_spend(Spend(first, coin, AMOUNT, [claimed_output], claimed_rest=other_rest, more_inputs=[bait]))
        # The two other coins are spendable as the test thinks: only the rule of the coin stood against these.
        check = CTransaction()
        check.version = 2
        check.vin = [CTxIn(helper[0]), CTxIn(bait[0])]
        check.vout = [CTxOut(FEE * 19, pay_out)]
        check.wit.vtxinwit = [CTxInWitness(), CTxInWitness()]
        check.wit.vtxinwit[0].scriptWitness.stack = [bytes(anyone_script)]
        check.wit.vtxinwit[1].scriptWitness.stack = [bytes(bait_script)]
        assert self.node.testmempoolaccept([check.serialize().hex()], 0)[0]["allowed"]

        # A witness that does not say what the script computes: the wrong challenge prefix
        good = Spend(first, coin, AMOUNT, [next_coin])
        bad = Spend(first, coin, AMOUNT, [next_coin])
        bad.stack[0] = bytes([bad.stack[0][0] ^ 1]) + bad.stack[0][1:]
        self.refused(bad.tx, EQUAL_ERROR)
        # A lock time for which the challenge does not end with 01
        bad = Spend(first, coin, AMOUNT, [next_coin])
        bad.tx.nLockTime += 1
        assert bad.challenge_of_transaction()[-1] != 1
        self.refused(bad.tx)
        # The amount in the witness is not the amount of the coin
        bad = Spend(first, coin, AMOUNT, [next_coin])
        bad.stack[3] = number4(AMOUNT + 1)
        self.refused(bad.tx, EQUAL_ERROR)

        self.log.info("The one way: the same script with the next counter, the amount less the fee")
        result = self.node.testmempoolaccept([good.tx.serialize().hex()], 0)[0]
        assert result["allowed"], result
        self.log.info(f"The spend has {result['vsize']} virtual bytes, lock time {good.tx.nLockTime}")
        coin = self.accepted(good)
        assert_equal(self.node.gettxout(f"{coin.hash:064x}", 0)["scriptPubKey"]["hex"], next_coin.scriptPubKey.hex())

        self.log.info("The new coin has the rule of the old one, with its own counter and amount")
        second = first + 1
        amount = AMOUNT - FEE
        # What was the one way for the first coin is refused for this one
        self.refused_spend(Spend(second, coin, amount, [coin_of(second, amount - FEE)]))
        self.refused_spend(Spend(second, coin, amount, [next_coin]), mempool=False)
        self.refused_spend(Spend(second, coin, amount, [CTxOut(amount - FEE, elsewhere)]))
        coin = self.accepted(Spend(second, coin, amount, [coin_of(second + 1, amount - FEE)]))
        coin = self.accepted(Spend(second + 1, coin, amount - FEE, [coin_of(second + 2, amount - 2 * FEE)]))
        assert_equal(self.node.gettxout(f"{coin.hash:064x}", 0)["value"] * COIN, AMOUNT - 3 * FEE)
        assert_equal(self.node.gettxout(f"{coin.hash:064x}", 0)["scriptPubKey"]["hex"], coin_of(first + 3, 0).scriptPubKey.hex())
        self.check_hash_budget(good)


if __name__ == '__main__':
    QuantumCovenantTest(__file__).main()
