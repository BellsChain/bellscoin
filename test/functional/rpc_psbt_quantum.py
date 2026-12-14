#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""PSBTs of post-quantum scripts whose keys are held by more than one signer.

Each signer adds the signature of its key to the PSBT as a proprietary input
record (identifier "bells", subtype 1). The finalizer builds the witness from
these records. The signers work one after the other or side by side.
"""

from decimal import Decimal
from itertools import combinations, product

from test_framework.descriptors import descsum_create
from test_framework.script import (
    CScript,
    hash160,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

SEED_A = "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f"
SEED_B = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f"
KEY_A = f"pqhdseed({SEED_A})/10002h/1h/9h/0h/0h/0h"  # ML-DSA-44
KEY_B = f"pqhdseed({SEED_B})/10002h/1h/7h/0h/0h/0h"  # Falcon-512
KEY_C = f"pqhdseed({SEED_A})/10002h/1h/11h/0h/0h/0h"  # ML-DSA-87
XPRV = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK"
SIGHASH_MISMATCH = "Specified sighash value does not match value stored in PSBT"


class PSBTQuantumTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.uses_wallet = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def new_wallet(self, name, descriptors):
        self.nodes[0].createwallet(wallet_name=name, blank=True)
        wallet = self.nodes[0].get_wallet_rpc(name)
        for result in wallet.importdescriptors([{"desc": desc, "timestamp": "now"} for desc in descriptors]):
            assert_equal(result["success"], True)
        return wallet

    def fund(self, address, count=1):
        """Coins of 1 at the address."""
        coins = []
        for _ in range(count):
            txid = self.miner.send(outputs=[{address: 1}], fee_rate=25)["txid"]
            coins += [{"txid": txid, "vout": out["n"]} for out in self.nodes[0].getrawtransaction(txid, True)["vout"] if out["scriptPubKey"].get("address") == address]
        self.generatetoaddress(self.nodes[0], 1, self.sink)
        assert_equal(len(coins), count)
        return coins

    def unsigned(self, wallet, coin, version=2):
        """A PSBT that spends the coin to an address outside the wallets, as the wallet makes it."""
        return wallet.walletcreatefundedpsbt([coin], [{self.sink: 1}], 0, {"subtractFeeFromOutputs": [0], "add_inputs": False, "fee_rate": 25}, psbt_version=version)["psbt"]

    def public_key(self, key):
        """The key as it stands in a script, read from the script of a single-key descriptor in a PSBT."""
        self.key_wallets += 1
        desc = descsum_create(f"qsh(pk({key}))")
        wallet = self.new_wallet(f"key{self.key_wallets}", [desc])
        (coin,) = self.fund(self.nodes[0].deriveaddresses(desc)[0])
        script = self.nodes[0].decodepsbt(self.unsigned(wallet, coin))["inputs"][0]["witness_script"]["hex"]
        pubkey, _ = list(CScript(bytes.fromhex(script)))
        return pubkey.hex()

    def signatures(self, psbt):
        """The keys that the first input of the PSBT has a signature record for."""
        (psbt_input,) = self.nodes[0].decodepsbt(psbt)["inputs"]
        assert "proprietary" not in psbt_input
        return sorted(psbt_input.get("quantum_signatures", {}))

    def accepted(self, tx_hex, coin):
        txid = self.nodes[0].sendrawtransaction(tx_hex)
        self.generatetoaddress(self.nodes[0], 1, self.sink)
        tx = self.nodes[0].getrawtransaction(txid, True, self.nodes[0].getbestblockhash())
        assert_equal(tx["confirmations"], 1)
        assert_equal((tx["vin"][0]["txid"], tx["vin"][0]["vout"]), (coin["txid"], coin["vout"]))
        return tx

    def check_analysis(self, psbt, role):
        analysis = self.nodes[0].analyzepsbt(psbt)
        assert_equal(analysis["next"], role)
        assert_equal(analysis["inputs"][0]["next"], role)
        assert_equal(analysis["inputs"][0]["is_final"], role == "extractor")
        assert analysis["estimated_feerate"] > 0
        return analysis["estimated_vsize"]

    def test_signer_estimates(self):
        self.log.info("Compare wallet and external signing estimates for PQ and hybrid inputs")
        node = self.nodes[0]
        node.createwallet(wallet_name="local")
        wallet = node.get_wallet_rpc("local")
        for kind, scheme in product(("quantum", "quantum-hybrid"), ("falcon-512", "falcon-1024", "ml-dsa-44")):
            (coin,) = self.fund(wallet.getnewaddress("", kind, scheme))
            for version in (0, 2):
                funded = wallet.walletcreatefundedpsbt(
                    [coin], [{self.sink: Decimal("0.4")}], options={"add_inputs": False, "fee_rate": 25}, psbt_version=version,
                )
                packet = funded["psbt"]
                local = node.analyzepsbt(packet)
                assert_equal(local["estimated_vsize"] * 25, funded["fee"] * 100_000_000)
                assert_equal(local["estimated_feerate"], Decimal("0.00025000"))
                assert_equal(local, node.analyzepsbt(packet, False))
                external = node.analyzepsbt(packet, use_max_pq_sig=True)
                assert_equal(external["fee"], local["fee"])
                assert_equal(external["inputs"], local["inputs"])
                if scheme.startswith("falcon"):
                    assert external["estimated_feerate"] < local["estimated_feerate"]

                signed = wallet.walletprocesspsbt(packet, finalize=False)["psbt"]
                final = node.finalizepsbt(signed, extract=False)["psbt"]
                tx = node.decoderawtransaction(node.finalizepsbt(final)["hex"])
                for stage in (signed, final):
                    analysis = node.analyzepsbt(stage)
                    assert_equal(analysis["estimated_vsize"], tx["vsize"])
                    assert_equal(analysis, node.analyzepsbt(stage, True))

                # Replace only the signatures. The CompactSize lengths keep the
                # same width at both limits. PQ sizes below exclude the hash byte.
                witness = tx["vin"][0]["txinwitness"]
                base = tx["weight"] - sum(len(item) // 2 for item in witness[:-1])
                wallet_max, external_max = {"falcon-512": (666, 752), "falcon-1024": (1280, 1462), "ml-dsa-44": (2420, 2420)}[scheme]
                for estimate, pq_max, ec_max in [(local, wallet_max, 71), (external, external_max, 72)]:
                    weight = base + pq_max + 1 + (ec_max if kind == "quantum-hybrid" else 0)
                    assert_equal(estimate["estimated_vsize"], (weight + 3) // 4)

    def test_mixed_estimates(self, pub_a, pub_b):
        self.log.info("Estimate a 2-of-3 spend for any signer pair in either key order")
        node = self.nodes[0]
        keys = [KEY_B, KEY_A, KEY_C]
        pubs = [pub_b, pub_a, self.public_key(KEY_C)]
        for order in [(0, 1, 2), (2, 1, 0)]:
            wallets = []
            for owner in range(3):
                args = ",".join(keys[i] if i == owner else pubs[i] for i in order)
                desc = descsum_create(f"qsh(multi(2,{args}))")
                wallets.append(self.new_wallet(f"mixed{order[0]}_{owner}", [desc]))
            (coin,) = self.fund(node.deriveaddresses(desc)[0])
            for version, mode in product((0, 2), ("ALL", "SINGLE|ANYONECANPAY")):
                psbt = self.unsigned(wallets[0], coin, version)
                estimate = self.check_analysis(psbt, "signer")
                partials = [w.walletprocesspsbt(psbt, sighashtype=mode, finalize=False)["psbt"] for w in wallets]
                partial_sizes = [self.check_analysis(p, "signer") for p in partials]
                for i, j in combinations(range(3), 2):
                    combined = node.combinepsbt([partials[i], partials[j]])
                    final = node.finalizepsbt(combined, extract=False)["psbt"]
                    raw = node.finalizepsbt(final)["hex"]
                    assert node.testmempoolaccept([raw])[0]["allowed"]
                    actual = node.decoderawtransaction(raw)["vsize"]
                    assert_equal(self.check_analysis(combined, "finalizer"), actual)
                    assert_equal(self.check_analysis(final, "extractor"), actual)
                    assert min(estimate, partial_sizes[i], partial_sizes[j]) >= actual
                    if (i, j) == (1, 2):
                        # The two largest signatures are fixed-size ML-DSA.
                        assert_equal(estimate, actual)
                    if (i, j) == (0, 2):
                        # A first-position Falcon signature fixes one slot.
                        # In last position it may still be displaced by both ML-DSA keys.
                        assert_equal(partial_sizes[0], actual if order[0] == 0 else estimate)

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="miner")
        self.miner = node.get_wallet_rpc("miner")
        self.sink = self.miner.getnewaddress()
        for _ in range(12):  # in parts: one call for all of them is too long for a slow node
            self.generatetoaddress(node, 10, self.sink)
        self.key_wallets = 0
        self.test_signer_estimates()

        pub_a = self.public_key(KEY_A)
        pub_b = self.public_key(KEY_B)
        assert_equal((len(pub_a) // 2, pub_a[:2]), (1313, "09"))
        assert_equal((len(pub_b) // 2, pub_b[:2]), (898, "07"))
        self.test_mixed_estimates(pub_a, pub_b)

        self.log.info("2 of 2: each wallet has the secret of one key")
        multi_a = descsum_create(f"qsh(multi(2,{KEY_A},{pub_b}))")
        multi_b = descsum_create(f"qsh(multi(2,{pub_a},{KEY_B}))")
        a = self.new_wallet("a", [multi_a])
        b = self.new_wallet("b", [multi_b])
        address = node.deriveaddresses(multi_a)[0]
        assert_equal(node.deriveaddresses(multi_b)[0], address)
        in_turn, side_by_side, by_descriptor, other_order = self.fund(address, 4)

        self.log.info("One signer after the other")
        psbt = self.unsigned(a, in_turn)
        assert_equal(self.signatures(psbt), [])
        # Without signing nothing is added.
        assert_equal(self.signatures(a.walletprocesspsbt(psbt, False)["psbt"]), [])
        first = a.walletprocesspsbt(psbt)
        assert_equal(first["complete"], False)
        assert_equal(self.signatures(first["psbt"]), [pub_a])
        decoded = node.decodepsbt(first["psbt"])["inputs"][0]
        assert "final_scriptwitness" not in decoded
        assert "partial_signatures" not in decoded
        # An ML-DSA-44 signature with its hash type byte.
        assert_equal(len(decoded["quantum_signatures"][pub_a]) // 2, 2420 + 1)
        assert_equal(decoded["quantum_signatures"][pub_a][-2:], "01")
        analysis = node.analyzepsbt(first["psbt"])
        assert_equal(analysis["next"], "signer")
        assert_equal(analysis["inputs"][0]["missing"]["signatures"], [hash160(bytes.fromhex(pub_b)).hex()])
        # The same wallet once more: nothing new.
        assert_equal(a.walletprocesspsbt(first["psbt"])["psbt"], first["psbt"])
        second = b.walletprocesspsbt(first["psbt"])
        assert_equal(second["complete"], True)
        assert_equal(self.signatures(second["psbt"]), [])
        decoded = node.decodepsbt(second["psbt"])["inputs"][0]
        assert_equal(len(decoded["final_scriptwitness"]), 4)
        assert_equal(node.analyzepsbt(second["psbt"])["next"], "extractor")
        tx = self.accepted(second["hex"], in_turn)
        # The empty item, the signatures in the order of the keys, the script.
        witness = tx["vin"][0]["txinwitness"]
        assert_equal(witness[0], "")
        assert_equal(len(witness[1]) // 2, 2421)

        self.log.info("Side by side, then combined and finalized by the node")
        psbt = self.unsigned(b, side_by_side)
        from_a = a.walletprocesspsbt(psbt, finalize=False)
        from_b = b.walletprocesspsbt(psbt, finalize=False)
        assert_equal((from_a["complete"], from_b["complete"]), (False, False))
        assert_equal(self.signatures(from_a["psbt"]), [pub_a])
        assert_equal(self.signatures(from_b["psbt"]), [pub_b])
        assert_equal(node.finalizepsbt(from_a["psbt"])["complete"], False)
        combined = node.combinepsbt([from_b["psbt"], from_a["psbt"]])
        assert_equal(self.signatures(combined), sorted([pub_a, pub_b]))
        assert_equal(node.analyzepsbt(combined)["next"], "finalizer")
        final = node.finalizepsbt(combined)
        assert_equal(final["complete"], True)
        self.accepted(final["hex"], side_by_side)
        # The second signer does not finalize: both signatures stay in the PSBT.
        psbt = self.unsigned(a, other_order)
        both = a.walletprocesspsbt(b.walletprocesspsbt(psbt)["psbt"], finalize=False)
        assert_equal(self.signatures(both["psbt"]), sorted([pub_a, pub_b]))
        final = node.finalizepsbt(both["psbt"], False)
        assert_equal(final["complete"], True)
        assert_equal(self.signatures(final["psbt"]), [])
        self.accepted(node.finalizepsbt(final["psbt"])["hex"], other_order)

        self.log.info("Without a wallet: descriptorprocesspsbt")
        psbt = self.unsigned(a, by_descriptor)
        first = node.descriptorprocesspsbt(psbt=psbt, descriptors=[multi_b])
        assert_equal(first["complete"], False)
        assert_equal(self.signatures(first["psbt"]), [pub_b])
        second = node.descriptorprocesspsbt(psbt=first["psbt"], descriptors=[multi_a])
        assert_equal(second["complete"], True)
        self.accepted(second["hex"], by_descriptor)

        self.log.info("An ECDSA key and a PQ key in two wallets, with a hash type that is not the usual one")
        xpub = node.getdescriptorinfo(f"pkh({XPRV})")["descriptor"].split("(")[1].split(")")[0]
        hybrid_a = descsum_create(f"qsh(and({XPRV}/7/0,{pub_b}))")
        hybrid_b = descsum_create(f"qsh(and({xpub}/7/0,{KEY_B}))")
        ec = self.new_wallet("ec", [hybrid_a])
        pq = self.new_wallet("pq", [hybrid_b])
        address = node.deriveaddresses(hybrid_b)[0]
        assert_equal(node.deriveaddresses(hybrid_a)[0], address)
        usual, single = self.fund(address, 2)
        psbt = self.unsigned(pq, usual)
        first = ec.walletprocesspsbt(psbt)
        assert_equal(first["complete"], False)
        (ec_key,) = self.signatures(first["psbt"])
        assert_equal(len(ec_key) // 2, 33)
        # The signature of the ECDSA key of a PQ script is not kept as a partial signature of the usual kind.
        assert "partial_signatures" not in node.decodepsbt(first["psbt"])["inputs"][0]
        second = pq.walletprocesspsbt(first["psbt"])
        assert_equal(second["complete"], True)
        self.accepted(second["hex"], usual)

        psbt = self.unsigned(ec, single)
        first = pq.walletprocesspsbt(psbt, True, "SINGLE|ANYONECANPAY")
        assert_equal(first["complete"], False)
        assert_equal(self.signatures(first["psbt"]), [pub_b])
        decoded = node.decodepsbt(first["psbt"])["inputs"][0]
        assert_equal(decoded["sighash"], "SINGLE|ANYONECANPAY")
        assert_equal(decoded["quantum_signatures"][pub_b][-2:], "83")
        self.check_analysis(first["psbt"], "signer")
        # The second signer has to name the same hash type.
        assert_raises_rpc_error(-22, SIGHASH_MISMATCH, ec.walletprocesspsbt, first["psbt"])
        assert_raises_rpc_error(-22, SIGHASH_MISMATCH, ec.walletprocesspsbt, first["psbt"], True, "ALL")
        second = ec.walletprocesspsbt(first["psbt"], True, "SINGLE|ANYONECANPAY")
        assert_equal(second["complete"], True)
        tx = self.accepted(second["hex"], single)
        witness = tx["vin"][0]["txinwitness"]
        assert_equal(len(witness), 3)
        assert_equal([item[-2:] for item in witness[:2]], ["83", "83"])
        assert_equal(Decimal(tx["vout"][0]["value"]) < 1, True)


if __name__ == '__main__':
    PSBTQuantumTest(__file__).main()
