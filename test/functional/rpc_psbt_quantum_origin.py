#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The PSBT record that tells where a post-quantum key comes from.

A wallet writes, for each PQ key of its own in an input or an output, the id of
the seed and the path from it (proprietary record of the identifier "bells",
subtype 2). A signer that holds the seed and not the wallet finds its key by it
and knows its own change. The wallet never takes a path from a PSBT: it only
compares, and refuses a PSBT that says something else about one of its keys.

utxoupdatepsbt and descriptorprocesspsbt do the same with the descriptors they
are given. An ECDSA key of a PQ script has its BIP 32 record, a Schnorr key the
BIP 32 record of 32-byte keys.
"""

import re

from test_framework.address import program_to_witness
from test_framework.descriptors import descsum_create
from test_framework.key import ECKey, compute_xonly_pubkey
from test_framework.messages import sha256
from test_framework.psbt import PSBT, PSBT_IN_WITNESS_SCRIPT
from test_framework.script import CScript, OP_CHECKSIG
from test_framework.wallet_util import bytes_to_wif
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

SEED_A = "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f"
SEED_B = "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f"
PATH_A = "10002h/1h/9h/0h/0h/0h"  # ML-DSA-44
PATH_B = "10002h/1h/7h/0h/0h/0h"  # Falcon-512
RECORD = bytes([0xfc, 5]) + b"bells" + bytes([2])  # the key of an origin record without its key data
MISMATCH = "The PSBT names another origin for a PQ key than this wallet"
MISMATCH_DESCRIPTORS = "The PSBT names another origin for a PQ key than the descriptors"
TWO_ORIGINS = "PSBTs not compatible (two origins for one post-quantum key)"
NOT_VALID = "PSBTs not compatible (an origin record of a post-quantum key is not valid)"
OTHER_TRANSACTION = "PSBTs not compatible (different transactions)"


class PSBTQuantumOriginTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.uses_wallet = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def fund(self, addresses):
        txid = self.miner.sendmany("", {address: 1 for address in addresses})
        outputs = {out["scriptPubKey"]["address"]: out["n"] for out in self.nodes[0].getrawtransaction(txid, True)["vout"]}
        self.generatetoaddress(self.nodes[0], 1, self.sink)
        return [{"txid": txid, "vout": outputs[address]} for address in addresses]

    def spend(self, wallet, coins, bip32derivs=True):
        """A PSBT of the wallet that pays 0.4 to an address outside of it and has change."""
        return wallet.walletcreatefundedpsbt(coins, [{self.sink: 0.4}], 0, {"add_inputs": False, "fee_rate": 25}, bip32derivs)["psbt"]

    def origins(self, psbt):
        """The origin records of the inputs and of the outputs, as decodepsbt shows them."""
        decoded = self.nodes[0].decodepsbt(psbt)
        return ([i.get("quantum_origins", []) for i in decoded["inputs"]], [o.get("quantum_origins", []) for o in decoded["outputs"]])

    def expected(self, wallet, address, index):
        """The origin of the PQ key of an address of the wallet, from the descriptor of the address."""
        parent = wallet.getaddressinfo(address)["parent_desc"]
        seed_id, path = re.search(r"pqhd\(([0-9a-f]{64})\)((?:/[0-9]+h){5})/\*h", parent).groups()
        return {"seed_id": seed_id, "path": f"m{path}/{index}h"}

    def script_keys(self, decoded_entry):
        """The PQ keys in the witness script of a decoded input or output."""
        return [item.hex() for item in CScript(bytes.fromhex(decoded_entry["witness_script"]["hex"])) if isinstance(item, bytes) and len(item) > 800]

    def change_record(self, psbt, change, *, output=False):
        """The PSBT with the first origin record of its first input (or of the output that has one) changed."""
        p = PSBT.from_base64(psbt)
        maps = p.o if output else p.i[:1]
        for m in maps:
            for key in list(m.map):
                if isinstance(key, bytes) and key.startswith(RECORD):
                    new_key, new_value = change(key, m.map[key])
                    del m.map[key]
                    if new_key is not None:
                        m.map[new_key] = new_value
                    return p.to_base64()
        raise AssertionError("no origin record")

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="miner")
        self.miner = node.get_wallet_rpc("miner")
        self.sink = self.miner.getnewaddress()
        for _ in range(13):  # in parts: one call for all of them is too long for a slow node
            self.generatetoaddress(node, 10, self.sink)

        node.createwallet(wallet_name="w")
        w = node.get_wallet_rpc("w")
        first, second = w.getnewaddress("", "quantum"), w.getnewaddress("", "quantum")
        hybrid = w.getnewaddress("", "quantum-hybrid")
        coin_1, coin_2, coin_3, coin_4, coin_5, coin_h = self.fund([first, second] + [w.getnewaddress("", "quantum") for _ in range(3)] + [hybrid])

        self.log.info("The wallet writes the origin of each of its PQ keys, in inputs and in its change")
        psbt = self.spend(w, [coin_1, coin_2])
        decoded = node.decodepsbt(psbt)
        ins, outs = self.origins(psbt)
        for entry, address, index in ((decoded["inputs"][0], first, 0), (decoded["inputs"][1], second, 1)):
            (origin,) = entry["quantum_origins"]
            assert_equal([origin["pubkey"]], self.script_keys(entry))
            assert_equal({"seed_id": origin["seed_id"], "path": origin["path"]}, self.expected(w, address, index))
            assert "proprietary" not in entry
        assert_equal(len(outs), 2)
        (change_n,) = [n for n, out in enumerate(decoded["outputs"]) if out["script"]["address"] != self.sink]
        assert_equal(outs[1 - change_n], [])
        (change_origin,) = outs[change_n]
        change_address = decoded["outputs"][change_n]["script"]["address"]
        assert_equal(w.getaddressinfo(change_address)["ischange"], True)
        assert_equal({"seed_id": change_origin["seed_id"], "path": change_origin["path"]}, self.expected(w, change_address, 0))
        assert_equal([change_origin["pubkey"]], self.script_keys(decoded["outputs"][change_n]))
        # One seed for the wallet; the receiving and the change side differ in the fifth step
        assert_equal(change_origin["seed_id"], ins[0][0]["seed_id"])
        assert_equal(ins[0][0]["path"].split("/")[5], "0h")
        assert_equal(change_origin["path"].split("/")[5], "1h")
        assert "proprietary" not in decoded["outputs"][change_n]

        self.log.info("Not without the derivation paths, and added later when asked for")
        bare = self.spend(w, [coin_3], bip32derivs=False)
        assert_equal(self.origins(bare), ([[]], [[], []]))
        assert_equal(self.origins(w.walletprocesspsbt(psbt=bare, sign=False, bip32derivs=False)["psbt"]), ([[]], [[], []]))
        filled = w.walletprocesspsbt(psbt=bare, sign=False, bip32derivs=True)["psbt"]
        assert_equal([len(entry) for part in self.origins(filled) for entry in part].count(1), 2)
        # Filling twice changes nothing
        assert_equal(w.walletprocesspsbt(psbt=filled, sign=False, bip32derivs=True)["psbt"], filled)
        # Another wallet neither adds nor removes
        assert_equal(self.origins(self.miner.walletprocesspsbt(psbt=filled, sign=False, bip32derivs=True)["psbt"]), self.origins(filled))
        assert_equal(self.origins(self.miner.walletprocesspsbt(psbt=bare, sign=False, bip32derivs=True)["psbt"]), ([[]], [[], []]))

        self.log.info("A wallet without the seed writes the same records")
        export_path = node.datadir_path / "w_watchonly_export"
        w.exportwatchonlywallet(export_path)
        node.restorewallet("watch", export_path)
        watch = node.get_wallet_rpc("watch")
        assert_equal(watch.getwalletinfo()["private_keys_enabled"], False)
        assert_equal(self.origins(watch.walletprocesspsbt(psbt=bare, sign=False, bip32derivs=True)["psbt"]), self.origins(filled))

        self.log.info("With a signature the records stay; in a final input they are gone, as the other derivation paths")
        signed = w.walletprocesspsbt(psbt=filled, sign=True, bip32derivs=True, finalize=False)
        assert_equal(signed["complete"], False)
        signed_input = node.decodepsbt(signed["psbt"])["inputs"][0]
        assert_equal(len(signed_input["quantum_signatures"]), 1)
        assert_equal(signed_input["quantum_origins"], self.origins(filled)[0][0])
        final = w.walletprocesspsbt(psbt=filled)
        assert_equal(final["complete"], True)
        final_ins, final_outs = self.origins(final["psbt"])
        assert_equal(final_ins, [[]])
        assert_equal(final_outs, self.origins(filled)[1])
        assert "quantum_signatures" not in node.decodepsbt(final["psbt"])["inputs"][0]
        txid = node.sendrawtransaction(final["hex"])
        self.generatetoaddress(node, 1, self.sink)
        assert_equal(w.gettransaction(txid)["confirmations"], 1)

        self.log.info("A PSBT that says something else about a key of the wallet is refused")
        good = self.spend(w, [coin_4])

        def other_index(key, value):
            return key, value[:-4] + bytes([value[-4] ^ 1]) + value[-3:]

        def other_seed(key, value):
            return key, bytes([value[0] ^ 1]) + value[1:]

        def short_value(key, value):
            return key, value[:-1]

        for change in (other_index, other_seed, short_value):
            for output in (False, True):
                bad = self.change_record(good, change, output=output)
                for sign in (False, True):
                    for derivs in (False, True):
                        assert_raises_rpc_error(-25, MISMATCH, w.walletprocesspsbt, psbt=bad, sign=sign, bip32derivs=derivs)
                assert_raises_rpc_error(-25, MISMATCH, watch.walletprocesspsbt, psbt=bad, sign=False)
                # Two PSBTs that differ in it are not combined, in either order, and the error says why
                why = NOT_VALID if change is short_value else TWO_ORIGINS
                assert_raises_rpc_error(-8, why, node.combinepsbt, [good, bad])
                assert_raises_rpc_error(-8, why, node.combinepsbt, [bad, good])
                assert_raises_rpc_error(-8, why, node.combinepsbt, [good, good, bad])
                # A wallet that does not hold the key has nothing to compare with
                self.miner.walletprocesspsbt(psbt=bad, sign=False)
        # A record that is not a valid origin is shown as an unknown proprietary record
        broken_input = node.decodepsbt(self.change_record(good, short_value))["inputs"][0]
        assert "quantum_origins" not in broken_input
        assert_equal([(p["identifier"], p["subtype"]) for p in broken_input["proprietary"]], [(b"bells".hex(), 2)])
        # and it stands in the way of a combination also where both PSBTs have it
        broken = self.change_record(good, short_value)
        assert_raises_rpc_error(-8, NOT_VALID, node.combinepsbt, [broken, broken])
        # PSBTs of two transactions: the reason is that, whatever their records say
        other_tx = self.change_record(self.spend(w, [coin_5]), other_index)
        assert_raises_rpc_error(-8, OTHER_TRANSACTION, node.combinepsbt, [good, other_tx])
        assert_raises_rpc_error(-8, OTHER_TRANSACTION, node.combinepsbt, [other_tx, good])
        assert_raises_rpc_error(-8, OTHER_TRANSACTION, node.combinepsbt, [good, self.spend(w, [coin_5])])
        # also where they spend the same coin, so that one key has two origins in them
        same_coin = w.walletcreatefundedpsbt([coin_4], [{self.sink: 0.3}], 0, {"add_inputs": False, "fee_rate": 25})["psbt"]
        assert_equal(self.origins(same_coin)[0], self.origins(good)[0])
        same_coin = self.change_record(same_coin, other_index)
        assert_raises_rpc_error(-8, OTHER_TRANSACTION, node.combinepsbt, [good, same_coin])
        assert_raises_rpc_error(-8, OTHER_TRANSACTION, node.combinepsbt, [same_coin, good])
        # Without the record the wallet writes it again, and the good PSBT is still good
        removed = self.change_record(good, lambda key, value: (None, None))
        assert_equal(self.origins(removed)[0], [[]])
        assert_equal(w.walletprocesspsbt(psbt=removed, sign=False)["psbt"], good)
        assert_equal(node.combinepsbt([removed, good]), good)
        assert_equal(node.combinepsbt([good, removed]), good)
        assert_equal(w.walletprocesspsbt(psbt=good)["complete"], True)

        self.log.info("A record for a key that is not in the script is kept and does no harm")
        foreign = PSBT.from_base64(self.spend(w, [coin_5]))
        donor = PSBT.from_base64(good)
        (foreign_key,) = [key for key in donor.i[0].map if isinstance(key, bytes) and key.startswith(RECORD)]
        foreign.i[0].map[foreign_key] = donor.i[0].map[foreign_key]
        with_foreign = foreign.to_base64()
        assert_equal(len(self.origins(with_foreign)[0][0]), 2)
        processed = w.walletprocesspsbt(psbt=with_foreign, finalize=False)
        assert_equal(len(self.origins(processed["psbt"])[0][0]), 2)
        assert_equal(w.walletprocesspsbt(psbt=with_foreign)["complete"], True)

        self.log.info("The combined address type: the PQ key has the record, the ECDSA key its BIP 32 path")
        hybrid_psbt = self.spend(w, [coin_h])
        hybrid_input = node.decodepsbt(hybrid_psbt)["inputs"][0]
        (hybrid_origin,) = hybrid_input["quantum_origins"]
        assert_equal([hybrid_origin["pubkey"]], self.script_keys(hybrid_input))
        assert_equal(hybrid_origin["seed_id"], ins[0][0]["seed_id"])
        assert_equal(hybrid_origin["path"].split("/")[1], "10003h")
        (ec_origin,) = hybrid_input["bip32_derivs"]
        assert ec_origin["pubkey"] in hybrid_input["witness_script"]["hex"]
        # and the same for its change
        (hybrid_change,) = [out for out in node.decodepsbt(hybrid_psbt)["outputs"] if out["script"]["address"] != self.sink]
        assert_equal((len(hybrid_change["quantum_origins"]), len(hybrid_change["bip32_derivs"])), (1, 1))
        assert_equal(hybrid_change["quantum_origins"][0]["path"].split("/")[5], "1h")
        # Without the derivation paths neither is written
        bare_hybrid = node.decodepsbt(self.spend(w, [coin_h], bip32derivs=False))
        for entry in bare_hybrid["inputs"] + bare_hybrid["outputs"]:
            assert "quantum_origins" not in entry and "bip32_derivs" not in entry
        assert_equal(w.walletprocesspsbt(psbt=hybrid_psbt)["complete"], True)

        self.log.info("Two wallets with a key each: every wallet writes the origin of its own key only")
        key_a, key_b = f"pqhdseed({SEED_A})/{PATH_A}", f"pqhdseed({SEED_B})/{PATH_B}"
        pubs = {}
        for name, key in (("ka", key_a), ("kb", key_b)):
            node.createwallet(wallet_name=name, blank=True)
            single = node.get_wallet_rpc(name)
            desc = descsum_create(f"qsh(pk({key}))")
            assert_equal(single.importdescriptors([{"desc": desc, "timestamp": "now"}])[0]["success"], True)
            (coin,) = self.fund([node.deriveaddresses(desc)[0]])
            single_psbt = single.walletcreatefundedpsbt([coin], [{self.sink: 1}], 0, {"subtractFeeFromOutputs": [0], "add_inputs": False, "fee_rate": 25})["psbt"]
            ((origin,),) = self.origins(single_psbt)[0]
            pubs[name] = origin
        # A key with a fixed path: the six steps of the descriptor
        assert_equal(pubs["ka"]["path"], "m/" + PATH_A)
        assert_equal(pubs["kb"]["path"], "m/" + PATH_B)
        assert pubs["ka"]["seed_id"] != pubs["kb"]["seed_id"]
        multi = {"a": descsum_create(f"qsh(multi(2,{key_a},{pubs['kb']['pubkey']}))"), "b": descsum_create(f"qsh(multi(2,{pubs['ka']['pubkey']},{key_b}))")}
        wallets = {}
        for name, desc in multi.items():
            node.createwallet(wallet_name=name, blank=True)
            wallets[name] = node.get_wallet_rpc(name)
            assert_equal(wallets[name].importdescriptors([{"desc": desc, "timestamp": "now"}])[0]["success"], True)
        (multi_coin,) = self.fund([node.deriveaddresses(multi["a"])[0]])
        from_a = wallets["a"].walletcreatefundedpsbt([multi_coin], [{self.sink: 1}], 0, {"subtractFeeFromOutputs": [0], "add_inputs": False, "fee_rate": 25})["psbt"]
        assert_equal(self.origins(from_a)[0], [[pubs["ka"]]])
        from_b = wallets["b"].walletprocesspsbt(psbt=from_a, sign=False)["psbt"]
        both = sorted([pubs["ka"], pubs["kb"]], key=lambda origin: origin["pubkey"])
        assert_equal(sorted(self.origins(from_b)[0][0], key=lambda origin: origin["pubkey"]), both)
        only_b = wallets["b"].walletprocesspsbt(psbt=self.change_record(from_a, lambda key, value: (None, None)), sign=False)["psbt"]
        assert_equal(self.origins(only_b)[0], [[pubs["kb"]]])
        combined = node.combinepsbt([from_a, only_b])
        assert_equal(sorted(self.origins(combined)[0][0], key=lambda origin: origin["pubkey"]), both)
        signed_a = wallets["a"].walletprocesspsbt(psbt=combined)["psbt"]
        done = wallets["b"].walletprocesspsbt(psbt=signed_a)
        assert_equal(done["complete"], True)
        node.sendrawtransaction(done["hex"])

        self.log.info("Without a wallet: utxoupdatepsbt and descriptorprocesspsbt write the origins that their descriptors give")
        with_seed = descsum_create(f"qsh(pk({key_a}))")
        with_key = descsum_create(f"qsh(pk({pubs['ka']['pubkey']}))")
        with_seed_id = descsum_create(f"qsh(pk(pqhd({pubs['ka']['seed_id']})/{PATH_A}))")
        address_a = node.deriveaddresses(with_seed)[0]
        assert_equal(node.deriveaddresses(with_key)[0], address_a)
        (coin_a,) = self.fund([address_a])
        # It pays to the same script, as change does
        created = node.createpsbt([coin_a], [{address_a: 0.5}, {self.sink: 0.4999}])
        assert_equal(self.origins(created), ([[]], [[], []]))
        updated = node.utxoupdatepsbt(created, [with_seed])
        updated_decoded = node.decodepsbt(updated)
        assert_equal(self.origins(updated), ([[pubs["ka"]]], [[pubs["ka"]], []]))
        assert_equal(self.script_keys(updated_decoded["inputs"][0]), [pubs["ka"]["pubkey"]])
        assert_equal(self.script_keys(updated_decoded["outputs"][0]), [pubs["ka"]["pubkey"]])
        assert "quantum_signatures" not in updated_decoded["inputs"][0]
        assert_equal(node.utxoupdatepsbt(updated, [with_seed]), updated)
        # The key alone gives the script and no origin; no descriptor gives neither
        from_key = node.decodepsbt(node.utxoupdatepsbt(created, [with_key]))
        assert_equal(self.script_keys(from_key["inputs"][0]), [pubs["ka"]["pubkey"]])
        assert "quantum_origins" not in from_key["inputs"][0] and "quantum_origins" not in from_key["outputs"][0]
        assert "witness_script" not in node.decodepsbt(node.utxoupdatepsbt(created))["inputs"][0]
        # The id of a seed without the seed gives no key outside of a wallet (only a wallet has stored the keys)
        assert_raises_rpc_error(-5, "Cannot derive script without private keys", node.utxoupdatepsbt, created, [with_seed_id])
        # What a wallet writes for the same key is the same record
        ka = node.get_wallet_rpc("ka")
        assert_equal(self.origins(ka.walletprocesspsbt(psbt=created, sign=False)["psbt"]), self.origins(updated))

        processed = node.descriptorprocesspsbt(psbt=created, descriptors=[with_seed], finalize=False)
        assert_equal(processed["complete"], False)
        processed_input = node.decodepsbt(processed["psbt"])["inputs"][0]
        assert_equal(list(processed_input["quantum_signatures"]), [pubs["ka"]["pubkey"]])
        assert_equal(self.origins(processed["psbt"]), self.origins(updated))
        # not without the derivation paths; added by a later call, also for the key that has its signature
        without = node.descriptorprocesspsbt(psbt=created, descriptors=[with_seed], bip32derivs=False, finalize=False)["psbt"]
        assert_equal(self.origins(without), ([[]], [[], []]))
        assert_equal(len(node.decodepsbt(without)["inputs"][0]["quantum_signatures"]), 1)
        assert_equal(self.origins(node.utxoupdatepsbt(without, [with_seed])), self.origins(updated))
        final = node.descriptorprocesspsbt(psbt=updated, descriptors=[with_seed])
        assert_equal(final["complete"], True)
        assert_equal(self.origins(final["psbt"]), ([[]], [[pubs["ka"]], []]))
        assert_equal(node.testmempoolaccept([final["hex"]])[0]["allowed"], True)

        self.log.info("They refuse a PSBT that says something else than their descriptors")
        for change in (other_index, other_seed):
            for output in (False, True):
                bad = self.change_record(updated, change, output=output)
                assert_raises_rpc_error(-25, MISMATCH_DESCRIPTORS, node.utxoupdatepsbt, bad, [with_seed])
                for derivs in (False, True):
                    assert_raises_rpc_error(-25, MISMATCH_DESCRIPTORS, node.descriptorprocesspsbt, psbt=bad, descriptors=[with_seed], bip32derivs=derivs)
                # Descriptors that say nothing about the key have nothing to compare with
                assert_equal(node.utxoupdatepsbt(bad, [with_key]), bad)
                node.utxoupdatepsbt(bad)
                node.descriptorprocesspsbt(psbt=bad, descriptors=[multi["b"]])
        # A record that is no origin is not compared, as in the wallet of another key
        node.utxoupdatepsbt(self.change_record(updated, short_value), [with_key])

        self.log.info("The combined form with descriptors: the record of the PQ key and the BIP 32 path of the ECDSA key")
        ec = ECKey()
        ec.generate()
        ec_pub = ec.get_pubkey().get_bytes().hex()
        hybrid_path = "10003h/1h/9h/0h/0h/4h"
        hybrid_desc = descsum_create(f"qsh(and([a1b2c3d4/84h/1h/0h/0/6]{ec_pub},pqhdseed({SEED_A})/{hybrid_path}))")
        (hybrid_coin,) = self.fund([node.deriveaddresses(hybrid_desc)[0]])
        hybrid_updated = node.decodepsbt(node.utxoupdatepsbt(node.createpsbt([hybrid_coin], [{self.sink: 0.999}]), [hybrid_desc]))["inputs"][0]
        (hybrid_pq,) = hybrid_updated["quantum_origins"]
        assert_equal((hybrid_pq["seed_id"], hybrid_pq["path"]), (pubs["ka"]["seed_id"], "m/" + hybrid_path))
        assert_equal(hybrid_updated["bip32_derivs"], [{"pubkey": ec_pub, "master_fingerprint": "a1b2c3d4", "path": "m/84h/1h/0h/0/6"}])

        self.log.info("A Schnorr key in a PQ script: its origin is the BIP 32 record of 32-byte keys, without leaves")
        schnorr = ECKey()
        schnorr.generate()
        xonly = compute_xonly_pubkey(schnorr.get_bytes())[0]
        schnorr_script = CScript([xonly, OP_CHECKSIG])
        (schnorr_coin,) = self.fund([program_to_witness(2, sha256(schnorr_script))])
        # No descriptor describes this script: the creator of the PSBT gives it
        with_script = PSBT.from_base64(node.utxoupdatepsbt(node.createpsbt([schnorr_coin], [{self.sink: 0.999}])))
        with_script.i[0].map[PSBT_IN_WITNESS_SCRIPT] = bytes(schnorr_script)
        with_script = with_script.to_base64()
        key_origin = "[d34db33f/86h/1h/0h/0/3]"
        schnorr_secret = descsum_create(f"pk({key_origin}{bytes_to_wif(schnorr.get_bytes())})")
        schnorr_public = descsum_create(f"pk({key_origin}{schnorr.get_pubkey().get_bytes().hex()})")
        expected_record = [{"pubkey": xonly.hex(), "master_fingerprint": "d34db33f", "path": "m/86h/1h/0h/0/3", "leaf_hashes": []}]
        only_origin = node.decodepsbt(node.utxoupdatepsbt(with_script, [schnorr_public]))["inputs"][0]
        assert_equal(only_origin["taproot_bip32_derivs"], expected_record)
        assert "quantum_signatures" not in only_origin and "bip32_derivs" not in only_origin
        assert "taproot_bip32_derivs" not in node.decodepsbt(node.utxoupdatepsbt(with_script))["inputs"][0]
        schnorr_signed = node.descriptorprocesspsbt(psbt=with_script, descriptors=[schnorr_secret], finalize=False)
        schnorr_input = node.decodepsbt(schnorr_signed["psbt"])["inputs"][0]
        assert_equal(schnorr_input["taproot_bip32_derivs"], expected_record)
        assert_equal(list(schnorr_input["quantum_signatures"]), [xonly.hex()])
        no_derivs = node.decodepsbt(node.descriptorprocesspsbt(psbt=with_script, descriptors=[schnorr_secret], bip32derivs=False, finalize=False)["psbt"])["inputs"][0]
        assert "taproot_bip32_derivs" not in no_derivs
        assert_equal(list(no_derivs["quantum_signatures"]), [xonly.hex()])
        schnorr_final = node.descriptorprocesspsbt(psbt=schnorr_signed["psbt"], descriptors=[schnorr_secret])
        assert_equal(schnorr_final["complete"], True)
        node.sendrawtransaction(schnorr_final["hex"])

        self.log.info("The help of the commands says so")
        for command in (w.help("walletprocesspsbt"), w.help("walletcreatefundedpsbt"), node.help("descriptorprocesspsbt"), node.help("utxoupdatepsbt")):
            assert "origins of post-quantum keys (seed id and path)" in command


if __name__ == '__main__':
    PSBTQuantumOriginTest(__file__).main()
