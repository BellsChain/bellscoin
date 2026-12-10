#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The signature scheme of the PQ addresses of a wallet.

An address type has the scheme of its active descriptor. getnewaddress and
getrawchangeaddress take a scheme for one address; setquantumscheme changes the
scheme of the address type. Descriptors of other schemes come from the same seed.
"""

import re

from test_framework.descriptors import descsum_create
from test_framework.quantum_wallet import create_wallet_without_quantum_keys
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet

SEED = "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
COIN = 100_000_000
PASSPHRASE = "a passphrase"
ALL_SCHEMES = '"falcon-512", "falcon-1024", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"'
PREFIX = {"falcon-512": "07", "falcon-1024": "08", "ml-dsa-44": "09", "ml-dsa-65": "0a", "ml-dsa-87": "0b"}
NOT_OWN = "The active %s descriptor of the address type %s is not one that the wallet made, so a descriptor of another scheme cannot be derived from it"
UNLOCK = "Error: Please enter the wallet passphrase with walletpassphrase first."


class WalletQuantumSchemesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [["-keypool=3"]]
        self.uses_wallet = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def fund(self, address, sats):
        script_pubkey = bytes.fromhex(self.nodes[0].validateaddress(address)["scriptPubKey"])
        self.funder.send_to(from_node=self.nodes[0], scriptPubKey=script_pubkey, amount=sats)
        self.generate(self.nodes[0], 1)

    def quantum_descriptors(self, wallet, private=False):
        return {d["desc"]: d for d in wallet.listdescriptors(private)["descriptors"] if d["desc"].startswith("qsh(")}

    def active(self, wallet):
        return sorted(d for d, entry in self.quantum_descriptors(wallet).items() if entry["active"])

    def in_use(self, wallet):
        """The PQ address types of getwalletinfo as {(type, internal): scheme}."""
        return {(e["address_type"], e["internal"]): e.get("scheme") for e in wallet.getwalletinfo()["quantum"]}

    def pq_key(self, wallet, address):
        """The PQ public key of an address of the wallet (the last key of its script)."""
        return wallet.getaddressinfo(address)["pubkeys"][-1]

    def run_test(self):
        node = self.nodes[0]
        self.funder = MiniWallet(node)
        outside = node.deriveaddresses(descsum_create("wpkh(tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B/7/0)"))[0]

        self.log.info("Without a PQ descriptor there is no scheme to choose")
        create_wallet_without_quantum_keys(node, "w")
        w = node.get_wallet_rpc("w")
        assert_equal(w.getwalletinfo()["quantum"], [])
        assert_raises_rpc_error(-12, "Error: No quantum addresses available.", w.getnewaddress, "", "quantum", "falcon-512")
        assert_raises_rpc_error(-12, "Error: No quantum-hybrid addresses available.", w.getrawchangeaddress, "quantum-hybrid", "falcon-512")
        assert_raises_rpc_error(-4, "The wallet has no active descriptor of a post-quantum address type. Create one with createwalletdescriptor", w.setquantumscheme, "falcon-512")
        assert_raises_rpc_error(-4, "The wallet has no active descriptor of the address type quantum-hybrid. Create one with createwalletdescriptor", w.setquantumscheme, "falcon-512", "quantum-hybrid")

        seed_id = w.createwalletdescriptor("quantum")["seedid"]
        w.createwalletdescriptor("quantum-hybrid")
        assert_equal(w.getwalletinfo()["quantum"], [{"address_type": t, "internal": i, "scheme": "ml-dsa-44", "seedid": seed_id} for t in ("quantum", "quantum-hybrid") for i in (False, True)])
        seed = re.search(r"pqhdseed\(([0-9a-f]{64})\)", list(self.quantum_descriptors(w, private=True))[0]).group(1)
        active_before = self.active(w)
        assert_equal(len(active_before), 4)

        def expected(scheme_number, change, index, purpose=10002):
            return node.deriveaddresses(descsum_create(f"qsh(pk(pqhdseed({seed})/{purpose}h/1h/{scheme_number}h/0h/{change}h/*h))"), [index, index])[0]

        self.log.info("getnewaddress with a scheme")
        # The scheme in use: the next address of the active descriptor.
        assert_equal(w.getnewaddress("", "quantum", "ml-dsa-44"), expected(9, 0, 0))
        assert_equal(w.getnewaddress("", "quantum"), expected(9, 0, 1))
        assert_equal(len(self.quantum_descriptors(w)), 4)
        # Another scheme: a descriptor of its own, for receiving only, which is not made active.
        assert_equal(w.getnewaddress("label of falcon", "quantum", "falcon-512"), expected(7, 0, 0))
        listed = self.quantum_descriptors(w)
        assert_equal(len(listed), 5)
        falcon = descsum_create(f"qsh(pk(pqhd({seed_id})/10002h/1h/7h/0h/0h/*h))")
        assert_equal((listed[falcon]["active"], listed[falcon]["next_index"]), (False, 1))
        assert_equal(self.active(w), active_before)
        assert_equal(w.getaddressinfo(expected(7, 0, 0))["labels"], ["label of falcon"])
        assert_equal(self.pq_key(w, expected(7, 0, 0))[:2], "07")
        # The next ones follow in each descriptor.
        assert_equal(w.getnewaddress("", "quantum", "Falcon512"), expected(7, 0, 1))
        assert_equal(w.getnewaddress(address_type="quantum", scheme="7"), expected(7, 0, 2))
        assert_equal(w.getnewaddress("", "quantum"), expected(9, 0, 2))
        assert_equal(len(self.quantum_descriptors(w)), 5)

        self.log.info("getrawchangeaddress with a scheme")
        assert_equal(w.getrawchangeaddress("quantum", "ml-dsa-44"), expected(9, 1, 0))
        change = w.getrawchangeaddress("quantum", "ml-dsa-65")
        assert_equal(change, expected(10, 1, 0))
        assert_equal(w.getaddressinfo(change)["ischange"], True)
        assert_equal(w.getrawchangeaddress("quantum", "ml-dsa-65"), expected(10, 1, 1))
        assert_equal(w.getrawchangeaddress("quantum"), expected(9, 1, 1))
        listed = self.quantum_descriptors(w)
        assert_equal(len(listed), 6)
        mldsa65_change = descsum_create(f"qsh(pk(pqhd({seed_id})/10002h/1h/10h/0h/1h/*h))")
        assert_equal((listed[mldsa65_change]["active"], listed[mldsa65_change]["next_index"]), (False, 2))

        self.log.info("quantum-hybrid with a scheme: the same secp256k1 keys, the PQ key of the scheme")
        hybrid_usual = w.getaddressinfo(w.getnewaddress("", "quantum-hybrid"))
        hybrid_falcon = w.getaddressinfo(w.getnewaddress("", "quantum-hybrid", "falcon-1024"))
        assert_equal(hybrid_falcon["sigsrequired"], 2)
        assert_equal([len(key) // 2 for key in hybrid_falcon["pubkeys"]], [33, 1794])
        assert_equal(hybrid_falcon["pubkeys"][1][:2], "08")
        # Index 0 of both descriptors: the secp256k1 key is the same one.
        assert_equal(hybrid_falcon["pubkeys"][0], hybrid_usual["pubkeys"][0])
        assert_equal(len(w.gethdkeys()), 1)
        assert_equal(len(self.quantum_descriptors(w)), 7)
        assert_equal(self.active(w), active_before)

        self.log.info("What is refused")
        for bad in ("falcon", "dilithium2", "12", ""):
            assert_raises_rpc_error(-8, f"Unknown PQ scheme '{bad}'. Options are {ALL_SCHEMES}", w.getnewaddress, "", "quantum", bad)
            assert_raises_rpc_error(-8, f"Unknown PQ scheme '{bad}'. Options are {ALL_SCHEMES}", w.getrawchangeaddress, "quantum", bad)
            assert_raises_rpc_error(-8, f"Unknown PQ scheme '{bad}'. Options are {ALL_SCHEMES}", w.setquantumscheme, bad)
        for other in ("legacy", "p2sh-segwit", "bech32", "bech32m"):
            assert_raises_rpc_error(-8, "'scheme' is used for the address types quantum and quantum-hybrid only", w.getnewaddress, "", other, "falcon-512")
            assert_raises_rpc_error(-8, "'scheme' is used for the address types quantum and quantum-hybrid only", w.getrawchangeaddress, other, "falcon-512")
            assert_raises_rpc_error(-8, f"'{other}' is not a post-quantum address type", w.setquantumscheme, "falcon-512", other)
        # The address type of the wallet by default is not a PQ type.
        assert_raises_rpc_error(-8, "'scheme' is used for the address types quantum and quantum-hybrid only", w.getnewaddress, scheme="falcon-512")
        assert_raises_rpc_error(-5, "Unknown address type 'quantum2'", w.setquantumscheme, "falcon-512", "quantum2")
        assert_equal(len(self.quantum_descriptors(w)), 7)

        self.log.info("Coins at addresses of the other schemes are spent")
        for address in (expected(7, 0, 1), change, w.getnewaddress("", "quantum-hybrid", "falcon-1024")):
            self.fund(address, COIN // 10)
        coins = [{"txid": c["txid"], "vout": c["vout"]} for c in w.listunspent()]
        assert_equal(len(coins), 3)
        sent = w.sendall(recipients=[outside], inputs=coins, fee_rate=25)
        assert_equal(sent["complete"], True)
        self.generate(node, 1)
        assert_equal(w.gettransaction(sent["txid"])["confirmations"], 1)

        self.log.info("setquantumscheme changes the scheme of the address types")
        result = w.setquantumscheme("falcon-512")
        assert_equal([(e["address_type"], e["internal"], e["scheme"], e["changed"]) for e in result],
                     [(t, i, "falcon-512", True) for t in ("quantum", "quantum-hybrid") for i in (False, True)])
        # The receive descriptor of quantum was there; the three others were made.
        assert_equal(result[0]["desc"], falcon)
        assert_equal(result[1]["desc"], descsum_create(f"qsh(pk(pqhd({seed_id})/10002h/1h/7h/0h/1h/*h))"))
        listed = self.quantum_descriptors(w)
        assert_equal(len(listed), 10)
        assert_equal(self.active(w), sorted(e["desc"] for e in result))
        assert_equal([listed[d]["active"] for d in active_before], [False] * 4)
        assert_equal(self.in_use(w), {(t, i): "falcon-512" for t in ("quantum", "quantum-hybrid") for i in (False, True)})
        assert_equal({e["seedid"] for e in w.getwalletinfo()["quantum"]}, {seed_id})
        # Addresses without a scheme are of the new one, and go on where the descriptor was.
        assert_equal(w.getnewaddress("", "quantum"), expected(7, 0, 3))
        assert_equal(w.getrawchangeaddress("quantum"), expected(7, 1, 0))
        assert_equal(self.pq_key(w, w.getnewaddress("", "quantum-hybrid"))[:2], "07")
        assert_equal(self.pq_key(w, w.getrawchangeaddress("quantum-hybrid"))[:2], "07")
        # The scheme of before is still to be had, from the descriptor of before.
        assert_equal(w.getnewaddress("", "quantum", "ml-dsa-44"), expected(9, 0, 3))
        assert_equal(len(self.quantum_descriptors(w)), 10)
        # A change is paid to the new scheme when the user asks for a PQ change address.
        self.fund(w.getnewaddress("", "quantum"), COIN)
        paid = w.send(outputs=[{outside: 0.1}], change_type="quantum", fee_rate=25)
        change_out = [o for o in w.gettransaction(txid=paid["txid"], verbose=True)["decoded"]["vout"] if o["scriptPubKey"]["address"] != outside]
        assert_equal(change_out[0]["scriptPubKey"]["address"], expected(7, 1, 1))
        self.generate(node, 1)

        # Nothing to change.
        again = w.setquantumscheme("Falcon-512")
        assert_equal([(e["desc"], e["changed"]) for e in again], [(e["desc"], False) for e in result])
        assert_equal(len(self.quantum_descriptors(w)), 10)
        # One address type alone.
        back = w.setquantumscheme("ml-dsa-44", "quantum")
        assert_equal([(e["address_type"], e["internal"], e["scheme"], e["changed"]) for e in back], [("quantum", False, "ml-dsa-44", True), ("quantum", True, "ml-dsa-44", True)])
        assert_equal(sorted(e["desc"] for e in back), [d for d in active_before if d.startswith("qsh(pk(")])
        assert_equal(self.in_use(w), {("quantum", False): "ml-dsa-44", ("quantum", True): "ml-dsa-44", ("quantum-hybrid", False): "falcon-512", ("quantum-hybrid", True): "falcon-512"})
        assert_equal(w.getnewaddress("", "quantum"), expected(9, 0, 4))
        assert_equal(len(self.quantum_descriptors(w)), 10)

        self.log.info("The scheme of an address type is kept over a restart")
        in_use = self.in_use(w)
        active_now = self.active(w)
        self.restart_node(0)
        node.loadwallet("w")
        self.funder.rescan_utxos()
        w = node.get_wallet_rpc("w")
        assert_equal(self.in_use(w), in_use)
        assert_equal(self.active(w), active_now)
        assert_equal(w.getnewaddress("", "quantum", "falcon-512"), expected(7, 0, 5))
        assert_equal(self.pq_key(w, w.getnewaddress("", "quantum-hybrid"))[:2], "07")

        self.log.info("An address type with one side only")
        create_wallet_without_quantum_keys(node, "oneside")
        oneside = node.get_wallet_rpc("oneside")
        oneside.createwalletdescriptor("quantum", internal=False)
        assert_equal(self.in_use(oneside), {("quantum", False): "ml-dsa-44"})
        assert_raises_rpc_error(-12, "Error: No quantum addresses available.", oneside.getrawchangeaddress, "quantum", "ml-dsa-65")
        switched = oneside.setquantumscheme("ml-dsa-65")
        assert_equal([(e["address_type"], e["internal"], e["scheme"], e["changed"]) for e in switched], [("quantum", False, "ml-dsa-65", True)])
        assert_equal(self.in_use(oneside), {("quantum", False): "ml-dsa-65"})
        # The change side made later takes the scheme of the address type.
        assert_equal(oneside.createwalletdescriptor("quantum")["scheme"], "ml-dsa-65")
        assert_equal(self.in_use(oneside), {("quantum", False): "ml-dsa-65", ("quantum", True): "ml-dsa-65"})

        self.log.info("A locked wallet has the schemes it has descriptors of")
        create_wallet_without_quantum_keys(node, "enc", passphrase=PASSPHRASE)
        enc = node.get_wallet_rpc("enc")
        enc.walletpassphrase(PASSPHRASE, 600)
        enc.createwalletdescriptor("quantum")
        enc_falcon = enc.getnewaddress("", "quantum", "falcon-512")
        enc.walletlock()
        active_enc = self.active(enc)
        count = len(self.quantum_descriptors(enc))
        assert_equal(count, 3)
        assert_equal(self.pq_key(enc, enc.getnewaddress("", "quantum", "falcon-512"))[:2], "07")
        assert_raises_rpc_error(-13, UNLOCK, enc.getnewaddress, "", "quantum", "ml-dsa-87")
        assert_raises_rpc_error(-13, UNLOCK, enc.getrawchangeaddress, "quantum", "falcon-512")
        assert_raises_rpc_error(-13, UNLOCK, enc.setquantumscheme, "ml-dsa-87")
        # The receive descriptor of Falcon-512 is there, the change descriptor is not: nothing is switched.
        assert_raises_rpc_error(-13, UNLOCK, enc.setquantumscheme, "falcon-512")
        assert_equal(self.active(enc), active_enc)
        assert_equal(len(self.quantum_descriptors(enc)), count)
        assert_equal(self.in_use(enc), {("quantum", False): "ml-dsa-44", ("quantum", True): "ml-dsa-44"})
        enc.walletpassphrase(PASSPHRASE, 600)
        assert_equal([e["changed"] for e in enc.setquantumscheme("falcon-512")], [True, True])
        enc.walletlock()
        # Both descriptors of ML-DSA-44 exist: back to it without the passphrase.
        assert_equal([e["changed"] for e in enc.setquantumscheme("ml-dsa-44")], [True, True])
        assert_equal(self.active(enc), active_enc)
        # The coin of the first Falcon address is spent.
        self.fund(enc_falcon, COIN // 10)
        enc.walletpassphrase(PASSPHRASE, 600)
        assert_equal(enc.sendall(recipients=[outside], fee_rate=25)["complete"], True)
        self.generate(node, 1)

        self.log.info("After encryption the other schemes come from the new seed")
        node.createwallet(wallet_name="later")
        later = node.get_wallet_rpc("later")
        old_seed_id = later.getwalletinfo()["quantum"][0]["seedid"]
        later.getnewaddress("", "quantum", "falcon-512")
        later.encryptwallet(PASSPHRASE)
        new_seed_id = later.getwalletinfo()["quantum"][0]["seedid"]
        assert new_seed_id != old_seed_id
        assert_equal(self.in_use(later), {("quantum", False): "ml-dsa-44", ("quantum", True): "ml-dsa-44", ("quantum-hybrid", False): "ml-dsa-44", ("quantum-hybrid", True): "ml-dsa-44"})
        # The Falcon-512 descriptor of the old seed is not the one of the address type any more.
        assert_raises_rpc_error(-13, UNLOCK, later.getnewaddress, "", "quantum", "falcon-512")
        later.walletpassphrase(PASSPHRASE, 600)
        later.getnewaddress("", "quantum", "falcon-512")
        assert descsum_create(f"qsh(pk(pqhd({new_seed_id})/10002h/1h/7h/0h/0h/*h))") in self.quantum_descriptors(later)
        assert descsum_create(f"qsh(pk(pqhd({old_seed_id})/10002h/1h/7h/0h/0h/*h))") in self.quantum_descriptors(later)

        self.log.info("An imported descriptor in use has its own scheme only")
        node.createwallet(wallet_name="imported", blank=True)
        imported = node.get_wallet_rpc("imported")
        own = descsum_create(f"qsh(pk(pqhdseed({SEED})/10002h/1h/9h/5h/0h/*h))")
        assert_equal(imported.importdescriptors([{"desc": own, "timestamp": "now", "active": True, "range": [0, 2]}])[0]["success"], True)
        assert_equal(self.in_use(imported), {("quantum", False): "ml-dsa-44"})
        assert_equal(imported.getnewaddress("", "quantum", "ml-dsa-44"), node.deriveaddresses(own, [0, 0])[0])
        assert_raises_rpc_error(-4, NOT_OWN % ("receive", "quantum"), imported.getnewaddress, "", "quantum", "falcon-512")
        assert_raises_rpc_error(-4, NOT_OWN % ("receive", "quantum"), imported.setquantumscheme, "falcon-512")
        assert_equal([e["changed"] for e in imported.setquantumscheme("ml-dsa-44")], [False])
        assert_equal(len(imported.listdescriptors()["descriptors"]), 1)
        # A descriptor with keys of two schemes has no scheme to report.
        mixed = descsum_create(f"qsh(multi(1,pqhdseed({SEED})/10002h/1h/9h/6h/0h/*h,pqhdseed({SEED})/10002h/1h/7h/6h/0h/*h))")
        assert_equal(imported.importdescriptors([{"desc": mixed, "timestamp": "now", "active": True, "internal": True, "range": [0, 2]}])[0]["success"], True)
        info = imported.getwalletinfo()["quantum"]
        assert_equal([sorted(e) for e in info], [["address_type", "internal", "scheme", "seedid"], ["address_type", "internal", "seedid"]])
        assert_raises_rpc_error(-4, NOT_OWN % ("change", "quantum"), imported.getrawchangeaddress, "quantum", "ml-dsa-44")
        assert_greater_than(len(imported.getrawchangeaddress("quantum")), 0)

        self.log.info("The descriptor of the wallet's own form, imported, is as good as a made one")
        node.createwallet(wallet_name="restored", blank=True)
        restored = node.get_wallet_rpc("restored")
        own_form = descsum_create(f"qsh(pk(pqhdseed({SEED})/10002h/1h/9h/0h/0h/*h))")
        assert_equal(restored.importdescriptors([{"desc": own_form, "timestamp": "now", "active": True, "range": [0, 2]}])[0]["success"], True)
        other_scheme = descsum_create(f"qsh(pk(pqhdseed({SEED})/10002h/1h/8h/0h/0h/*h))")
        assert_equal(restored.getnewaddress("", "quantum", "falcon-1024"), node.deriveaddresses(other_scheme, [0, 0])[0])
        assert_equal(self.in_use(restored), {("quantum", False): "ml-dsa-44"})
        assert_equal([e["changed"] for e in restored.setquantumscheme("falcon-1024")], [True])
        assert_equal(restored.getnewaddress("", "quantum"), node.deriveaddresses(other_scheme, [1, 1])[0])


if __name__ == '__main__':
    WalletQuantumSchemesTest(__file__).main()
