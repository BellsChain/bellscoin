#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The wallet creates its PQ keys: createwalletdescriptor with the PQ address types.

The first call creates the seed of the PQ keys and the descriptors of one scheme,
which then give the addresses of the type. Later calls add descriptors of other
schemes from the same seed.
"""

from decimal import Decimal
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

SEED_A = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
SEED_B = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
COIN = 100_000_000
PASSPHRASE = "a passphrase"
ALL_SCHEMES = '"falcon-512", "falcon-1024", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"'
# Prefix byte, size of the public key and largest size of a signature.
SCHEMES = {"falcon-512": (7, 897, 752), "falcon-1024": (8, 1793, 1462), "ml-dsa-44": (9, 1312, 2420), "ml-dsa-65": (10, 1952, 3309), "ml-dsa-87": (11, 2592, 4627)}


class WalletQuantumCreateTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [["-keypool=4"]]
        self.uses_wallet = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def fund(self, address, sats):
        script_pubkey = bytes.fromhex(self.nodes[0].validateaddress(address)["scriptPubKey"])
        self.funder.send_to(from_node=self.nodes[0], scriptPubKey=script_pubkey, amount=sats)
        self.generate(self.nodes[0], 1)

    def quantum_descriptors(self, wallet, private=False):
        return {d["desc"]: d for d in wallet.listdescriptors(private)["descriptors"] if d["desc"].startswith("qsh(")}

    def spend_all_quantum(self, wallet):
        """Pay every PQ coin of the wallet to an address outside it. Returns the witnesses."""
        coins = [{"txid": c["txid"], "vout": c["vout"]} for c in wallet.listunspent() if c["desc"].startswith("qsh(")]
        assert_greater_than(len(coins), 0)
        sent = wallet.sendall(recipients=[self.outside], inputs=coins, fee_rate=25)
        assert_equal(sent["complete"], True)
        tx = wallet.gettransaction(txid=sent["txid"], verbose=True)["decoded"]
        self.generate(self.nodes[0], 1)
        assert_equal(wallet.gettransaction(sent["txid"])["confirmations"], 1)
        return [vin["txinwitness"] for vin in tx["vin"]]

    def run_test(self):
        node = self.nodes[0]
        self.funder = MiniWallet(node)
        self.outside = node.deriveaddresses(descsum_create("wpkh(tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B/7/0)"))[0]

        self.log.info("The first call creates the seed and the two descriptors of ML-DSA-44")
        create_wallet_without_quantum_keys(node, "w")
        w = node.get_wallet_rpc("w")
        descriptors_before = len(w.listdescriptors()["descriptors"])
        assert_equal(self.quantum_descriptors(w), {})
        assert_raises_rpc_error(-12, "Error: No quantum addresses available.", w.getnewaddress, "", "quantum")
        created = w.createwalletdescriptor("quantum")
        seed_id = created["seedid"]
        assert re.fullmatch("[0-9a-f]{64}", seed_id)
        assert_equal(created["seed_created"], True)
        assert_equal(created["scheme"], "ml-dsa-44")
        assert_equal(created["descs"], [descsum_create(f"qsh(pk(pqhd({seed_id})/10002h/1h/9h/0h/{change}h/*h))") for change in (0, 1)])
        listed = self.quantum_descriptors(w)
        assert_equal(sorted(listed), sorted(created["descs"]))
        assert_equal(len(w.listdescriptors()["descriptors"]), descriptors_before + 2)
        for change, desc in enumerate(created["descs"]):
            assert_equal((listed[desc]["active"], listed[desc]["internal"], listed[desc]["range"]), (True, bool(change), [0, 3]))
        # The seed is in the wallet: the form with private data has it, and gives the same addresses.
        private = self.quantum_descriptors(w, private=True)
        receive_private = [d for d in private if "/0h/0h/*h" in d][0]
        change_private = [d for d in private if "/0h/1h/*h" in d][0]
        seed = re.match(r"qsh\(pk\(pqhdseed\(([0-9a-f]{64})\)/10002h/1h/9h/0h/0h/\*h\)\)#", receive_private).group(1)
        assert_equal(node.getdescriptorinfo(receive_private)["descriptor"], created["descs"][0])
        assert_equal(w.getnewaddress("", "quantum"), node.deriveaddresses(receive_private, [0, 0])[0])
        assert_equal(w.getnewaddress("", "quantum"), node.deriveaddresses(receive_private, [1, 1])[0])
        assert_equal(w.getrawchangeaddress("quantum"), node.deriveaddresses(change_private, [0, 0])[0])
        # The second call has nothing to add.
        assert_raises_rpc_error(-4, "Descriptor already exists", w.createwalletdescriptor, "quantum")

        self.log.info("quantum-hybrid: the same seed, and the HD key of the wallet")
        hd_keys = w.gethdkeys()
        assert_equal(len(hd_keys), 1)
        assert_raises_rpc_error(-12, "Error: No quantum-hybrid addresses available.", w.getnewaddress, "", "quantum-hybrid")
        hybrid = w.createwalletdescriptor("quantum-hybrid")
        assert_equal((hybrid["seedid"], hybrid["seed_created"], hybrid["scheme"]), (seed_id, False, "ml-dsa-44"))
        assert_equal(len(hybrid["descs"]), 2)
        for change, desc in enumerate(hybrid["descs"]):
            # The secp256k1 key is written from its last hardened step, with its origin.
            assert re.fullmatch(r"qsh\(and\(\[[0-9a-f]{8}/10003h/1h/0h\]tpub[0-9A-Za-z]+/%d/\*,pqhd\(%s\)/10003h/1h/9h/0h/%dh/\*h\)\)#[0-9a-z]{8}" % (change, seed_id, change), desc), desc
        listed = self.quantum_descriptors(w)
        assert_equal([(listed[d]["active"], listed[d]["internal"]) for d in hybrid["descs"]], [(True, False), (True, True)])
        # In the form with private data the HD key of the wallet stands in it: no second HD key.
        hybrid_private = [d for d in self.quantum_descriptors(w, private=True) if d.startswith("qsh(and(")]
        master_xprv = re.match(r"qsh\(and\((tprv[0-9A-Za-z]+)/10003h/1h/0h/", hybrid_private[0]).group(1)
        assert_equal(node.getdescriptorinfo(f"pk({master_xprv})")["descriptor"], descsum_create(f"pk({hd_keys[0]['xpub']})"))
        assert_equal([key["xpub"] for key in w.gethdkeys()], [hd_keys[0]["xpub"]])
        hybrid_address = w.getnewaddress("", "quantum-hybrid")
        info = w.getaddressinfo(hybrid_address)
        assert_equal((info["sigsrequired"], [len(key) // 2 for key in info["pubkeys"]]), (2, [33, 1313]))
        assert_equal(w.getaddressinfo(w.getrawchangeaddress("quantum-hybrid"))["ischange"], True)
        assert_raises_rpc_error(-4, "Descriptor already exists", w.createwalletdescriptor, "quantum-hybrid")

        self.log.info("Coins at the new addresses are spent")
        self.fund(w.getnewaddress("", "quantum"), COIN // 10)
        self.fund(hybrid_address, COIN // 10)
        witnesses = sorted(self.spend_all_quantum(w), key=len)
        assert_equal([len(item) // 2 for item in witnesses[0]], [2421, 1317])
        # The signature of the last key comes first: the PQ signature, the ECDSA signature, the script.
        sizes = [len(item) // 2 for item in witnesses[1]]
        assert_equal((sizes[0], sizes[2]), (2421, 1317 + 35))
        assert_greater_than(73, sizes[1])
        assert_greater_than(sizes[1], 67)

        self.log.info("A coin that the wallet knows becomes its own when the descriptor of its key is made")
        self.fund(w.getnewaddress(), COIN)
        future = node.deriveaddresses(descsum_create(f"qsh(pk(pqhdseed({seed})/10002h/1h/11h/0h/0h/*h))"), [1, 1])[0]
        w.sendtoaddress(future, Decimal("0.25"))
        self.generate(node, 1)
        balance = w.getbalances()["mine"]["trusted"]
        assert_equal(w.getaddressinfo(future)["ismine"], False)

        self.log.info("Descriptors of other schemes come from the same seed and do not replace the active one")
        active_before = sorted(d for d, entry in self.quantum_descriptors(w).items() if entry["active"])
        for scheme, (prefix, key_size, sig_size) in SCHEMES.items():
            if scheme == "ml-dsa-44":
                assert_raises_rpc_error(-4, "Descriptor already exists", w.createwalletdescriptor, "quantum", scheme=scheme)
                continue
            added = w.createwalletdescriptor("quantum", scheme=scheme)
            assert_equal((added["seedid"], added["seed_created"], added["scheme"]), (seed_id, False, scheme))
            assert_equal(added["descs"], [descsum_create(f"qsh(pk(pqhd({seed_id})/10002h/1h/{prefix}h/0h/{change}h/*h))") for change in (0, 1)])
            listed = self.quantum_descriptors(w)
            assert_equal([listed[d]["active"] for d in added["descs"]], [False, False])
            if scheme == "ml-dsa-87":
                assert_equal(w.getaddressinfo(future)["ismine"], True)
                assert_equal(w.getbalances()["mine"]["trusted"], balance + Decimal("0.25"))
            # Its keys are of the scheme, and its coins are spent.
            address = node.deriveaddresses(descsum_create(f"qsh(pk(pqhdseed({seed})/10002h/1h/{prefix}h/0h/0h/*h))"), [2, 2])[0]
            info = w.getaddressinfo(address)
            assert_equal((info["ismine"], len(info["pubkeys"][0]) // 2, info["pubkeys"][0][:2]), (True, 1 + key_size, "%02x" % prefix))
            self.fund(address, COIN // 10)
            witness = self.spend_all_quantum(w)[0]
            assert_equal(len(witness[1]) // 2, 1 + key_size + 4)
            assert_greater_than(sig_size + 2, len(witness[0]) // 2)
            # A Falcon signature is shorter than its limit by a varying amount.
            assert_greater_than(len(witness[0]) // 2, sig_size * 8 // 10)
        assert_equal(sorted(d for d, entry in self.quantum_descriptors(w).items() if entry["active"]), active_before)
        assert_equal(w.getaddressinfo(w.getnewaddress("", "quantum"))["pubkeys"][0][:2], "09")
        # The ways to write a scheme.
        assert_raises_rpc_error(-4, "Descriptor already exists", w.createwalletdescriptor, "quantum", scheme="Falcon512")
        assert_raises_rpc_error(-4, "Descriptor already exists", w.createwalletdescriptor, "quantum", scheme="8")
        for bad in ("dilithium", "falcon", "12", ""):
            assert_raises_rpc_error(-8, f"Unknown PQ scheme '{bad}'. Options are {ALL_SCHEMES}", w.createwalletdescriptor, "quantum", scheme=bad)
        # One side only.
        one = w.createwalletdescriptor("quantum-hybrid", internal=True, scheme="ml-dsa-65")
        assert_equal(len(one["descs"]), 1)
        assert f"pqhd({seed_id})/10003h/1h/10h/0h/1h/*h" in one["descs"][0]
        other = w.createwalletdescriptor("quantum-hybrid", scheme="ml-dsa-65")
        assert_equal(len(other["descs"]), 1)
        assert f"pqhd({seed_id})/10003h/1h/10h/0h/0h/*h" in other["descs"][0]
        # The two options are for the PQ address types.
        assert_raises_rpc_error(-8, "'scheme' and 'seedid' are used for the address types quantum and quantum-hybrid only", w.createwalletdescriptor, "bech32", scheme="ml-dsa-44")
        assert_raises_rpc_error(-8, "'scheme' and 'seedid' are used for the address types quantum and quantum-hybrid only", w.createwalletdescriptor, "bech32m", seedid=seed_id)
        assert_raises_rpc_error(-8, "'hdkey' is not used for the address type quantum", w.createwalletdescriptor, "quantum", hdkey=hd_keys[0]["xpub"], scheme="ml-dsa-87", internal=True)

        self.log.info("Another wallet restores everything from the descriptors with private data")
        self.fund(w.getnewaddress("", "quantum"), COIN // 10)
        self.fund(w.getnewaddress("", "quantum-hybrid"), COIN // 10)
        node.createwallet(wallet_name="restored", blank=True)
        restored = node.get_wallet_rpc("restored")
        requests = [{"desc": desc, "timestamp": 0, "range": [0, 10], "active": entry["active"], "internal": entry.get("internal", False)} for desc, entry in self.quantum_descriptors(w, private=True).items()]
        assert_equal([r["success"] for r in restored.importdescriptors(requests)], [True] * len(requests))
        assert_equal(sorted(self.quantum_descriptors(restored)), sorted(self.quantum_descriptors(w)))
        assert_equal(len(restored.listunspent()), 2)
        assert_equal(restored.getnewaddress("", "quantum"), w.getnewaddress("", "quantum"))
        assert_equal(len(self.spend_all_quantum(restored)), 2)

        self.log.info("The scheme of the first descriptor is the scheme of the address type")
        create_wallet_without_quantum_keys(node, "falcon")
        falcon = node.get_wallet_rpc("falcon")
        first = falcon.createwalletdescriptor("quantum", internal=False, scheme="falcon-512")
        assert_equal((first["seed_created"], first["scheme"], len(first["descs"])), (True, "falcon-512", 1))
        assert first["seedid"] != seed_id
        assert_raises_rpc_error(-12, "Error: No quantum addresses available.", falcon.getrawchangeaddress, "quantum")
        second = falcon.createwalletdescriptor("quantum")
        assert_equal((second["seedid"], second["seed_created"], second["scheme"]), (first["seedid"], False, "falcon-512"))
        assert_equal(second["descs"], [descsum_create(f"qsh(pk(pqhd({first['seedid']})/10002h/1h/7h/0h/1h/*h))")])
        assert_equal(falcon.getaddressinfo(falcon.getnewaddress("", "quantum"))["pubkeys"][0][:2], "07")
        assert_equal(falcon.getaddressinfo(falcon.getrawchangeaddress("quantum"))["pubkeys"][0][:2], "07")
        # The other address type has no descriptor yet: the default scheme.
        assert_equal(falcon.createwalletdescriptor("quantum-hybrid")["scheme"], "ml-dsa-44")

        self.log.info("Which seed: the one of the active descriptors, else the only one, else it must be named")
        create_wallet_without_quantum_keys(node, "seeds")
        seeds = node.get_wallet_rpc("seeds")
        imported_a = descsum_create(f"qsh(pk(pqhdseed({SEED_A})/10002h/1h/9h/5h/0h/*h))")
        imported_b = descsum_create(f"qsh(pk(pqhdseed({SEED_B})/10002h/1h/9h/5h/0h/*h))")
        id_a = re.search(r"pqhd\(([0-9a-f]{64})\)", node.getdescriptorinfo(imported_a)["descriptor"]).group(1)
        id_b = re.search(r"pqhd\(([0-9a-f]{64})\)", node.getdescriptorinfo(imported_b)["descriptor"]).group(1)
        assert_equal(seeds.importdescriptors([{"desc": imported_a, "timestamp": "now", "range": [0, 1]}])[0]["success"], True)
        # The only seed of the wallet is used, and none is created.
        only = seeds.createwalletdescriptor("quantum", internal=True)
        assert_equal((only["seedid"], only["seed_created"]), (id_a, False))
        assert_equal(only["descs"], [descsum_create(f"qsh(pk(pqhd({id_a})/10002h/1h/9h/0h/1h/*h))")])
        assert_equal(seeds.getrawchangeaddress("quantum"), node.deriveaddresses(descsum_create(f"qsh(pk(pqhdseed({SEED_A})/10002h/1h/9h/0h/1h/*h))"), [0, 0])[0])
        assert_equal(seeds.importdescriptors([{"desc": imported_b, "timestamp": "now", "range": [0, 1]}])[0]["success"], True)
        # Two seeds, one of them in an active descriptor: that one.
        assert_equal(seeds.createwalletdescriptor("quantum", internal=False)["seedid"], id_a)
        # A named seed.
        named = seeds.createwalletdescriptor("quantum", scheme="falcon-512", seedid=id_b)
        assert_equal((named["seedid"], named["seed_created"], len(named["descs"])), (id_b, False, 2))
        assert_raises_rpc_error(-5, f"The seed {'11' * 32} is not known to the wallet", seeds.createwalletdescriptor, "quantum", scheme="falcon-1024", seedid="11" * 32)
        assert_raises_rpc_error(-8, "seedid must be 64 hex characters", seeds.createwalletdescriptor, "quantum", scheme="falcon-1024", seedid="11" * 31)
        # Two seeds and no active PQ descriptor: it must be named.
        node.createwallet(wallet_name="two", blank=True)
        two = node.get_wallet_rpc("two")
        assert_equal([r["success"] for r in two.importdescriptors([{"desc": d, "timestamp": "now", "range": [0, 1]} for d in (imported_a, imported_b)])], [True, True])
        assert_raises_rpc_error(-5, "Unable to determine which seed of PQ keys to use. Please specify with 'seedid'", two.createwalletdescriptor, "quantum")
        assert_equal(two.createwalletdescriptor("quantum", seedid=id_b)["seedid"], id_b)
        # A blank wallet has no HD key for the secp256k1 keys of quantum-hybrid.
        assert_raises_rpc_error(-5, "Unable to determine which HD key to use from active descriptors. Please specify with 'hdkey'", two.createwalletdescriptor, "quantum-hybrid")

        self.log.info("quantum-hybrid in a wallet with two HD keys: the key must be named")
        create_wallet_without_quantum_keys(node, "donor")
        donor_private = [d["desc"] for d in node.get_wallet_rpc("donor").listdescriptors(True)["descriptors"] if d["desc"].startswith("wpkh(") and not d["internal"]][0]
        donor_xpub = node.get_wallet_rpc("donor").gethdkeys()[0]["xpub"]
        create_wallet_without_quantum_keys(node, "twokeys")
        twokeys = node.get_wallet_rpc("twokeys")
        own_xpub = twokeys.gethdkeys()[0]["xpub"]
        assert_equal(twokeys.importdescriptors([{"desc": donor_private, "timestamp": "now", "active": True, "range": [0, 1]}])[0]["success"], True)
        assert_equal(sorted(key["xpub"] for key in twokeys.gethdkeys(active_only=True)), sorted([own_xpub, donor_xpub]))
        assert_raises_rpc_error(-5, "Unable to determine which HD key to use from active descriptors. Please specify with 'hdkey'", twokeys.createwalletdescriptor, "quantum-hybrid")
        assert_equal(self.quantum_descriptors(twokeys), {})
        # The plain type needs no HD key.
        twokeys_seed = twokeys.createwalletdescriptor("quantum")["seedid"]
        assert_raises_rpc_error(-5, "Unable to parse HD key. Please provide a valid xpub", twokeys.createwalletdescriptor, "quantum-hybrid", hdkey="tpubnotakey")
        assert_raises_rpc_error(-5, f"Private key for {hd_keys[0]['xpub']} is not known", twokeys.createwalletdescriptor, "quantum-hybrid", hdkey=hd_keys[0]["xpub"])
        for xpub, internal in ((own_xpub, False), (donor_xpub, True)):
            named = twokeys.createwalletdescriptor("quantum-hybrid", hdkey=xpub, internal=internal)
            assert_equal((named["seedid"], named["seed_created"], len(named["descs"])), (twokeys_seed, False, 1))
            # The private form shows which HD key the descriptor has.
            with_key = [d for d in self.quantum_descriptors(twokeys, private=True) if d.startswith("qsh(and(") and f"/{int(internal)}/*," in d]
            assert_equal(len(with_key), 1)
            xprv = re.match(r"qsh\(and\((tprv[0-9A-Za-z]+)/", with_key[0]).group(1)
            assert_equal(node.getdescriptorinfo(f"pk({xprv})")["descriptor"], descsum_create(f"pk({xpub})"))
        assert_equal(twokeys.getaddressinfo(twokeys.getnewaddress("", "quantum-hybrid"))["sigsrequired"], 2)
        assert_equal(twokeys.getaddressinfo(twokeys.getrawchangeaddress("quantum-hybrid"))["sigsrequired"], 2)

        self.log.info("A blank wallet gets a seed; a wallet without private keys does not")
        node.createwallet(wallet_name="blank", blank=True)
        blank = node.get_wallet_rpc("blank")
        blank_created = blank.createwalletdescriptor("quantum")
        assert_equal(blank_created["seed_created"], True)
        assert_equal(blank.getaddressinfo(blank.getnewaddress("", "quantum"))["ismine"], True)
        # It stays a blank wallet, and so keeps its keys when it is encrypted.
        assert_equal(blank.getwalletinfo()["blank"], True)
        blank.encryptwallet(PASSPHRASE)
        assert_equal(sorted(d for d, entry in self.quantum_descriptors(blank).items() if entry["active"]), sorted(blank_created["descs"]))
        assert_equal(len(blank.listdescriptors()["descriptors"]), 2)
        node.createwallet(wallet_name="watch", disable_private_keys=True)
        watch = node.get_wallet_rpc("watch")
        assert_raises_rpc_error(-4, "Error: Private keys are disabled for this wallet", watch.createwalletdescriptor, "quantum")

        self.log.info("An encrypted wallet must be unlocked; the seed is stored encrypted")
        create_wallet_without_quantum_keys(node, "enc", passphrase=PASSPHRASE)
        enc = node.get_wallet_rpc("enc")
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase with walletpassphrase first", enc.createwalletdescriptor, "quantum")
        enc.walletpassphrase(PASSPHRASE, 600)
        made = enc.createwalletdescriptor("quantum")
        assert_equal(made["seed_created"], True)
        first_address = enc.getnewaddress("", "quantum")
        enc.walletlock()
        # A locked wallet gives the addresses it has keys for, and cannot add a scheme.
        second_address = enc.getnewaddress("", "quantum")
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase with walletpassphrase first", enc.createwalletdescriptor, "quantum", scheme="falcon-512")
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase with walletpassphrase first", enc.listdescriptors, True)
        self.fund(second_address, COIN // 10)
        self.restart_node(0)
        node.loadwallet("enc")
        self.funder.rescan_utxos()
        enc = node.get_wallet_rpc("enc")
        assert_equal(sorted(self.quantum_descriptors(enc)), sorted(made["descs"]))
        assert_equal([enc.getaddressinfo(a)["ismine"] for a in (first_address, second_address)], [True, True])
        enc.walletpassphrase(PASSPHRASE, 600)
        assert_equal(len(self.spend_all_quantum(enc)), 1)
        assert_equal(enc.createwalletdescriptor("quantum", scheme="falcon-512")["seedid"], made["seedid"])

        self.log.info("Encrypting a wallet gives its PQ address types a new seed")
        node.createwallet(wallet_name="later")
        later = node.get_wallet_rpc("later")
        # A new wallet has the four descriptors of ML-DSA-44. The type quantum is switched to ML-DSA-65.
        old = later.createwalletdescriptor("quantum", scheme="ml-dsa-65")
        later.setquantumscheme("ml-dsa-65", "quantum")
        later.createwalletdescriptor("quantum", scheme="ml-dsa-87")
        before = self.quantum_descriptors(later)
        old_hybrid = [d for d, entry in before.items() if d.startswith("qsh(and(") and not entry["internal"]]
        assert_equal(len(old_hybrid), 1)
        assert_equal(sorted(d for d, entry in before.items() if entry["active"] and d.startswith("qsh(pk(")), sorted(old["descs"]))
        old_address = later.getnewaddress("", "quantum")
        self.fund(old_address, COIN // 10)
        old_hd_key = later.gethdkeys()[0]["xpub"]
        count = len(before)
        assert_equal(count, 8)
        assert "new HD seed was generated" in later.encryptwallet(PASSPHRASE)
        listed = self.quantum_descriptors(later)
        # Both address types, both sides
        assert_equal(len(listed), count + 4)
        # The descriptors of before are kept, and no longer give addresses.
        assert_equal([listed[d]["active"] for d in before], [False] * count)
        active = sorted((entry["internal"], d) for d, entry in listed.items() if entry["active"])
        assert_equal(len(active), 4)
        new_seed_id = re.search(r"pqhd\(([0-9a-f]{64})\)", active[0][1]).group(1)
        assert new_seed_id != old["seedid"]
        new_hd_keys = later.gethdkeys(active_only=True)
        assert_equal(len(new_hd_keys), 1)
        assert new_hd_keys[0]["xpub"] != old_hd_key
        # The same address types and schemes, of the new seed; quantum-hybrid has the new HD key.
        assert_equal(sorted(d for _, d in active if d.startswith("qsh(pk(")), sorted(descsum_create(f"qsh(pk(pqhd({new_seed_id})/10002h/1h/10h/0h/{change}h/*h))") for change in (0, 1)))
        new_hybrid = [d for _, d in active if d.startswith("qsh(and(")]
        assert_equal(len(new_hybrid), 2)
        assert f"pqhd({new_seed_id})/10003h/1h/9h/0h/0h/*h" in new_hybrid[0]
        assert f"pqhd({new_seed_id})/10003h/1h/9h/0h/1h/*h" in new_hybrid[1]
        assert new_hybrid[0].split("]")[0] != old_hybrid[0].split("]")[0]
        new_address = later.getnewaddress("", "quantum")
        info = later.getaddressinfo(new_address)
        assert_equal((info["ismine"], info["pubkeys"][0][:2]), (True, "0a"))
        assert new_address != old_address
        assert_equal(later.getaddressinfo(later.getnewaddress("", "quantum-hybrid"))["sigsrequired"], 2)
        # A later descriptor takes the new seed, and the coin of the old seed is still spent.
        later.walletpassphrase(PASSPHRASE, 600)
        assert_equal(later.createwalletdescriptor("quantum", scheme="falcon-512")["seedid"], new_seed_id)
        private = self.quantum_descriptors(later, private=True)
        assert_equal(len(private), count + 4 + 2)
        assert_equal(len({re.search(r"pqhdseed\(([0-9a-f]{64})\)", d).group(1) for d in private}), 2)
        self.fund(new_address, COIN // 10)
        self.restart_node(0)
        node.loadwallet("later")
        self.funder.rescan_utxos()
        later = node.get_wallet_rpc("later")
        assert_equal(sorted(d for d, entry in self.quantum_descriptors(later).items() if entry["active"]), sorted(d for _, d in active))
        later.walletpassphrase(PASSPHRASE, 600)
        assert_equal(len(self.spend_all_quantum(later)), 2)


if __name__ == '__main__':
    WalletQuantumCreateTest(__file__).main()
