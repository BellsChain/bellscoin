#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A new wallet has the keys of the post-quantum address types from the start.

createwallet makes one seed of PQ keys and, from it, the descriptors of the address
types quantum and quantum-hybrid for receiving and for change, in the scheme ML-DSA-44.
The address type that the wallet gives when none is asked for stays the usual one.
The keys are made on a chain where the deployment quantum_bells is not active as well,
so that the first backup holds them; the addresses are given once it is active.
"""

import os
import re

from test_framework.descriptors import descsum_create
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

NEVER_ACTIVE = "-vbparams=quantum_bells:-2:9223372036854775807"
REFUSAL = "Error: Post-quantum addresses are not given before the deployment quantum_bells is active on the block chain. Until then anyone could spend the coins sent to them"
UNLOCK = "Error: Please enter the wallet passphrase with walletpassphrase first"
PASSPHRASE = "a passphrase"
KEYPOOL = 3


class WalletQuantumNewWalletTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [[f"-keypool={KEYPOOL}"]]
        self.uses_wallet = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def quantum_descriptors(self, wallet, private=False):
        return [d for d in wallet.listdescriptors(private)["descriptors"] if d["desc"].startswith("qsh(")]

    def summary(self, wallet):
        """The PQ descriptors and how far each was used; the range depends on when the key pool was filled."""
        return sorted((d["desc"], d["active"], d.get("internal"), d["next_index"]) for d in self.quantum_descriptors(wallet))

    def check_new_wallet(self, wallet):
        """The PQ descriptors of a wallet as it is created. Returns the id of its seed."""
        listed = wallet.listdescriptors()["descriptors"]
        assert_equal(len(listed), 12)
        quantum = [d for d in listed if d["desc"].startswith("qsh(")]
        assert_equal(len(quantum), 4)
        seed_ids = {re.search(r"pqhd\(([0-9a-f]{64})\)", d["desc"]).group(1) for d in quantum}
        assert_equal(len(seed_ids), 1)
        seed_id = seed_ids.pop()
        for d in quantum:
            assert_equal((d["active"], d["range"], d["next_index"]), (True, [0, KEYPOOL - 1], 0))
        plain = sorted((d["internal"], d["desc"]) for d in quantum if d["desc"].startswith("qsh(pk("))
        assert_equal(plain, [(change == 1, descsum_create(f"qsh(pk(pqhd({seed_id})/10002h/1h/9h/0h/{change}h/*h))")) for change in (0, 1)])
        hybrid = sorted((d["internal"], d["desc"]) for d in quantum if d["desc"].startswith("qsh(and("))
        assert_equal([internal for internal, _ in hybrid], [False, True])
        # The secp256k1 keys of quantum-hybrid come from the HD key of the wallet.
        hd_keys = wallet.gethdkeys(active_only=True)
        assert_equal(len(hd_keys), 1)
        fingerprint = re.search(r"\[([0-9a-f]{8})/", next(d["desc"] for d in listed if d["desc"].startswith("wpkh("))).group(1)
        for change, (_, desc) in enumerate(hybrid):
            assert desc.startswith(f"qsh(and([{fingerprint}/10003h/1h/0h]"), desc
            assert f"/{change}/*,pqhd({seed_id})/10003h/1h/9h/0h/{change}h/*h))#" in desc, desc
        assert_equal(len([d for d in hd_keys[0]["descriptors"] if d["desc"].startswith("qsh(and(")]), 2)

        info = wallet.getwalletinfo()
        assert_equal(sorted((e["address_type"], e["internal"], e["scheme"], e["seedid"]) for e in info["quantum"]),
                     sorted((address_type, internal, "ml-dsa-44", seed_id) for address_type in ("quantum", "quantum-hybrid") for internal in (False, True)))
        return seed_id

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="miner")
        miner = node.get_wallet_rpc("miner")
        for _ in range(11):  # in parts: one call for all of them is too long for a slow node
            self.generatetoaddress(node, 10, miner.getnewaddress())

        self.log.info("A new wallet has its PQ seed and the descriptors of both PQ address types")
        node.createwallet(wallet_name="w")
        w = node.get_wallet_rpc("w")
        seed_id = self.check_new_wallet(w)
        info = w.getwalletinfo()
        assert_equal((info["keypoolsize"], info["keypoolsize_hd_internal"]), (6 * KEYPOOL, 6 * KEYPOOL))
        assert_equal(info["blank"], False)
        # Another wallet has another seed.
        assert self.check_new_wallet(miner) != seed_id

        self.log.info("The address type of the wallet stays the usual one")
        assert w.getnewaddress().startswith("bcrt1q")
        assert w.getrawchangeaddress().startswith("bcrt1q")
        assert_equal(w.getaddressinfo(w.getnewaddress())["iswitness"], True)
        assert_equal(self.quantum_descriptors(w)[0]["next_index"], 0)

        self.log.info("The PQ addresses are given without another step")
        address = w.getnewaddress("", "quantum")
        info = w.getaddressinfo(address)
        assert_equal((info["ismine"], info["solvable"], info["witness_version"], info["pubkeys"][0][:2]), (True, True, 2, "09"))
        assert_equal(info["sigsrequired"], len(info["pubkeys"]), 1)
        assert "pubkey" not in info
        assert_equal(len(bytes.fromhex(info["hex"])), 1317)
        hybrid_address = w.getnewaddress("", "quantum-hybrid")
        hybrid = w.getaddressinfo(hybrid_address)
        assert_equal(hybrid["sigsrequired"], len(hybrid["pubkeys"]), 2)
        assert_equal(len(bytes.fromhex(hybrid["hex"])), 1352)
        assert_equal(w.getaddressinfo(w.getrawchangeaddress("quantum"))["ismine"], True)
        # There is nothing to create: the descriptors exist. Another scheme comes from the same seed.
        assert_raises_rpc_error(-4, "Descriptor already exists", w.createwalletdescriptor, "quantum")
        assert_raises_rpc_error(-4, "Descriptor already exists", w.createwalletdescriptor, "quantum-hybrid")
        falcon = w.createwalletdescriptor("quantum", scheme="falcon-512")
        assert_equal((falcon["seed_created"], falcon["seedid"], len(falcon["descs"])), (False, seed_id, 2))
        falcon_address = w.getnewaddress("", "quantum", "falcon-512")
        assert_equal(w.getaddressinfo(falcon_address)["pubkeys"][0][:2], "07")

        self.log.info("Coins of the PQ addresses are received and spent, and their change stays post-quantum")
        for destination in (address, hybrid_address, falcon_address):
            miner.sendtoaddress(destination, 1)
        self.generate(node, 1)
        assert_equal(w.getbalance(), 3)
        txid = w.sendtoaddress(miner.getnewaddress(), 2.5)
        tx = w.gettransaction(txid=txid, verbose=True)["decoded"]
        assert_equal(len(tx["vin"]), 3)
        change = [out for out in tx["vout"] if w.getaddressinfo(out["scriptPubKey"]["address"])["ismine"]]
        assert_equal(len(change), 1)
        assert_equal(change[0]["scriptPubKey"]["type"], "witness_v2_scripthash")
        self.generate(node, 1)
        assert_equal(w.gettransaction(txid)["confirmations"], 1)

        self.log.info("The keys are in the wallet file: after a restart, and in a backup")
        next_address = w.getnewaddress("", "quantum")
        backup = os.path.join(self.options.tmpdir, "w.backup")
        w.backupwallet(backup)
        listed_before = self.summary(w)
        assert_equal(len(listed_before), 6)
        self.restart_node(0)
        node.loadwallet("w")
        node.loadwallet("miner")
        w = node.get_wallet_rpc("w")
        miner = node.get_wallet_rpc("miner")
        assert_equal(self.summary(w), listed_before)
        assert_equal(w.getaddressinfo(next_address)["ismine"], True)
        node.restorewallet("restored", backup)
        restored = node.get_wallet_rpc("restored")
        assert_equal(self.summary(restored), listed_before)
        # Both go on with the same key.
        assert_equal(restored.getnewaddress("", "quantum"), w.getnewaddress("", "quantum"))
        assert_equal(restored.getnewaddress("", "quantum-hybrid"), w.getnewaddress("", "quantum-hybrid"))
        node.unloadwallet("restored")

        self.log.info("A wallet that is created with a passphrase")
        node.createwallet(wallet_name="enc", passphrase=PASSPHRASE)
        enc = node.get_wallet_rpc("enc")
        enc_seed_id = self.check_new_wallet(enc)
        assert enc_seed_id != seed_id
        # Locked, it gives the addresses that it has keys for, and its secrets are not listed.
        enc_address = enc.getnewaddress("", "quantum")
        assert_raises_rpc_error(-13, UNLOCK, enc.listdescriptors, True)
        assert_raises_rpc_error(-13, UNLOCK, enc.getnewaddress, "", "quantum", "falcon-512")
        miner.sendtoaddress(enc_address, 1)
        self.generate(node, 1)
        # Locked, it cannot sign: the transaction comes back unsigned.
        assert_equal(enc.sendall(recipients=[miner.getnewaddress()])["complete"], False)
        enc.walletpassphrase(PASSPHRASE, 600)
        private = self.quantum_descriptors(enc, private=True)
        assert_equal(len(private), 4)
        seeds = {re.search(r"pqhdseed\(([0-9a-f]{64})\)", d["desc"]).group(1) for d in private}
        assert_equal(len(seeds), 1)
        assert_equal(enc.sendall(recipients=[miner.getnewaddress()])["complete"], True)
        self.generate(node, 1)
        assert_equal(enc.getbalance(), 0)
        enc.walletlock()
        # The seed is not in the file in the clear.
        node.unloadwallet("enc")
        with open(os.path.join(node.wallets_path, "enc", "wallet.dat"), "rb") as f:
            assert bytes.fromhex(seeds.pop()) not in f.read()
        node.loadwallet("enc")
        enc = node.get_wallet_rpc("enc")
        assert_equal({e["seedid"] for e in enc.getwalletinfo()["quantum"]}, {enc_seed_id})
        assert_equal(len(self.quantum_descriptors(enc)), 4)

        self.log.info("Wallets that get no keys at creation get no PQ keys either")
        node.createwallet(wallet_name="blank", blank=True)
        node.createwallet(wallet_name="watch", disable_private_keys=True)
        for name in ("blank", "watch"):
            other = node.get_wallet_rpc(name)
            assert_equal(other.listdescriptors()["descriptors"], [])
            assert_equal(other.getwalletinfo()["quantum"], [])

        self.log.info("On a chain where the deployment is not active the keys are made, and the addresses are not given yet")
        self.restart_node(0, extra_args=[NEVER_ACTIVE, f"-keypool={KEYPOOL}"])
        assert "quantum_bells" not in node.getdeploymentinfo()["deployments"]
        node.createwallet(wallet_name="early")
        early = node.get_wallet_rpc("early")
        early_seed_id = self.check_new_wallet(early)
        for address_type in ("quantum", "quantum-hybrid"):
            assert_raises_rpc_error(-12, REFUSAL, early.getnewaddress, "", address_type)
            assert_raises_rpc_error(-12, REFUSAL, early.getrawchangeaddress, address_type)
        assert early.getnewaddress().startswith("bcrt1q")
        early_backup = os.path.join(self.options.tmpdir, "early.backup")
        early.backupwallet(early_backup)
        # Its usual coins are spent as before, with change of a usual type.
        node.loadwallet("miner")
        miner = node.get_wallet_rpc("miner")
        miner.sendtoaddress(early.getnewaddress(), 1)
        self.generate(node, 1)
        tx = early.gettransaction(txid=early.sendtoaddress(miner.getnewaddress(), 0.5), verbose=True)["decoded"]
        assert_equal(len(tx["vout"]), 2)
        assert "witness_v2_scripthash" not in {out["scriptPubKey"]["type"] for out in tx["vout"]}
        self.generate(node, 1)

        self.log.info("Once it is active, the wallet and its first backup give the same PQ addresses")
        self.restart_node(0)
        node.loadwallet("early")
        early = node.get_wallet_rpc("early")
        assert_equal(self.check_new_wallet(early), early_seed_id)
        node.restorewallet("early_restored", early_backup)
        early_restored = node.get_wallet_rpc("early_restored")
        first = early.getnewaddress("", "quantum")
        assert_equal(early_restored.getnewaddress("", "quantum"), first)
        assert_equal(early.getaddressinfo(first)["ismine"], True)


if __name__ == '__main__':
    WalletQuantumNewWalletTest(__file__).main()
