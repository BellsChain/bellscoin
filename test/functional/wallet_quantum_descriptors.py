#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A wallet with qsh() descriptors: PQ keys of a seed.

The wallet keeps the seed of the PQ keys with the descriptor, plain or encrypted with
the wallet, and the public keys that it derived. It finds its coins, spends them, and
gives the descriptor out with the seed, from which another wallet restores them.
"""

from decimal import Decimal

from test_framework.descriptors import descsum_create
from test_framework.quantum_wallet import create_wallet_without_quantum_keys
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet

SEED = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
XPRV = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK"
COIN = 100_000_000
# The coins of the test are small: amounts are counted in tenths of a coin.
UNIT = COIN // 10
PASSPHRASE = "a passphrase"


class WalletQuantumDescriptorsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [["-keypool=6"]]
        self.uses_wallet = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def fund(self, address, sats):
        script_pubkey = bytes.fromhex(self.nodes[0].validateaddress(address)["scriptPubKey"])
        txid = self.funder.send_to(from_node=self.nodes[0], scriptPubKey=script_pubkey, amount=sats)["txid"]
        self.generate(self.nodes[0], 1)
        return txid

    def import_ok(self, wallet, desc, range_end=None, timestamp="now", warnings=None):
        request = {"desc": desc, "timestamp": timestamp}
        if range_end is not None:
            request["range"] = [0, range_end]
        result = wallet.importdescriptors([request])
        assert_equal(result[0].get("error"), None)
        assert_equal(result[0]["success"], True)
        assert_equal(result[0].get("warnings", []), warnings or [])

    def import_fails(self, wallet, desc, code, message, range_end=None):
        request = {"desc": desc, "timestamp": "now"}
        if range_end is not None:
            request["range"] = [0, range_end]
        result = wallet.importdescriptors([request])
        assert_equal(result[0]["success"], False)
        assert_equal(result[0]["error"]["code"], code)
        assert_equal(result[0]["error"]["message"], message)

    def quantum_descriptors(self, wallet, private=False):
        return [d for d in wallet.listdescriptors(private)["descriptors"] if d["desc"].startswith("qsh(")]

    def quantum_coins(self, wallet):
        return sorted((c["txid"], c["vout"]) for c in wallet.listunspent() if c["desc"].startswith("qsh("))

    def spend(self, wallet, sats, max_extra_vbytes=0):
        """Pay from the PQ coins of the wallet to an address outside it, and check the fee against the size.

        The wallet counts the size of the signatures before it makes them. An ML-DSA signature
        has one length, so the fee is that of the real size. A Falcon or an ECDSA signature can
        be shorter than its limit: max_extra_vbytes is how much the wallet may have counted too much."""
        other_coins = [{"txid": c["txid"], "vout": c["vout"]} for c in wallet.listunspent() if not c["desc"].startswith("qsh(")]
        if other_coins:
            wallet.lockunspent(False, other_coins)
        fee_rate = 25
        # The wallets of this test have no PQ change descriptor: the change type has to be chosen.
        paid = wallet.send(outputs=[{self.nodes[0].deriveaddresses(self.outside)[0]: Decimal(sats) / COIN}], fee_rate=fee_rate, change_type="bech32")
        assert_equal(paid["complete"], True)
        txid = paid["txid"]
        entry = self.nodes[0].getmempoolentry(txid)
        tx = wallet.gettransaction(txid=txid, verbose=True)
        fee = int(-tx["fee"] * COIN)
        assert_greater_than(fee + 1, entry["vsize"] * fee_rate)
        assert_greater_than(entry["vsize"] * fee_rate + max_extra_vbytes * fee_rate + 1, fee)
        self.generate(self.nodes[0], 1)
        assert_equal(wallet.gettransaction(txid)["confirmations"], 1)
        if other_coins:
            wallet.lockunspent(True, other_coins)
        return tx["decoded"]

    def run_test(self):
        node = self.nodes[0]
        self.funder = MiniWallet(node)
        self.outside = descsum_create("wpkh(tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B/7/0)")
        outside_address = node.deriveaddresses(self.outside)[0]

        private = descsum_create(f"qsh(pk(pqhdseed({SEED})/10002h/1h/9h/0h/0h/*h))")
        public = node.getdescriptorinfo(private)["descriptor"]
        seed_id = public[len("qsh(pk(pqhd("):][:64]
        addresses = node.deriveaddresses(private, [0, 20])

        self.log.info("Import a qsh() descriptor with its seed")
        create_wallet_without_quantum_keys(node, "w")
        w = node.get_wallet_rpc("w")
        # The public keys need the seed.
        self.import_fails(w, public, -4, "Cannot expand descriptor. Probably because of hardened derivations without private keys provided", range_end=3)
        self.import_ok(w, private, range_end=3)
        descriptors = self.quantum_descriptors(w)
        assert_equal(len(descriptors), 1)
        assert_equal(descriptors[0]["desc"], public)
        assert_equal(descriptors[0]["active"], False)
        # The range is filled up to the size of the key pool (-keypool=6).
        assert_equal(descriptors[0]["range"], [0, 5])
        assert_equal(self.quantum_descriptors(w, private=True)[0]["desc"], private)
        for index in range(6):
            info = w.getaddressinfo(addresses[index])
            assert_equal(info["ismine"], True)
            assert_equal(info["solvable"], True)
            assert_equal(info["iswitness"], True)
            assert_equal(info["witness_version"], 2)
            assert_equal(info["parent_desc"], public)
            assert info["desc"].startswith("qsh(pk(09")
            # The witness script: the push of the ML-DSA-44 key and OP_CHECKSIG.
            assert_equal(len(info["hex"]), 2 * 1317)
            assert_equal(info["sigsrequired"], 1)
            assert_equal(info["pubkeys"], [info["hex"][6:-2]])
            assert_equal(info["desc"], descsum_create(f"qsh(pk({info['pubkeys'][0]}))"))
        assert_equal(w.getaddressinfo(addresses[6])["ismine"], False)
        assert "hex" not in w.getaddressinfo(addresses[6])

        self.log.info("Coins are found, also beyond the first range once a later address was used")
        self.fund(addresses[1], 3 * UNIT)
        self.fund(addresses[3], 2 * UNIT)
        assert_equal(w.getbalance(), Decimal("0.5"))
        # The use of index 3 moved the range on by the size of the key pool.
        assert_equal(w.getaddressinfo(addresses[9])["ismine"], True)
        assert_equal(w.getaddressinfo(addresses[10])["ismine"], False)
        unspent = w.listunspent()
        assert_equal(len(unspent), 2)
        for coin in unspent:
            assert_equal(coin["spendable"], True)
            assert_equal(coin["solvable"], True)
            assert coin["desc"].startswith("qsh(pk(09")
            assert_equal(coin["parent_descs"], [public])

        self.log.info("Spend, with a fee that matches the size")
        decoded = self.spend(w, 4 * UNIT)
        assert_equal(len(decoded["vin"]), 2)
        for vin in decoded["vin"]:
            # ML-DSA-44: a signature of 2420 bytes with its hash type byte, and the script with the key of 1312 bytes.
            assert_equal([len(item) // 2 for item in vin["txinwitness"]], [2421, 1317])
        # The change goes to an address of the wallet's usual kind: the change rule for PQ coins is not built yet.
        assert_equal(sorted(out["scriptPubKey"]["type"] for out in decoded["vout"]), ["witness_v0_keyhash", "witness_v0_keyhash"])
        assert_equal(self.quantum_coins(w), [])

        self.log.info("signrawtransactionwithwallet")
        self.fund(addresses[2], 2 * UNIT)
        coin = self.quantum_coins(w)[0]
        raw = node.createrawtransaction([{"txid": coin[0], "vout": coin[1]}], [{outside_address: Decimal("0.1999")}])
        signed = w.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        assert_equal(node.testmempoolaccept([signed["hex"]])[0]["allowed"], True)

        self.log.info("After a restart the wallet has its seed and its public keys")
        self.restart_node(0)
        node.loadwallet("w")
        w = node.get_wallet_rpc("w")
        self.funder.rescan_utxos()
        assert_equal(self.quantum_descriptors(w, private=True)[0]["desc"], private)
        assert_equal(self.quantum_descriptors(w)[0]["range"], [0, 9])
        assert_equal(w.getaddressinfo(addresses[9])["ismine"], True)
        assert_equal(self.quantum_coins(w), [coin])
        node.sendrawtransaction(signed["hex"])
        self.generate(node, 1)
        assert_equal(self.quantum_coins(w), [])
        self.fund(addresses[4], 2 * UNIT)
        self.spend(w, 1 * UNIT)

        self.log.info("An encrypted wallet needs its passphrase for the seed")
        self.fund(addresses[5], 4 * UNIT)
        self.fund(addresses[6], 1 * UNIT)
        w.encryptwallet(PASSPHRASE)
        assert_equal(len(self.quantum_coins(w)), 2)
        assert_equal(self.quantum_descriptors(w)[0]["desc"], public)
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase with walletpassphrase first", w.listdescriptors, True)
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase with walletpassphrase first", w.sendtoaddress, outside_address, Decimal("0.1"))
        assert_raises_rpc_error(-14, "wallet passphrase entered was incorrect", w.walletpassphrase, "another passphrase", 60)
        with self.unlocked(w):
            assert_equal(self.quantum_descriptors(w, private=True)[0]["desc"], private)
            self.spend(w, 1 * UNIT)
        self.restart_node(0)
        node.loadwallet("w")
        w = node.get_wallet_rpc("w")
        self.funder.rescan_utxos()
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase with walletpassphrase first", w.listdescriptors, True)
        assert_raises_rpc_error(-14, "wallet passphrase entered was incorrect", w.walletpassphrase, "another passphrase", 60)
        self.fund(addresses[8], 3 * UNIT)
        with self.unlocked(w):
            assert_equal(self.quantum_descriptors(w, private=True)[0]["desc"], private)
            self.spend(w, 1 * UNIT)
            # A second descriptor of the same seed, imported while the wallet is unlocked.
            change_private = descsum_create(f"qsh(pk(pqhdseed({SEED})/10002h/1h/9h/0h/1h/*h))")
            self.import_ok(w, change_private, range_end=2)
        assert_equal(len(self.quantum_descriptors(w)), 2)
        # A locked wallet takes no descriptor.
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase with walletpassphrase first", w.importdescriptors, [{"desc": private, "timestamp": "now", "range": [0, 2]}])
        self.fund(addresses[11], 2 * UNIT)
        remaining = self.quantum_coins(w)
        assert_greater_than(len(remaining), 0)

        self.log.info("Another wallet restores the coins from the descriptor with the seed")
        create_wallet_without_quantum_keys(node, "restored")
        restored = node.get_wallet_rpc("restored")
        self.import_ok(restored, private, range_end=20, timestamp=0)
        assert_equal(self.quantum_coins(restored), remaining)
        self.spend(restored, 1 * UNIT)
        assert_greater_than(len(remaining), len(self.quantum_coins(w)))

        self.log.info("The PSBT commands sign a PQ input when the wallet has every key of it")
        coin = self.quantum_coins(restored)[0]
        psbt = restored.walletcreatefundedpsbt(inputs=[{"txid": coin[0], "vout": coin[1]}], outputs=[{outside_address: Decimal("0.01")}], options={"add_inputs": False, "fee_rate": 25, "change_type": "bech32"})["psbt"]
        processed = restored.walletprocesspsbt(psbt)
        assert_equal(processed["complete"], True)
        txid = node.sendrawtransaction(processed["hex"])
        self.generate(node, 1)
        assert_equal(restored.gettransaction(txid)["confirmations"], 1)
        assert coin not in self.quantum_coins(restored)
        self.fund(addresses[12], 2 * UNIT)
        coin = self.quantum_coins(restored)[0]
        sent = restored.sendall(recipients=[outside_address], inputs=[{"txid": coin[0], "vout": coin[1]}], fee_rate=25)
        assert_equal(sent["complete"], True)
        self.generate(node, 1)
        assert coin not in self.quantum_coins(restored)

        self.log.info("The wallet exported without secrets watches the same addresses")
        export_path = self.nodes[0].datadir_path / "restored_watchonly_export"
        restored.exportwatchonlywallet(export_path)
        node.restorewallet("exported", export_path)
        exported = node.get_wallet_rpc("exported")
        assert_equal(exported.getwalletinfo()["private_keys_enabled"], False)
        assert_equal(self.quantum_descriptors(exported), self.quantum_descriptors(restored))
        assert_equal(self.quantum_coins(exported), self.quantum_coins(restored))
        self.fund(addresses[14], 1 * UNIT)
        assert_equal(self.quantum_coins(exported), self.quantum_coins(restored))
        assert_greater_than(len(self.quantum_coins(exported)), 0)
        assert_equal(exported.getaddressinfo(addresses[14])["ismine"], True)
        # It has the public keys, and nothing to sign with.
        coin = self.quantum_coins(exported)[0]
        raw = node.createrawtransaction([{"txid": coin[0], "vout": coin[1]}], [{outside_address: Decimal("0.01")}])
        assert_equal(exported.signrawtransactionwithwallet(raw)["complete"], False)
        assert_equal(restored.signrawtransactionwithwallet(raw)["complete"], True)

        self.log.info("A secp256k1 key with a PQ key, and two of two")
        create_wallet_without_quantum_keys(node, "hybrid")
        hybrid = node.get_wallet_rpc("hybrid")
        hybrid_private = descsum_create(f"qsh(and({XPRV}/0/*,pqhdseed({SEED})/10003h/1h/7h/0h/0h/*h))")
        multi_private = descsum_create(f"qsh(multi(2,pqhdseed({SEED})/10002h/1h/11h/0h/0h/*h,{XPRV}/1/*))")
        self.import_ok(hybrid, hybrid_private, range_end=2)
        self.import_ok(hybrid, multi_private, range_end=2)
        hybrid_address = node.deriveaddresses(hybrid_private, [0, 2])[2]
        multi_address = node.deriveaddresses(multi_private, [0, 2])[1]
        self.fund(hybrid_address, 2 * UNIT)
        self.fund(multi_address, 2 * UNIT)
        assert_equal(hybrid.getbalance(), Decimal("0.4"))
        info = hybrid.getaddressinfo(hybrid_address)
        assert_equal(info["sigsrequired"], 2)
        assert_equal([len(key) // 2 for key in info["pubkeys"]], [33, 898])
        info = hybrid.getaddressinfo(multi_address)
        assert_equal(info["sigsrequired"], 2)
        assert_equal([len(key) // 2 for key in info["pubkeys"]], [2593, 33])
        assert_equal(sorted(d["desc"] for d in self.quantum_descriptors(hybrid, private=True)), sorted([hybrid_private, multi_private]))
        decoded = self.spend(hybrid, 3 * UNIT, max_extra_vbytes=12)
        witness_sizes = sorted(len(vin["txinwitness"]) for vin in decoded["vin"])
        # and(): two signatures and the script. multi(): the empty item, two signatures and the script.
        assert_equal(witness_sizes, [3, 4])
        # With the secp256k1 key only, the PQ public keys cannot be derived.
        create_wallet_without_quantum_keys(node, "half")
        half = node.get_wallet_rpc("half")
        self.import_fails(half, descsum_create(f"qsh(and({XPRV}/0/*,pqhd({seed_id})/10003h/1h/7h/0h/0h/*h))"), -4, "Cannot expand descriptor. Probably because of hardened derivations without private keys provided", range_end=2)

        self.log.info("Active descriptors: the address types quantum and quantum-hybrid")
        create_wallet_without_quantum_keys(node, "active")
        active = node.get_wallet_rpc("active")
        assert_raises_rpc_error(-12, "Error: No quantum addresses available.", active.getnewaddress, "", "quantum")
        assert_raises_rpc_error(-12, "Error: No quantum-hybrid addresses available.", active.getnewaddress, "", "quantum-hybrid")
        assert_raises_rpc_error(-12, "Error: No quantum addresses available.", active.getrawchangeaddress, "quantum")
        assert_raises_rpc_error(-5, "Unknown address type 'quantum_hybrid'", active.getnewaddress, "", "quantum_hybrid")
        receive = descsum_create(f"qsh(pk(pqhdseed({SEED})/10002h/1h/9h/1h/0h/*h))")
        change = descsum_create(f"qsh(pk(pqhdseed({SEED})/10002h/1h/9h/1h/1h/*h))")
        hybrid_receive = descsum_create(f"qsh(and({XPRV}/5/*,pqhdseed({SEED})/10003h/1h/9h/1h/0h/*h))")
        result = active.importdescriptors([
            {"desc": receive, "timestamp": "now", "active": True, "range": [0, 3]},
            {"desc": change, "timestamp": "now", "active": True, "internal": True, "range": [0, 3]},
            {"desc": hybrid_receive, "timestamp": "now", "active": True, "range": [0, 3]},
        ])
        assert_equal([(r["success"], r.get("warnings", [])) for r in result], [(True, [])] * 3)
        by_desc = {d["desc"]: d for d in self.quantum_descriptors(active, private=True)}
        assert_equal((by_desc[receive]["active"], by_desc[receive]["internal"]), (True, False))
        assert_equal((by_desc[change]["active"], by_desc[change]["internal"]), (True, True))
        assert_equal((by_desc[hybrid_receive]["active"], by_desc[hybrid_receive]["internal"]), (True, False))
        # The addresses come in the order of the descriptor.
        assert_equal([active.getnewaddress("", "quantum") for _ in range(2)], node.deriveaddresses(receive, [0, 1]))
        assert_equal(active.getrawchangeaddress("quantum"), node.deriveaddresses(change, [0, 0])[0])
        assert_equal(active.getnewaddress("", "quantum-hybrid"), node.deriveaddresses(hybrid_receive, [0, 0])[0])
        assert_raises_rpc_error(-12, "Error: No quantum-hybrid addresses available.", active.getrawchangeaddress, "quantum-hybrid")
        info = active.getaddressinfo(node.deriveaddresses(change, [0, 0])[0])
        assert_equal((info["ismine"], info["ischange"]), (True, True))
        # The usual address type of the wallet is as before.
        assert_equal(active.getaddressinfo(active.getnewaddress())["witness_version"], 0)
        # A payment with the change type asked for: the change is at the next address of the change descriptor.
        self.fund(node.deriveaddresses(receive, [0, 1])[1], 3 * UNIT)
        txid = active.send(outputs=[{outside_address: Decimal("0.1")}], fee_rate=25, change_type="quantum")["txid"]
        decoded = active.gettransaction(txid=txid, verbose=True)["decoded"]
        change_outputs = [out for out in decoded["vout"] if out["scriptPubKey"]["address"] != outside_address]
        assert_equal([out["scriptPubKey"]["address"] for out in change_outputs], [node.deriveaddresses(change, [1, 1])[0]])
        assert_equal(change_outputs[0]["scriptPubKey"]["type"], "witness_v2_scripthash")
        entry = node.getmempoolentry(txid)
        assert_equal(entry["fees"]["base"] * COIN, entry["vsize"] * 25)
        self.generate(node, 1)
        assert_equal(len(self.quantum_coins(active)), 1)
        # After a restart the descriptors are still the active ones.
        self.restart_node(0)
        for name in ("w", "half", "active"):
            node.loadwallet(name)
        self.funder.rescan_utxos()
        w, half, active = (node.get_wallet_rpc(name) for name in ("w", "half", "active"))
        assert_equal(active.getnewaddress("", "quantum"), node.deriveaddresses(receive, [2, 2])[0])
        assert_equal(active.getrawchangeaddress("quantum"), node.deriveaddresses(change, [2, 2])[0])
        # The key pool of an active PQ descriptor is filled like the others.
        before = {d["desc"]: d for d in self.quantum_descriptors(active, private=True)}[receive]
        active.keypoolrefill(9)
        after = {d["desc"]: d for d in self.quantum_descriptors(active, private=True)}[receive]
        assert_equal(after["range"], [0, before["next_index"] + 9 - 1])
        assert_greater_than(after["range"][1], before["range"][1])
        # A wallet with nothing but an active PQ descriptor gives addresses.
        node.createwallet(wallet_name="onlypq", blank=True)
        onlypq = node.get_wallet_rpc("onlypq")
        only = descsum_create(f"qsh(pk(pqhdseed({SEED})/10002h/1h/9h/3h/0h/*h))")
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", onlypq.getnewaddress, "", "quantum")
        result = onlypq.importdescriptors([{"desc": only, "timestamp": "now", "active": True, "range": [0, 2]}])
        assert_equal(result[0]["success"], True)
        assert_equal(onlypq.getnewaddress("", "quantum"), node.deriveaddresses(only, [0, 0])[0])
        assert_raises_rpc_error(-12, "Error: No bech32 addresses available.", onlypq.getnewaddress)
        # A script that secp256k1 signatures alone can satisfy has no address type.
        no_type = descsum_create(f"qsh(multi(1,{XPRV}/6/*,pqhdseed({SEED})/10003h/1h/9h/2h/0h/*h))")
        result = active.importdescriptors([{"desc": no_type, "timestamp": "now", "active": True, "range": [0, 1]}])
        assert_equal((result[0]["success"], result[0]["warnings"]), (True, ["Unknown output type, cannot set descriptor to active."]))
        # A command that makes a script from secp256k1 keys does not take the PQ types. (The wallet
        # makes its own PQ descriptors with createwalletdescriptor: wallet_quantum_create.py.)
        for name in ("quantum", "quantum-hybrid"):
            assert_raises_rpc_error(-5, f"createmultisig cannot create {name} multisig addresses", node.createmultisig, 1, ["0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"], name)

        self.log.info("A wallet without private keys watches a PQ address, and takes no seed")
        node.createwallet(wallet_name="watch", disable_private_keys=True)
        watch = node.get_wallet_rpc("watch")
        self.import_fails(watch, private, -4, "Cannot import private keys to a wallet with private keys disabled", range_end=2)
        written_out = w.getaddressinfo(addresses[7])["desc"]
        self.import_ok(watch, written_out)
        self.fund(addresses[7], 1 * UNIT)
        assert_equal(watch.getbalance(), Decimal("0.1"))
        assert_equal(watch.getaddressinfo(addresses[7])["ismine"], True)
        assert_equal(watch.listunspent()[0]["solvable"], True)
        # A wallet with private keys does not take a descriptor without them.
        self.import_fails(half, written_out, -4, "Cannot import descriptor without private keys to a wallet with private keys enabled")

    def unlocked(self, wallet):
        class Unlocked:
            def __enter__(self):
                wallet.walletpassphrase(PASSPHRASE, 600)

            def __exit__(self, *args):
                wallet.walletlock()
        return Unlocked()


if __name__ == '__main__':
    WalletQuantumDescriptorsTest(__file__).main()
