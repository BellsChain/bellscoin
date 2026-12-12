#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A wallet from before post-quantum keys gets them when it is loaded or unlocked.

Such a wallet was made by version 3, or by this version with -walletquantumkeys=0,
which is how this test makes them. When it is loaded (an encrypted one: when it is
unlocked) it gets one seed of PQ keys and the descriptors of both PQ address types,
as a new wallet has them. Before that the wallet file is copied into the wallet
directory, since version 3 does not open the wallet afterwards, and the user is
told to make a new backup.
"""

import os
import re
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

KEYPOOL = 3
OFF = ["-walletquantumkeys=0", f"-keypool={KEYPOOL}"]
ON = [f"-keypool={KEYPOOL}"]
PASSPHRASE = "a passphrase"
ADDED = (r'Post-quantum keys were added to the wallet "{}"\. Make a new backup of it: earlier backups do not contain these keys\. '
         r'Bells Core 3\.x cannot open the wallet any more; a copy of the wallet file as it was before is at "(.*)"\.')


class WalletQuantumExistingWalletTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [OFF]
        self.uses_wallet = True
        self.wallet_names = []  # no wallet that the node loads when it starts, other than the one of the test

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def usual(self, wallet):
        return sorted(d["desc"] for d in wallet.listdescriptors()["descriptors"] if not d["desc"].startswith("qsh("))

    def quantum(self, wallet):
        return sorted(d["desc"] for d in wallet.listdescriptors()["descriptors"] if d["desc"].startswith("qsh("))

    def copies(self, name):
        """The copies of the file of a wallet that were made before PQ keys were added to it."""
        return sorted(f for f in os.listdir(self.nodes[0].wallets_path) if re.fullmatch(re.escape(name) + r"_\d+\.pre-quantum\.bak", f))

    def check_notice(self, warnings, name):
        """The one warning of a wallet that got its keys. Returns the path of the copy."""
        assert_equal(len(warnings), 1)
        notice = re.fullmatch(ADDED.format(re.escape(name)), warnings[0])
        assert notice, warnings
        copy = notice.group(1)
        assert_equal(os.path.dirname(copy), str(self.nodes[0].wallets_path))
        assert_equal([os.path.basename(copy)], self.copies(name))
        assert os.path.getsize(copy) > 0
        return copy

    def check_old(self, wallet):
        assert_equal(len(self.usual(wallet)), 8)
        assert_equal(self.quantum(wallet), [])
        assert_equal(wallet.getwalletinfo()["quantum"], [])

    def check_upgraded(self, wallet, usual_before):
        """Returns the id of the seed."""
        assert_equal(self.usual(wallet), usual_before)
        listed = [d for d in wallet.listdescriptors()["descriptors"] if d["desc"].startswith("qsh(")]
        assert_equal(len(listed), 4)
        for d in listed:
            assert_equal((d["active"], d["range"], d["next_index"]), (True, [0, KEYPOOL - 1], 0))
        info = wallet.getwalletinfo()["quantum"]
        seed_ids = {e["seedid"] for e in info}
        assert_equal(len(seed_ids), 1)
        seed_id = seed_ids.pop()
        assert_equal(sorted((e["address_type"], e["internal"], e["scheme"]) for e in info),
                     sorted((address_type, internal, "ml-dsa-44") for address_type in ("quantum", "quantum-hybrid") for internal in (False, True)))
        fingerprint = re.search(r"\[([0-9a-f]{8})/", next(d for d in usual_before if d.startswith("wpkh("))).group(1)
        assert_equal(sorted(d["desc"].split("#")[0] for d in listed if d["desc"].startswith("qsh(pk(")),
                     [f"qsh(pk(pqhd({seed_id})/10002h/1h/9h/0h/{change}h/*h))" for change in (0, 1)])
        for d in listed:
            if d["desc"].startswith("qsh(and("):
                assert d["desc"].startswith(f"qsh(and([{fingerprint}/10003h/1h/0h]"), d["desc"]
        return seed_id

    def run_test(self):
        node = self.nodes[0]
        self.log.info("Wallets made with -walletquantumkeys=0 are as version 3 made them")
        node.createwallet(wallet_name="miner")
        miner = node.get_wallet_rpc("miner")
        for _ in range(11):  # in parts: one call for all of them is too long for a slow node
            self.generatetoaddress(node, 10, miner.getnewaddress())
        addresses = {}
        usual = {}
        for name in ("plain", "enc", "second", "boot", "kept"):
            node.createwallet(wallet_name=name, passphrase=PASSPHRASE if name == "enc" else None, load_on_startup=True if name == "boot" else None)
            w = node.get_wallet_rpc(name)
            self.check_old(w)
            assert_raises_rpc_error(-12, "Error: No quantum addresses available.", w.getnewaddress, "", "quantum")
            addresses[name] = w.getnewaddress()
            usual[name] = self.usual(w)
            miner.sendtoaddress(addresses[name], 1)
        node.createwallet(wallet_name="blank", blank=True)
        node.createwallet(wallet_name="watch", disable_private_keys=True)
        self.generate(node, 1)
        plain = node.get_wallet_rpc("plain")
        old_backup = os.path.join(self.options.tmpdir, "plain.backup")
        plain.backupwallet(old_backup)

        self.log.info("With the option off nothing is added: at load, at unlock, at encryption")
        node.unloadwallet("plain")
        assert_equal(node.loadwallet("plain").get("warnings", []), [])
        self.check_old(node.get_wallet_rpc("plain"))
        enc = node.get_wallet_rpc("enc")
        assert_equal(enc.walletpassphrase(PASSPHRASE, 60), None)
        self.check_old(enc)
        enc.walletlock()
        kept = node.get_wallet_rpc("kept")
        kept.encryptwallet(PASSPHRASE)
        assert_equal(len(self.usual(kept)), 16)
        assert_equal(self.quantum(kept), [])
        assert_equal(os.listdir(node.wallets_path).count("plain"), 1)
        assert_equal([f for f in os.listdir(node.wallets_path) if f.endswith(".bak")], [])

        self.log.info("A wallet that the node loads when it starts")
        self.stop_node(0)
        with node.assert_debug_log(expected_msgs=["[boot] Post-quantum keys added. Copy of the wallet file from before: "]):
            self.start_node(0, extra_args=ON)
        assert_equal(node.listwallets(), ["boot"])
        boot = node.get_wallet_rpc("boot")
        self.check_upgraded(boot, usual["boot"])
        boot_copy = os.path.join(node.wallets_path, self.copies("boot")[0])
        assert_equal(len(self.copies("boot")), 1)
        # The node says it where the user of bellsd sees it
        boot_notice = ADDED.format("boot").replace("\\", "").replace("(.*)", boot_copy)
        self.stop_node(0, expected_stderr=f"Warning: {boot_notice}")
        self.start_node(0, extra_args=ON)
        assert_equal(len(self.copies("boot")), 1)
        self.check_upgraded(node.get_wallet_rpc("boot"), usual["boot"])
        node.unloadwallet("boot")
        node.loadwallet("miner")
        miner = node.get_wallet_rpc("miner")

        self.log.info("A wallet that is loaded: it gets the keys, after its file was copied")
        loaded = node.loadwallet("plain")
        plain_copy = self.check_notice(loaded.get("warnings", []), "plain")
        plain = node.get_wallet_rpc("plain")
        seed_id = self.check_upgraded(plain, usual["plain"])
        assert_equal(plain.getbalance(), 1)
        assert_equal(plain.getaddressinfo(addresses["plain"])["ismine"], True)
        # The keys work: receive on a PQ address and spend from it
        address = plain.getnewaddress("", "quantum")
        assert_equal(plain.getaddressinfo(address)["pubkeys"][0][:2], "09")
        plain.sendtoaddress(address, 0.5)
        self.generate(node, 1)
        plain.sendall(recipients=[plain.getnewaddress("", "quantum-hybrid")])
        self.generate(node, 1)
        assert_equal(len(plain.listunspent()), 1)
        assert_equal(plain.listunspent()[0]["desc"].startswith("qsh(and("), True)
        # Once
        node.unloadwallet("plain")
        assert_equal(node.loadwallet("plain").get("warnings", []), [])
        plain = node.get_wallet_rpc("plain")
        assert_equal({e["seedid"] for e in plain.getwalletinfo()["quantum"]}, {seed_id})
        assert_equal(len(self.copies("plain")), 1)

        self.log.info("Restoring a backup from before gives other PQ keys: hence the new backup")
        restored = node.restorewallet("plain_restored", old_backup)
        self.check_notice(restored.get("warnings", []), "plain_restored")
        other_seed_id = self.check_upgraded(node.get_wallet_rpc("plain_restored"), usual["plain"])
        assert other_seed_id != seed_id
        assert_equal(node.get_wallet_rpc("plain_restored").getaddressinfo(address)["ismine"], False)
        node.unloadwallet("plain_restored")

        self.log.info("An encrypted wallet: nothing at load, the keys at the first unlock")
        assert_equal(node.loadwallet("enc").get("warnings", []), [])
        enc = node.get_wallet_rpc("enc")
        self.check_old(enc)
        assert_raises_rpc_error(-14, "Error: The wallet passphrase entered was incorrect.", enc.walletpassphrase, "another", 60)
        self.check_old(enc)
        assert_equal(self.copies("enc"), [])
        unlocked = enc.walletpassphrase(PASSPHRASE, 600)
        self.check_notice(unlocked["warnings"], "enc")
        enc_seed_id = self.check_upgraded(enc, usual["enc"])
        private = [d["desc"] for d in enc.listdescriptors(True)["descriptors"] if d["desc"].startswith("qsh(")]
        seeds = {re.search(r"pqhdseed\(([0-9a-f]{64})\)", d).group(1) for d in private}
        assert_equal(len(seeds), 1)
        assert_equal(enc.walletpassphrase(PASSPHRASE, 600), None)
        enc.walletlock()
        # Locked, it gives the addresses of the keys it made, and signs with them once unlocked
        enc_address = enc.getnewaddress("", "quantum")
        miner.sendtoaddress(enc_address, 1)
        self.generate(node, 1)
        assert_equal(enc.walletpassphrase(PASSPHRASE, 600), None)
        enc.sendall(recipients=[miner.getnewaddress()])
        self.generate(node, 1)
        assert_equal(enc.getbalance(), 0)
        assert_equal(len(self.copies("enc")), 1)
        # The seed is in the file encrypted
        node.unloadwallet("enc")
        with open(node.wallets_path / "enc" / "wallet.dat", "rb") as f:
            assert bytes.fromhex(seeds.pop()) not in f.read()
        assert_equal(node.loadwallet("enc").get("warnings", []), [])
        assert_equal({e["seedid"] for e in node.get_wallet_rpc("enc").getwalletinfo()["quantum"]}, {enc_seed_id})

        self.log.info("Wallets that make no keys of their own are left as they are")
        for name in ("blank", "watch"):
            assert_equal(node.loadwallet(name).get("warnings", []), [])
            assert_equal(node.get_wallet_rpc(name).listdescriptors()["descriptors"], [])
            assert_equal(self.copies(name), [])

        self.log.info("No copy, no keys: a file with the name of the copy is not written over")
        now = int(time.time())
        node.setmocktime(now)
        in_the_way = node.wallets_path / f"second_{now}.pre-quantum.bak"
        with open(in_the_way, "w", encoding="utf8") as f:
            f.write("not a wallet")
        loaded = node.loadwallet("second")
        assert_equal(loaded.get("warnings", []), [f'Post-quantum keys were not added to the wallet "second", because a copy of the wallet file could not be made at "{in_the_way}".'])
        second = node.get_wallet_rpc("second")
        self.check_old(second)
        assert_equal(second.getbalance(), 1)
        with open(in_the_way, encoding="utf8") as f:
            assert_equal(f.read(), "not a wallet")
        os.remove(in_the_way)
        node.unloadwallet("second")
        self.check_notice(node.loadwallet("second").get("warnings", []), "second")
        self.check_upgraded(node.get_wallet_rpc("second"), usual["second"])
        node.setmocktime(0)

        self.log.info("The copy is the wallet as it was; with the option off it stays so, and a wallet that has the keys keeps them")
        self.restart_node(0, extra_args=OFF)
        assert_equal(node.restorewallet("plain_copy", plain_copy).get("warnings", []), [])
        copy = node.get_wallet_rpc("plain_copy")
        self.check_old(copy)
        assert_equal(self.usual(copy), usual["plain"])
        assert_equal(copy.getaddressinfo(addresses["plain"])["ismine"], True)
        assert_equal(node.loadwallet("plain").get("warnings", []), [])
        plain = node.get_wallet_rpc("plain")
        assert_equal(self.usual(plain), usual["plain"])
        assert_equal(len(self.quantum(plain)), 4)
        assert_equal({e["seedid"] for e in plain.getwalletinfo()["quantum"]}, {seed_id})
        assert_equal(plain.getaddressinfo(plain.getnewaddress("", "quantum"))["ismine"], True)
        assert_equal(len(self.copies("plain")), 1)


if __name__ == '__main__':
    WalletQuantumExistingWalletTest(__file__).main()
