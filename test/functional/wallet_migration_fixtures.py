#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Migrate legacy wallets that were created by Bells 3.0.0.

The wallet files are kept in data/wallet_migration, with a manifest of their
addresses. No program of an older release is needed. The files hold keys that
were made for this test.
"""
import json
from pathlib import Path
import shutil
import struct

from test_framework.messages import COIN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

BTREE_MAGIC = 0x053162
LEGACY_WARNING = "This wallet is a legacy wallet and will need to be migrated with migratewallet before it can be loaded"


class WalletMigrationFixturesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def check_addresses(self, wallet, addresses):
        for entry in addresses:
            info = wallet.getaddressinfo(entry["address"])
            assert info["ismine"]
            assert_equal(info["pubkey"], entry["pubkey"])
            assert_equal(info["labels"], ["received"])

    def check_received(self, wallet, count):
        assert_equal(wallet.getwalletinfo()["txcount"], count)
        assert_equal(wallet.getbalances()["mine"]["trusted"] * COIN, count * self.reward)

    def check_spends(self, wallet):
        """Send everything away, which needs a signature of every key."""
        txid = wallet.sendall(recipients=[self.receiver.getnewaddress()])["txid"]
        self.generate(self.nodes[0], 1)
        assert_equal(wallet.gettransaction(txid)["confirmations"], 1)
        assert_equal(wallet.getbalances()["mine"]["trusted"], 0)

    def run_test(self):
        node = self.nodes[0]
        self.reward = node.getblocktemplate({"rules": ["segwit"]})["coinbasevalue"]
        self.receiver = node.get_wallet_rpc(self.default_wallet_name)
        fixtures = Path(self.config["environment"]["SRCDIR"]) / "test" / "functional" / "data" / "wallet_migration"
        manifest = json.loads((fixtures / "manifest.json").read_text(encoding="utf8"))
        wallets = {wallet["name"]: wallet for wallet in manifest["wallets"]}
        basic = wallets["legacy_3_0_0_bdb_basic"]
        encrypted = wallets["legacy_3_0_0_bdb_encrypted"]
        watchonly = wallets["legacy_3_0_0_bdb_watchonly"]

        self.log.info("Copy the wallets of Bells 3.0.0 into the wallet directory")
        originals = {}
        for name in wallets:
            (node.wallets_path / name).mkdir()
            shutil.copyfile(fixtures / name / "wallet.dat", node.wallets_path / name / "wallet.dat")
            originals[name] = (node.wallets_path / name / "wallet.dat").read_bytes()
            assert_equal(struct.unpack("QII", originals[name][:16])[2], BTREE_MAGIC)
        warnings = {wallet["name"]: wallet.get("warnings", []) for wallet in node.listwalletdir()["wallets"]}
        for name in wallets:
            assert_equal(warnings[name], [LEGACY_WARNING])
            assert_raises_rpc_error(-18, "The wallet appears to be a Legacy wallet, please use the wallet migration tool", node.loadwallet, name)

        self.log.info("Pay to every address of the wallets, then let the coins mature")
        paid = [entry["address"] for wallet in wallets.values() for entry in wallet["addresses"]]
        paid += [basic["imported_key"]["address"], watchonly["watch_only"]["address"]]
        for address in paid:
            self.generatetoaddress(node, 1, address)
        self.generate(node, 100)

        self.log.info("Wallet with keys from its seed and one imported key")
        result = node.migratewallet(basic["name"])
        assert_equal(result["wallet_name"], basic["name"])
        assert "watchonly_name" not in result
        assert "solvables_name" not in result
        assert_equal(Path(result["backup_path"]).read_bytes(), originals[basic["name"]])
        wallet = node.get_wallet_rpc(basic["name"])
        info = wallet.getwalletinfo()
        assert_equal(info["descriptors"], True)
        assert_equal(info["format"], "sqlite")
        self.check_addresses(wallet, basic["addresses"])
        imported = wallet.getaddressinfo(basic["imported_key"]["address"])
        assert imported["ismine"]
        assert_equal(imported["pubkey"], basic["imported_key"]["pubkey"])
        assert_equal(imported["labels"], ["imported"])
        self.check_received(wallet, len(basic["addresses"]) + 1)
        node.unloadwallet(basic["name"])
        node.loadwallet(basic["name"])
        self.check_received(wallet, len(basic["addresses"]) + 1)
        assert wallet.getaddressinfo(wallet.getnewaddress())["ismine"]
        self.check_spends(wallet)

        self.log.info("Encrypted wallet")
        assert_raises_rpc_error(-4, "Error: The wallet passphrase was not provided", node.migratewallet, encrypted["name"])
        assert_raises_rpc_error(-4, "Error: The wallet passphrase entered was incorrect.", node.migratewallet, encrypted["name"], "wrong passphrase")
        assert_equal((node.wallets_path / encrypted["name"] / "wallet.dat").read_bytes(), originals[encrypted["name"]])
        result = node.migratewallet(encrypted["name"], encrypted["passphrase"])
        assert_equal(Path(result["backup_path"]).read_bytes(), originals[encrypted["name"]])
        wallet = node.get_wallet_rpc(encrypted["name"])
        assert_equal(wallet.getwalletinfo()["descriptors"], True)
        assert_equal(wallet.getwalletinfo()["unlocked_until"], 0)
        self.check_addresses(wallet, encrypted["addresses"])
        self.check_received(wallet, len(encrypted["addresses"]))
        # A locked wallet does not sign: sendall hands back an unsigned PSBT.
        unsigned = wallet.sendall(recipients=[self.receiver.getnewaddress()])
        assert_equal(unsigned["complete"], False)
        assert "txid" not in unsigned
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase with walletpassphrase first", wallet.signmessage, encrypted["addresses"][0]["address"], "message")
        wallet.walletpassphrase(encrypted["passphrase"], 60)
        self.check_spends(wallet)

        self.log.info("Wallet with a watched address: the address moves to a wallet of its own")
        result = node.migratewallet(watchonly["name"])
        assert_equal(result["watchonly_name"], watchonly["name"] + "_watchonly")
        assert "solvables_name" not in result
        wallet = node.get_wallet_rpc(watchonly["name"])
        self.check_addresses(wallet, watchonly["addresses"])
        self.check_received(wallet, len(watchonly["addresses"]))
        assert not wallet.getaddressinfo(watchonly["watch_only"]["address"])["ismine"]
        watching = node.get_wallet_rpc(result["watchonly_name"])
        assert_equal(watching.getwalletinfo()["private_keys_enabled"], False)
        watched = watching.getaddressinfo(watchonly["watch_only"]["address"])
        assert watched["ismine"]
        assert_equal(watched["labels"], ["watched"])
        self.check_received(watching, 1)
        self.check_spends(wallet)

        self.log.info("A migrated wallet is not migrated again")
        for name in wallets:
            assert_raises_rpc_error(-4, "Error: This wallet is already a descriptor wallet", node.get_wallet_rpc(name).migratewallet)


if __name__ == '__main__':
    WalletMigrationFixturesTest(__file__).main()
