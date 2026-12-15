#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Recover payments beyond a PQ key pool or to a scheme first used after a backup."""

import os
import re

from test_framework.messages import CBlockLocator, ser_string
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

PASSPHRASE = "for regtest only"
KEYPOOL = 4
TYPES = ("quantum", "quantum-hybrid")
PREFERRED = "ml-dsa-44"
FALCON = "falcon-512"
SCHEME_WARNING = ('Payments to post-quantum addresses given out after this backup with a signature scheme that is not the selected one '
                  'may be missing. To find them, note the selected schemes, select that scheme ("setquantumscheme"), refill its '
                  'key pool ("keypoolrefill"), select the noted schemes again and scan the blockchain again.')
ADVICE = "Post-quantum keys of the scheme {} were added. Backups made before do not contain them: make a new backup."


class WalletQuantumRestoreTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.uses_wallet = True
        self.extra_args = [[f"-keypool={KEYPOOL}"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def backup(self, name):
        path = os.path.join(self.options.tmpdir, name + ".bak")
        self.nodes[0].get_wallet_rpc(name).backupwallet(path)
        return path, self.nodes[0].getblockcount()

    def restore(self, name, backup):
        node = self.nodes[0]
        path, height = backup
        warnings = node.restorewallet(name, path)["warnings"]
        assert_equal(len(warnings), 2)
        assert_equal(warnings[1], SCHEME_WARNING)
        match = re.search(r'unlock the wallet, then run "rescanblockchain (\d+)"', warnings[0])
        assert match, warnings
        start = int(match.group(1))
        assert_equal(start, height)
        wallet = node.get_wallet_rpc(name)
        assert_equal(wallet.walletpassphrase(PASSPHRASE, 600), None)
        return wallet, start

    def pay(self, addresses):
        self.miner.send(outputs=[{address: 1} for address in addresses], fee_rate=25)
        self.generatetoaddress(self.nodes[0], 1, self.sink)

    def check_payments(self, wallet, addresses):
        assert_equal(sorted(u["address"] for u in wallet.listunspent()), sorted(addresses))
        assert_equal(wallet.getbalance(), len(addresses))

    def test_pool(self, name, empty):
        node = self.nodes[0]
        node.createwallet(wallet_name=name, passphrase=PASSPHRASE)
        wallet = node.get_wallet_rpc(name)
        if empty:
            for kind in TYPES:
                for _ in range(KEYPOOL):
                    wallet.getnewaddress("", kind)
                assert_raises_rpc_error(-12, "Keypool ran out", wallet.getnewaddress, "", kind)
        backup = self.backup(name)
        wallet.walletpassphrase(PASSPHRASE, 600)
        count = 2 if empty else KEYPOOL + 2
        pairs = [[wallet.getnewaddress("", kind) for kind in TYPES] for _ in range(count)]
        # Separate blocks force the scan to encounter the highest indexes first.
        for pair in reversed(pairs):
            self.pay(pair)
        paid = [address for pair in pairs for address in pair]
        self.check_payments(wallet, paid)
        node.unloadwallet(name)

        restored = name + "_restored"
        wallet, start = self.restore(restored, backup)
        assert len(wallet.listunspent()) < len(paid)
        if count > KEYPOOL:
            wallet.keypoolrefill(count)
        wallet.rescanblockchain(start)
        self.check_payments(wallet, paid)
        sent = wallet.sendall(recipients=[self.sink], fee_rate=25)
        self.generatetoaddress(node, 1, self.sink)
        assert_equal(wallet.gettransaction(sent["txid"])["confirmations"], 1)
        assert_equal(wallet.getbalance(), 0)
        node.unloadwallet(restored)
        assert_equal(node.loadwallet(restored).get("warnings", []), [])
        node.unloadwallet(restored)

    def test_scheme(self, name, *, switch=False, beyond_pool=False):
        node = self.nodes[0]
        node.createwallet(wallet_name=name, passphrase=PASSPHRASE)
        wallet = node.get_wallet_rpc(name)
        backup = self.backup(name)
        wallet.walletpassphrase(PASSPHRASE, 600)
        with node.assert_debug_log([ADVICE.format(FALCON)]):
            if switch:
                wallet.setquantumscheme(FALCON)
                paid = [wallet.getnewaddress("", kind) for kind in TYPES]
            else:
                count = 9 if beyond_pool else 1
                addresses = [wallet.getnewaddress("", "quantum", FALCON) for _ in range(count)]
                paid = addresses[-3:] if beyond_pool else addresses
        expected = FALCON if switch else PREFERRED
        assert_equal({d["scheme"] for d in wallet.getwalletinfo()["quantum"]}, {expected})
        self.pay(paid)
        self.check_payments(wallet, paid)
        node.unloadwallet(name)

        # A separate restore shows what unlocking and scanning alone miss.
        control = name + "_control"
        wallet, start = self.restore(control, backup)
        self.check_payments(wallet, [])
        wallet.rescanblockchain(start)
        self.check_payments(wallet, [])
        node.unloadwallet(control)

        restored = name + "_restored"
        wallet, start = self.restore(restored, backup)
        with node.assert_debug_log([ADVICE.format(FALCON)]):
            wallet.setquantumscheme(FALCON)
        if beyond_pool:
            # Refill while Falcon is active. Only then return to the preferred scheme.
            wallet.keypoolrefill(12)
        with node.assert_debug_log([], unexpected_msgs=["Post-quantum keys of the scheme"]):
            wallet.setquantumscheme(PREFERRED)
        wallet.rescanblockchain(start)
        self.check_payments(wallet, paid)
        assert_equal({d["scheme"] for d in wallet.getwalletinfo()["quantum"]}, {PREFERRED})
        node.unloadwallet(restored)

    def test_inactive_scheme(self):
        def select_original_schemes(wallet):
            wallet.setquantumscheme(PREFERRED, "quantum")
            wallet.setquantumscheme("ml-dsa-65", "quantum-hybrid")

        def selected_schemes(wallet):
            return {(d["address_type"], d["internal"]): d["scheme"] for d in wallet.getwalletinfo()["quantum"]}

        def issue_falcon(wallet):
            addresses = []
            for kind in TYPES:
                addresses.append(wallet.getnewaddress("", kind, FALCON))
                addresses.append(wallet.getrawchangeaddress(kind, FALCON))
            return addresses

        def check_exhausted(wallet):
            pools = [(d["range"][1], d["next_index"]) for d in wallet.listdescriptors()["descriptors"]
                     if d["desc"] in falcon_descs]
            assert_equal(pools, [(KEYPOOL - 1, KEYPOOL)] * 4)

        def outpoints(wallet):
            return {(u["txid"], u["vout"]) for u in wallet.listunspent()}

        node = self.nodes[0]
        node.createwallet(wallet_name="inactive", passphrase=PASSPHRASE)
        wallet = node.get_wallet_rpc("inactive")
        wallet.walletpassphrase(PASSPHRASE, 600)
        falcon_descs = {d["desc"] for d in wallet.setquantumscheme(FALCON)}
        select_original_schemes(wallet)
        wallet.walletlock()
        for _ in range(KEYPOOL):
            issue_falcon(wallet)
        check_exhausted(wallet)
        backup = self.backup("inactive")

        wallet.walletpassphrase(PASSPHRASE, 600)
        first = issue_falcon(wallet)
        second = issue_falcon(wallet)
        expected_next = issue_falcon(wallet)
        self.pay(second)
        self.pay(first)
        self.check_payments(wallet, first + second)
        paid = outpoints(wallet)
        assert_equal(len(paid), 8)
        node.unloadwallet("inactive")

        # Selecting an existing scheme does not refill its exhausted pools.
        wallet, start = self.restore("inactive_control", backup)
        wallet.setquantumscheme(FALCON)
        select_original_schemes(wallet)
        wallet.rescanblockchain(start)
        self.check_payments(wallet, [])
        check_exhausted(wallet)
        node.unloadwallet("inactive_control")

        wallet, start = self.restore("inactive_restored", backup)
        original = selected_schemes(wallet)
        wallet.setquantumscheme(FALCON)
        wallet.keypoolrefill()
        select_original_schemes(wallet)
        wallet.rescanblockchain(start)
        assert_equal(outpoints(wallet), paid)
        assert_equal(selected_schemes(wallet), original)
        assert_equal(issue_falcon(wallet), expected_next)
        sent = wallet.sendall(recipients=[self.sink], fee_rate=25)
        self.generatetoaddress(node, 1, self.sink)
        assert_equal(wallet.gettransaction(sent["txid"])["confirmations"], 1)
        assert_equal(wallet.getbalance(), 0)
        node.unloadwallet("inactive_restored")
        assert_equal(node.loadwallet("inactive_restored").get("warnings", []), [])
        node.unloadwallet("inactive_restored")

    def test_warnings(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="blank", blank=True, passphrase=PASSPHRASE)
        path, _ = self.backup("blank")
        node.unloadwallet("blank")
        assert_equal(node.restorewallet("blank_copy", path).get("warnings", []), [])
        node.unloadwallet("blank_copy")

        node.createwallet("plain")
        path, _ = self.backup("plain")
        node.unloadwallet("plain")
        assert_equal(node.restorewallet("plain_copy", path)["warnings"], [SCHEME_WARNING])
        wallet = node.get_wallet_rpc("plain_copy")
        for rpc in ("setquantumscheme", "getnewaddress", "getrawchangeaddress"):
            assert "make a new backup" in node.help(rpc)
        with node.assert_debug_log([ADVICE.format("ml-dsa-65")]):
            wallet.getrawchangeaddress("quantum-hybrid", "ml-dsa-65")
        with node.assert_debug_log([ADVICE.format(FALCON)]):
            wallet.setquantumscheme(FALCON)
        with node.assert_debug_log([], unexpected_msgs=["Post-quantum keys of the scheme"]):
            wallet.getrawchangeaddress("quantum-hybrid", "ml-dsa-65")
            wallet.setquantumscheme(PREFERRED)
            wallet.getnewaddress("", "quantum", FALCON)
            wallet.setquantumscheme(FALCON)
        node.unloadwallet("plain_copy")

    def test_unknown_height(self):
        try:
            import sqlite3
        except ImportError:
            self.log.info("Skipping locator edits because Python SQLite is unavailable")
            return

        node = self.nodes[0]
        node.createwallet(wallet_name="locator", passphrase=PASSPHRASE)
        path, _ = self.backup("locator")
        node.unloadwallet("locator")
        # A locator without our genesis would normally be rejected before the rescan.
        self.restart_node(0, extra_args=self.extra_args[0] + ["-walletcrosschain=1"])
        locator = CBlockLocator()
        locator.vHave = [1]
        key = ser_string(b"bestblock_nomerkle")
        for name in ("unmatched", "absent"):
            conn = sqlite3.connect(path)
            with conn:
                if name == "unmatched":
                    cursor = conn.execute("UPDATE main SET value = ? WHERE key = ?", (locator.serialize(), key))
                else:
                    cursor = conn.execute("DELETE FROM main WHERE key = ?", (key,))
                assert_equal(cursor.rowcount, 1)
            conn.close()
            warnings = node.restorewallet(name, path)["warnings"]
            assert_equal(len(warnings), 2)
            assert 'run "rescanblockchain"; without a height it scans the whole blockchain.' in warnings[0]
            assert_equal(warnings[1], SCHEME_WARNING)
            node.unloadwallet(name)

    def run_test(self):
        node = self.nodes[0]
        # Spend mature coinbases from the framework's cached regtest chain.
        self.miner = node.get_wallet_rpc(self.default_wallet_name)
        self.sink = self.miner.getnewaddress()

        self.log.info("Recover both PQ address types in descending payment order")
        self.test_pool("full", empty=False)
        self.test_pool("empty", empty=True)
        self.log.info("Restore a scheme used by default, for one address, or beyond a fresh pool")
        self.test_scheme("switched", switch=True)
        self.test_scheme("single")
        self.test_scheme("gap", beyond_pool=True)
        self.log.info("Recover payments beyond the exhausted pools of an inactive scheme in the backup")
        self.test_inactive_scheme()
        self.log.info("Check the scope of restore warnings and backup advice")
        self.test_warnings()
        self.test_unknown_height()


if __name__ == "__main__":
    WalletQuantumRestoreTest(__file__).main()
