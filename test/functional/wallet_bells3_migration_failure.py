#!/usr/bin/env python3
# Copyright (c) 2026 The Bells developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Migrate a wallet of a Bells 3.x node when one of the new wallets cannot be loaded.

Needs the directory with bellsd and bells-cli of a Bells 3.x release that can
make wallets of the old kind:

    test/functional/wallet_bells3_migration_failure.py --bells3-bindir=/path/to/bells-3.x/bin

or the same path in the environment variable BELLS3_BINDIR. Without it the
test is skipped.

The wallet of the old kind has keys of its own and watches an address of
another wallet, so migration splits it in two: the wallet itself and a
watch-only wallet. Both are loaded at the end of the migration, the wallet
itself first. The watch-only wallet is made to fail there: a block that pays
its address cannot be read from disk, and only this wallet reads that block.

A migration that fails must leave everything as it was: the old wallet file,
no new wallets on disk or in the node, and the same settings.
"""

import json
import os
import shutil

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import (
    Binaries,
    assert_equal,
    assert_raises_rpc_error,
)

# Version that nodes report for Bells 3.x binaries, for the test framework: they are based on v28.0 or older
BELLS3_BASE_VERSION = 280000
# Magic number of a Berkeley DB btree file, as on disk on a little-endian machine
BDB_MAGIC = bytes.fromhex("62310500")
SQLITE_MAGIC = b"SQLite format 3\x00"


class Bells3MigrationFailureTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--bells3-bindir", dest="bells3_bindir", default=os.getenv("BELLS3_BINDIR"),
                            help="Directory with bellsd and bells-cli of a Bells 3.x release (default: env BELLS3_BINDIR)")

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        # 3.x makes wallets of the old kind only when asked in this way. This build keeps its blocks
        # as they are on the network, so that the test can find one in the file, and has the index
        # that lets a wallet skip the blocks that have nothing for it.
        self.extra_args = [["-deprecatedrpc=create_bdb"], ["-blocksxor=0", "-blockfilterindex=1"]]
        # Start with the wallet if there is one, but do not create wallets
        self.uses_wallet = None

    def skip_test_if_missing_module(self):
        if not self.options.bells3_bindir:
            raise SkipTest("no Bells 3.x binaries given (--bells3-bindir or BELLS3_BINDIR)")

    def setup_network(self):
        self.extra_init = [{"binaries": Binaries(self.binary_paths, self.options.bells3_bindir)}, {}]
        self.add_nodes(self.num_nodes, self.extra_args, versions=[BELLS3_BASE_VERSION, None])
        self.start_nodes()
        self.connect_nodes(1, 0)

    def wallet_file(self, name):
        return self.nodes[1].wallets_path / name / "wallet.dat"

    def magic(self, name):
        data = self.wallet_file(name).read_bytes()
        # The magic of a Berkeley DB file is at offset 12
        return SQLITE_MAGIC if data[:16] == SQLITE_MAGIC else data[12:16]

    def settings(self):
        path = self.nodes[1].chain_path / "settings.json"
        return path.read_bytes() if path.exists() else None

    def wallet_dirs(self):
        return sorted(p.name for p in self.nodes[1].wallets_path.iterdir())

    def run_test(self):
        old, new = self.nodes
        self.log.info(f"Wallet written by {old.getnetworkinfo()['subversion']}")

        try:
            old.createwallet(wallet_name="legacy", descriptors=False)
        except Exception as e:
            raise SkipTest(f"the Bells 3.x build cannot make wallets of the old kind: {e}")
        legacy = old.get_wallet_rpc("legacy")
        assert_equal(legacy.getwalletinfo()["descriptors"], False)
        old.createwallet(wallet_name="other")
        watched_address = old.get_wallet_rpc("other").getnewaddress()
        own_address = legacy.getnewaddress()
        legacy.importaddress(watched_address, "watched", False)
        assert_equal(legacy.getaddressinfo(watched_address)["iswatchonly"], True)

        self.generatetoaddress(old, 5, own_address)
        height = old.getblockcount()
        old.unloadwallet("legacy")
        self.stop_node(0)

        self.log.info("Blocks that the wallet has not seen, one of them with a payment to the watched address")
        unrelated_address = new.get_deterministic_priv_key().address
        self.generatetoaddress(new, 2, unrelated_address, sync_fun=self.no_op)
        watched_block = self.generatetoaddress(new, 1, watched_address, sync_fun=self.no_op)[0]
        self.generatetoaddress(new, 10, unrelated_address, sync_fun=self.no_op)
        tip_height = new.getblockcount()
        assert_equal(tip_height, height + 13)
        self.wait_until(lambda: new.getindexinfo()["basic block filter index"]["best_block_height"] == tip_height)
        block_bytes = bytes.fromhex(new.getblock(watched_block, 0))

        self.log.info("The wallet file is given to this build")
        shutil.copytree(old.wallets_path / "legacy", new.wallets_path / "legacy")
        original = self.wallet_file("legacy").read_bytes()
        assert_equal(self.magic("legacy"), BDB_MAGIC)
        assert_raises_rpc_error(-18, "please use the wallet migration tool (migratewallet RPC", new.loadwallet, "legacy")

        self.log.info("The block with the payment cannot be read")
        self.stop_node(1)
        block_file = new.blocks_path / "blk00000.dat"
        blocks = block_file.read_bytes()
        assert_equal(blocks.count(block_bytes), 1)
        position = blocks.index(block_bytes)
        damaged = bytearray(blocks)
        # In the merkle root of the header: the block no longer has the hash it is stored under
        damaged[position + 40] ^= 0xff
        block_file.write_bytes(damaged)
        # As after an upgrade from 3.x, where the wallet was loaded at each start: this build
        # cannot load it, says so, and starts without it
        (new.chain_path / "settings.json").write_text(json.dumps({"wallet": ["legacy"]}))
        not_loaded = (f"Warning: Failed to open database path '{new.wallets_path / 'legacy'}'. The wallet appears to be a Legacy wallet, "
                      "please use the wallet migration tool (migratewallet RPC or the GUI option).")
        self.start_node(1)
        assert_equal(new.getblockcount(), tip_height)
        assert_equal(new.listwallets(), [])
        dirs_before = self.wallet_dirs()
        settings_before = self.settings()

        self.log.info("Migration fails when the second wallet is loaded, after the first was loaded")
        for _ in range(2):
            with new.assert_debug_log(["Failed to load wallet 'legacy_watchonly' after migration"]):
                assert_raises_rpc_error(-4, "Failed to rescan the wallet during initialization", new.migratewallet, "legacy")
            # No wallet stays in the node
            assert_equal(new.listwallets(), [])
            # The file is the one that was there before
            assert_equal(self.wallet_file("legacy").read_bytes(), original)
            # Only the backup is new
            backups = [name for name in self.wallet_dirs() if name not in dirs_before]
            for name in backups:
                assert name.startswith("legacy_") and name.endswith(".legacy.bak"), name
                assert_equal((new.wallets_path / name).read_bytes(), original)
                (new.wallets_path / name).unlink()
            assert_equal(len(backups), 1)
            assert_equal(self.wallet_dirs(), dirs_before)
            # No wallet was added to the ones that are loaded at start
            assert_equal(self.settings(), settings_before)

        self.log.info("The node starts as before")
        self.stop_node(1, expected_stderr=not_loaded)
        self.start_node(1)
        assert_equal(new.listwallets(), [])
        assert_equal(self.settings(), settings_before)

        self.log.info("With the block readable again, the same wallet migrates")
        self.stop_node(1, expected_stderr=not_loaded)
        block_file.write_bytes(blocks)
        self.start_node(1)
        result = new.migratewallet("legacy")
        assert_equal(result["wallet_name"], "legacy")
        assert_equal(result["watchonly_name"], "legacy_watchonly")
        assert_equal(sorted(new.listwallets()), ["legacy", "legacy_watchonly"])
        assert_equal(self.magic("legacy"), SQLITE_MAGIC)
        assert_equal(self.magic("legacy_watchonly"), SQLITE_MAGIC)
        migrated, watchonly = new.get_wallet_rpc("legacy"), new.get_wallet_rpc("legacy_watchonly")
        assert_equal(migrated.getaddressinfo(own_address)["ismine"], True)
        assert_equal(migrated.getwalletinfo()["txcount"], 5)
        assert_equal(watchonly.getaddressinfo(watched_address)["ismine"], True)
        assert_equal(watchonly.getwalletinfo()["txcount"], 1)
        assert_equal(watchonly.listtransactions()[0]["blockhash"], watched_block)

        self.log.info("Both wallets are loaded at the next start")
        # The migrated wallet keeps the setting it had, the wallet that was split off is added
        assert_equal(json.loads(self.settings())["wallet"], ["legacy", "legacy_watchonly"])
        self.stop_node(1, expected_stderr=not_loaded)
        self.start_node(1)
        assert_equal(sorted(new.listwallets()), ["legacy", "legacy_watchonly"])
        assert_equal(new.get_wallet_rpc("legacy").getwalletinfo()["txcount"], 5)
        assert_equal(new.get_wallet_rpc("legacy_watchonly").getwalletinfo()["txcount"], 1)
        self.stop_node(1)


if __name__ == '__main__':
    Bells3MigrationFailureTest(__file__).main()
