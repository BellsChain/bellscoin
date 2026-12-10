#!/usr/bin/env python3
# Copyright (c) 2026 The Bells developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Start this build on a data directory written by a Bells 3.x node.

Needs the directory with bellsd and bells-cli of a Bells 3.x release:

    test/functional/feature_bells3_upgrade.py --bells3-bindir=/path/to/bells-3.x/bin

or the same path in the environment variable BELLS3_BINDIR. Without it the
test is skipped.

The 3.x node builds a chain with ordinary and merge-mined blocks, a
transaction index, wallets with coins, and leaves a transaction in the
mempool. After it has stopped, this build is started on a copy of its files
and must show the same chain, coins, transactions and wallets without
reading the blocks again, and must be able to go on from there.
"""

import os
import re
import shutil

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.messages import (
    MAGIC_BYTES,
    create_auxpow,
)
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import (
    Binaries,
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)

# Version that nodes report for Bells 3.x binaries, for the test framework: they are based on v28.0 or older
BELLS3_BASE_VERSION = 280000
# Files of a running node that do not belong to its data
NOT_COPIED = shutil.ignore_patterns(".lock", ".cookie", "*.pid", "debug.log", ".walletlock")
INDEXES = ["-txindex", "-coinstatsindex", "-blockfilterindex"]
INDEX_NAMES = ["txindex", "coinstatsindex", "basic block filter index"]
# In satoshis per virtual byte, above the minimum of either version
FEE_RATE = 2000


class Bells3UpgradeTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--bells3-bindir", dest="bells3_bindir", default=os.getenv("BELLS3_BINDIR"),
                            help="Directory with bellsd and bells-cli of a Bells 3.x release (default: env BELLS3_BINDIR)")

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        # 3.x makes wallets of the old kind only when asked in this way
        self.extra_args = [INDEXES + ["-deprecatedrpc=create_bdb"], INDEXES]
        # Start with the wallet if there is one, but do not create wallets
        self.uses_wallet = None

    def skip_test_if_missing_module(self):
        if not self.options.bells3_bindir:
            raise SkipTest("no Bells 3.x binaries given (--bells3-bindir or BELLS3_BINDIR)")

    def setup_network(self):
        self.extra_init = [{"binaries": Binaries(self.binary_paths, self.options.bells3_bindir)}, {}]
        self.add_nodes(self.num_nodes, self.extra_args, versions=[BELLS3_BASE_VERSION, None])
        # This build is started later, on the files of the other node
        self.start_node(0)

    def mine_auxpow_block(self, node, address):
        work = node.createauxblock(address)
        target = int.from_bytes(bytes.fromhex(work["_target"]), "little")
        assert_equal(node.submitauxblock(work["hash"], create_auxpow(work["hash"], target).serialize().hex()), True)
        assert_equal(node.getbestblockhash(), work["hash"])
        return work["hash"]

    def chain_state(self, node, txids):
        """What a node says about its chain, its coins and the given transactions."""
        height = node.getblockcount()
        # The indexes follow the chain in the background
        self.wait_until(lambda: all(node.getindexinfo().get(name, {}).get("synced") and node.getindexinfo()[name]["best_block_height"] == height for name in INDEX_NAMES))
        coins = node.gettxoutsetinfo()
        muhash = node.gettxoutsetinfo("muhash")
        return {
            "height": height,
            "tip": node.getbestblockhash(),
            "blocks": [node.getblock(node.getblockhash(h), 0) for h in range(height + 1)],
            "headers": [node.getblockheader(node.getblockhash(h), False) for h in range(height + 1)],
            "chainwork": node.getblockheader(node.getbestblockhash())["chainwork"],
            "coins": {field: coins[field] for field in ("height", "bestblock", "txouts", "hash_serialized_3", "total_amount")},
            "muhash": muhash["muhash"],
            # Without the block hash these are found through the transaction index
            "transactions": {txid: node.getrawtransaction(txid) for txid in txids},
            "mempool": sorted(node.getrawmempool()),
            # From the block filter index and the coin statistics index
            "filters": [node.getblockfilter(node.getblockhash(h)) for h in range(height + 1)],
            "coin_statistics": [self.coin_statistics(node, h) for h in range(0, height + 1, 7)] + [self.coin_statistics(node, height)],
        }

    def coin_statistics(self, node, height):
        stats = node.gettxoutsetinfo("muhash", height, True)
        return {field: stats[field] for field in ("height", "bestblock", "txouts", "bogosize", "muhash", "total_amount", "total_unspendable_amount", "block_info")}

    def wallet_state(self, wallet_rpc, addresses):
        """What a wallet says about its coins and keys."""
        info = {}
        for address in addresses:
            address_info = wallet_rpc.getaddressinfo(address)
            info[address] = {field: address_info.get(field) for field in ("ismine", "solvable", "scriptPubKey", "pubkey", "hdkeypath", "ischange")}
        return {
            "balances": {field: wallet_rpc.getbalances()["mine"][field] for field in ("trusted", "untrusted_pending", "immature")},
            "unspent": sorted((coin["txid"], coin["vout"], coin["address"], coin["amount"], coin["confirmations"], coin["spendable"]) for coin in wallet_rpc.listunspent(0)),
            "transactions": sorted((tx["txid"], tx["category"], tx["amount"], tx["confirmations"]) for tx in wallet_rpc.listtransactions("*", 1000)),
            "addresses": info,
        }

    def descriptors(self, wallet_rpc):
        """The descriptors of a wallet with their private keys, and how far each has been used."""
        return sorted((d["desc"], d["active"], d.get("internal"), d.get("next")) for d in wallet_rpc.listdescriptors(True)["descriptors"])

    def copy_data(self, source, node):
        """Replace the data of a stopped node with a copy of the files in source."""
        shutil.rmtree(node.chain_path, ignore_errors=True)
        shutil.copytree(source, node.chain_path, ignore=NOT_COPIED)
        # The log of the node is read from its start
        node.debug_log_path.touch()

    def run_test(self):
        old, new = self.nodes
        self.log.info(f"Data written by {old.getnetworkinfo()['subversion']}")
        old_version = old.getnetworkinfo()["version"]
        assert_greater_than(old_version, 29999)
        assert_greater_than(40000, old_version)

        mining_address = old.get_deterministic_priv_key().address
        self.generatetoaddress(old, 5, mining_address, sync_fun=self.no_op)

        self.log.info("Wallets of 3.x with coins")
        old.createwallet(wallet_name="desc")
        desc = old.get_wallet_rpc("desc")
        assert_equal(desc.getwalletinfo()["descriptors"], True)
        wallets = {"desc": desc}
        try:
            old.createwallet(wallet_name="legacy", descriptors=False)
            wallets["legacy"] = old.get_wallet_rpc("legacy")
            assert_equal(wallets["legacy"].getwalletinfo()["descriptors"], False)
        except Exception as e:
            self.log.info(f"  no wallet of the old kind: {e}")
        addresses = {name: [] for name in wallets}
        for name, wallet_rpc in wallets.items():
            for address_type in ("legacy", "p2sh-segwit", "bech32", "bech32m"):
                if name == "legacy" and address_type == "bech32m":
                    continue
                address = wallet_rpc.getnewaddress(address_type=address_type)
                addresses[name].append(address)
                self.generatetoaddress(old, 2, address, sync_fun=self.no_op)
        self.generatetoaddress(old, COINBASE_MATURITY + 5, mining_address, sync_fun=self.no_op)

        self.log.info("Payments between them, in ordinary and merge-mined blocks")
        txids = []
        names = list(wallets)
        for i in range(6):
            sender = wallets[names[i % len(names)]]
            receiver = names[(i + 1) % len(names)]
            address = wallets[receiver].getnewaddress()
            addresses[receiver].append(address)
            txids.append(sender.sendtoaddress(address=address, amount=1 + i, fee_rate=FEE_RATE))
            if i % 2:
                self.mine_auxpow_block(old, mining_address)
            else:
                self.generatetoaddress(old, 1, mining_address, sync_fun=self.no_op)
            assert_equal(old.getrawmempool(), [])
        for _ in range(3):
            self.mine_auxpow_block(old, mining_address)
        coinbase_txid = old.getblock(old.getbestblockhash())["tx"][0]
        txids.append(coinbase_txid)

        self.log.info("A payment that stays in the mempool")
        address = wallets[names[-1]].getnewaddress()
        addresses[names[-1]].append(address)
        pending = desc.sendtoaddress(address=address, amount=3, fee_rate=FEE_RATE)
        assert_equal(old.getrawmempool(), [pending])
        txids.append(pending)

        self.log.info("What 3.x says about its data")
        old.syncwithvalidationinterfacequeue()
        chain_before = self.chain_state(old, txids)
        wallets_before = {name: self.wallet_state(wallet_rpc, addresses[name]) for name, wallet_rpc in wallets.items()}
        descriptors_before = self.descriptors(desc)
        assert_equal(len([b for b in chain_before["headers"] if len(b) > 160]), 6)
        assert_greater_than(wallets_before["desc"]["balances"]["trusted"], 0)

        self.stop_node(0)
        snapshot = os.path.join(self.options.tmpdir, "bells3-data")
        shutil.copytree(old.chain_path, snapshot, ignore=NOT_COPIED)
        key_path = os.path.join(snapshot, "blocks", "xor.dat")
        old_key = open(key_path, "rb").read() if os.path.exists(key_path) else None
        self.log.info(f"  key of the block files: {old_key.hex() if old_key is not None else 'no xor.dat'}")
        with open(os.path.join(snapshot, "blocks", "blk00000.dat"), "rb") as f:
            start = f.read(4)
        magic = MAGIC_BYTES["regtest"]
        plain = start == magic
        if old_key is not None:
            assert_equal(bytes(a ^ b for a, b in zip(start, old_key)), magic)
        else:
            assert plain

        self.log.info("This build on a copy of the data, without reading the blocks again")
        self.copy_data(snapshot, new)
        with new.assert_debug_log(expected_msgs=["Using obfuscation key for blocksdir *.dat files"], unexpected_msgs=["Reindexing", "Wiping LevelDB"]):
            self.start_node(1)
        new_key = open(new.blocks_key_path, "rb").read()
        assert_equal(new_key, old_key if old_key is not None else bytes(8))
        assert_equal(self.chain_state(new, txids), chain_before)
        assert_equal(sorted(new.getindexinfo()), sorted(INDEX_NAMES))

        self.log.info("The descriptor wallet of 3.x")
        loaded = new.loadwallet("desc")
        desc_new = new.get_wallet_rpc("desc")
        assert_equal(self.wallet_state(desc_new, addresses["desc"]), wallets_before["desc"])
        # It keeps its descriptors and gets the post-quantum ones of a new wallet. Before that,
        # the file was copied: 3.x does not open a wallet with these descriptors.
        descriptors_now = self.descriptors(desc_new)
        assert_equal([d for d in descriptors_now if not d[0].startswith("qsh(")], descriptors_before)
        assert_equal(sorted((d[1], d[2], d[3]) for d in descriptors_now if d[0].startswith("qsh(")), [(True, False, 0)] * 2 + [(True, True, 0)] * 2)
        assert_equal(len(loaded["warnings"]), 1)
        notice = re.fullmatch(r'Post-quantum keys were added to the wallet "desc"\. Make a new backup of it: earlier backups do not contain these keys\. '
                              r'Version 3 cannot open the wallet any more; a copy of the wallet file as it was before is at "(.*)"\.', loaded["warnings"][0])
        assert notice, loaded["warnings"]
        desc_copy = notice.group(1)
        assert_equal(os.path.dirname(desc_copy), str(new.wallets_path))
        assert re.fullmatch(r"desc_\d+\.pre-quantum\.bak", os.path.basename(desc_copy)), desc_copy
        assert_equal(desc_new.getaddressinfo(desc_new.getnewaddress("", "quantum"))["ismine"], True)
        if "legacy" in wallets:
            self.log.info("The wallet of the old kind: refused as it is, usable after migration")
            assert_raises_rpc_error(-18, "please use the wallet migration tool (migratewallet RPC", new.loadwallet, "legacy")
            new.migratewallet("legacy")
            legacy_new = new.get_wallet_rpc("legacy")
            assert_equal(legacy_new.getwalletinfo()["descriptors"], True)
            migrated = self.wallet_state(legacy_new, addresses["legacy"])
            for field in ("balances", "unspent", "transactions"):
                assert_equal(migrated[field], wallets_before["legacy"][field])
            for address, info in wallets_before["legacy"]["addresses"].items():
                for field in ("ismine", "solvable", "scriptPubKey", "pubkey"):
                    assert_equal(migrated["addresses"][address][field], info[field])
            # Migration gives it the post-quantum descriptors as well; its copy is the one of the migration.
            assert_equal(len([d for d in legacy_new.listdescriptors()["descriptors"] if d["desc"].startswith("qsh(") and d["active"]]), 4)
            assert_equal(len(legacy_new.getwalletinfo()["quantum"]), 4)
            assert_equal(legacy_new.getaddressinfo(legacy_new.getnewaddress("", "quantum-hybrid"))["ismine"], True)
            assert_equal([f for f in os.listdir(new.wallets_path) if f.startswith("legacy") and f.endswith(".pre-quantum.bak")], [])

        self.log.info("Going on from there: blocks, a merge-mined block, payments from the wallets")
        self.generatetoaddress(new, 1, mining_address, sync_fun=self.no_op)
        assert_equal(new.getrawmempool(), [])
        assert_equal(new.getrawtransaction(pending, True)["confirmations"], 1)
        new_wallets = {"desc": desc_new}
        if "legacy" in wallets:
            new_wallets["legacy"] = legacy_new
        for name, wallet_rpc in new_wallets.items():
            before = wallet_rpc.getbalances()["mine"]["trusted"]
            txid = wallet_rpc.sendtoaddress(address=mining_address, amount=2, fee_rate=FEE_RATE)
            self.mine_auxpow_block(new, mining_address)
            assert_equal(wallet_rpc.gettransaction(txid)["confirmations"], 1)
            assert_greater_than(before - 2, wallet_rpc.getbalances()["mine"]["trusted"])
            txids.append(txid)
        self.generatetoaddress(new, 3, mining_address, sync_fun=self.no_op)
        chain_after = self.chain_state(new, txids)
        assert_equal(chain_after["blocks"][:chain_before["height"] + 1], chain_before["blocks"])

        self.log.info("Reading the block files again, those of 3.x and its own in one file")
        for option in ("-reindex-chainstate", "-reindex"):
            self.restart_node(1, extra_args=INDEXES + [option])
            self.wait_until(lambda: new.getblockcount() == chain_after["height"])
            assert_equal(self.chain_state(new, txids), chain_after)
        self.stop_node(1)

        self.log.info("3.x opens the copy of the wallet from before the post-quantum keys, and not the wallet")
        self.start_node(0)
        old.restorewallet("desc_copy", desc_copy)
        assert_equal(self.descriptors(old.get_wallet_rpc("desc_copy")), descriptors_before)
        os.makedirs(old.wallets_path / "desc_now")
        shutil.copyfile(new.wallets_path / "desc" / "wallet.dat", old.wallets_path / "desc_now" / "wallet.dat")
        assert_raises_rpc_error(-4, "Unrecognized descriptor found", old.loadwallet, "desc_now")
        self.stop_node(0)

        if not plain:
            # A directory first started by 3.1 or later: obfuscated block
            # files with their key, which this build went on using above.
            return

        self.log.info("Block files of 3.0 next to a key, as when copied into a directory that 3.1 had started in")
        self.copy_data(snapshot, new)
        other_key = bytes.fromhex("0123456789abcdef")
        with open(new.blocks_key_path, "wb") as f:
            f.write(other_key)
        with new.assert_debug_log(expected_msgs=["The block files are not obfuscated, but", f"holds the key '{other_key.hex()}'. Replacing the key by zeros."]):
            self.start_node(1)
        assert_equal(open(new.blocks_key_path, "rb").read(), bytes(8))
        assert_equal(os.path.exists(new.blocks_path / "xor.dat.tmp"), False)
        assert_equal(self.chain_state(new, list(chain_before["transactions"])), chain_before)
        self.generatetoaddress(new, 1, mining_address, sync_fun=self.no_op)
        self.restart_node(1)
        assert_equal(new.getblockcount(), chain_before["height"] + 1)
        assert_equal(open(new.blocks_key_path, "rb").read(), bytes(8))

if __name__ == '__main__':
    Bells3UpgradeTest(__file__).main()
