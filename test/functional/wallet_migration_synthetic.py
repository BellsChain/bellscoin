#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Migrate a legacy wallet that the test writes itself.

wallet_migration.py creates its legacy wallets with an older release and is
skipped where there is none. This test writes a small Berkeley DB wallet file
with plain key records instead, so the migration of a legacy wallet is tested
wherever the wallet is built.
"""
from pathlib import Path
import struct

from test_framework.address import (
    key_to_p2pkh,
    key_to_p2sh_p2wpkh,
    key_to_p2wpkh,
)
from test_framework.messages import (
    COIN,
    hash256,
    ser_string,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet_util import generate_keypair

# What ec_seckey_export_der() in src/key.cpp writes around the 32 bytes of a
# private key and after them, in front of the public key.
DER_BEGIN_COMPRESSED = bytes.fromhex("3081d30201010420")
DER_MIDDLE_COMPRESSED = bytes.fromhex(
    "a08185308182020101302c06072a8648ce3d0101022100ffffffffffffffffffffffffffffffff"
    "fffffffffffffffffffffffefffffc2f300604010004010704210279be667ef9dcbbac55a06295"
    "ce870b07029bfcdb2dce28d959f2815b16f81798022100fffffffffffffffffffffffffffffffe"
    "baaedce6af48a03bbfd25e8cd0364141020101a124032200"
)
DER_BEGIN_UNCOMPRESSED = bytes.fromhex("308201130201010420")
DER_MIDDLE_UNCOMPRESSED = bytes.fromhex(
    "a081a53081a2020101302c06072a8648ce3d0101022100ffffffffffffffffffffffffffffffff"
    "fffffffffffffffffffffffefffffc2f300604010004010704410479be667ef9dcbbac55a06295"
    "ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b4"
    "48a68554199c47d08ffb10d4b8022100fffffffffffffffffffffffffffffffebaaedce6af48a0"
    "3bbfd25e8cd0364141020101a144034200"
)


def legacy_bdb(records):
    """Build a flushed BDB v9 file with one leaf, using synthetic wallet records.

    From Tidecoin (test/functional/wallet_persistence.py).
    """
    size = 4096
    data = bytearray(4 * size)

    def u32(offset, value):
        struct.pack_into('<I', data, offset, value)

    for page in range(4):
        u32(page * size + 4, 1)
        u32(page * size + 8, page)
    for page, root in [(0, 1), (2, 3)]:
        base = page * size
        for offset, value in [(12, 0x53162), (16, 9), (20, size), (32, 3), (48, 0x20), (88, root)]:
            u32(base + offset, value)
        data[base + 25] = 9
    for page, pairs in [(1, [(b'main', struct.pack('>I', 2))]), (3, sorted(records.items()))]:
        base = page * size
        struct.pack_into('<H', data, base + 20, len(pairs) * 2)
        data[base + 24:base + 26] = b'\x01\x05'
        cursor = size
        for index, record in enumerate(part for pair in pairs for part in pair):
            cursor -= len(record) + 3
            assert cursor >= 26 + len(pairs) * 4
            struct.pack_into('<H', data, base + 26 + index * 2, cursor)
            struct.pack_into('<HB', data, base + cursor, len(record), 1)
            data[base + cursor + 3:base + cursor + 3 + len(record)] = record
    return data


def key_record(compressed):
    """Return a public key and its legacy "key" record."""
    key, pub = generate_keypair(compressed=compressed)
    if compressed:
        der = DER_BEGIN_COMPRESSED + key.get_bytes() + DER_MIDDLE_COMPRESSED + pub
        assert_equal(len(der), 214)
    else:
        der = DER_BEGIN_UNCOMPRESSED + key.get_bytes() + DER_MIDDLE_UNCOMPRESSED + pub
        assert_equal(len(der), 279)
    return pub, {ser_string(b'key') + ser_string(pub): ser_string(der) + hash256(pub + der)}


class WalletMigrationSyntheticTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        reward = node.getblocktemplate({"rules": ["segwit"]})["coinbasevalue"]

        pub, records = key_record(compressed=True)
        pub_uncompressed, records_uncompressed = key_record(compressed=False)
        records.update(records_uncompressed)
        # A legacy wallet watches every kind of output a key can have. An
        # uncompressed key has no segwit outputs.
        addresses = [key_to_p2pkh(pub), key_to_p2sh_p2wpkh(pub), key_to_p2wpkh(pub), key_to_p2pkh(pub_uncompressed)]
        for address in addresses:
            self.generatetoaddress(node, 1, address)

        self.log.info("A legacy wallet is not loaded, it has to be migrated")
        path = node.wallets_path / "legacy" / "wallet.dat"
        path.parent.mkdir()
        original = bytes(legacy_bdb(records))
        path.write_bytes(original)
        assert_raises_rpc_error(-18, "The wallet appears to be a Legacy wallet, please use the wallet migration tool", node.loadwallet, "legacy")
        assert "legacy" not in node.listwallets()

        self.log.info("Migrate it")
        result = node.migratewallet("legacy")
        assert_equal(result["wallet_name"], "legacy")
        assert "watchonly_name" not in result
        assert "solvables_name" not in result
        assert_equal(Path(result["backup_path"]).read_bytes(), original)
        wallet = node.get_wallet_rpc("legacy")

        def check_wallet():
            info = wallet.getwalletinfo()
            assert_equal(info["descriptors"], True)
            assert_equal(info["format"], "sqlite")
            assert_equal(info["txcount"], len(addresses))
            for address in addresses:
                assert wallet.getaddressinfo(address)["ismine"]
            assert_equal(wallet.getbalances()["mine"]["immature"] * COIN, len(addresses) * reward)

        check_wallet()
        node.unloadwallet("legacy")
        node.loadwallet("legacy")
        check_wallet()

        self.log.info("The migrated keys sign")
        self.generate(node, 100)
        node.createwallet("receiver")
        receiver = node.get_wallet_rpc("receiver")
        to = receiver.getnewaddress()
        txid = wallet.sendall(recipients=[to])["txid"]
        self.generate(node, 1)
        assert_equal(wallet.gettransaction(txid)["confirmations"], 1)
        assert receiver.getbalances()["mine"]["trusted"] > 0
        assert_equal(wallet.getbalances()["mine"]["trusted"], 0)

        self.log.info("A migrated wallet is not migrated again")
        assert_raises_rpc_error(-4, "Error: This wallet is already a descriptor wallet", wallet.migratewallet)
        node.unloadwallet("legacy")
        assert_raises_rpc_error(-4, "Error: This wallet is already a descriptor wallet", node.migratewallet, "legacy")


if __name__ == '__main__':
    WalletMigrationSyntheticTest(__file__).main()
