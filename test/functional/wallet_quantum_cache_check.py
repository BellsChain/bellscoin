#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The PQ public keys of the wallet file are compared with the keys of the seed.

Every step of the path of a PQ key is hardened, so the wallet file keeps the
public keys themselves and a locked wallet gives its addresses from them. A
key of the file that is not the key of the seed is an address that the wallet
shows as its own and cannot sign for. The wallet derives the keys again and
compares them when it has the seed at hand: when it is loaded, if it is not
encrypted, and when it is unlocked. A wallet with a wrong key is not loaded
or not unlocked, and nothing is rewritten.

The wrong key of this test is a real key of the same scheme, taken from
another descriptor of the same wallet, so that nothing but the comparison can
find it.
"""

try:
    import sqlite3
except ImportError:
    pass
import struct

from test_framework.authproxy import JSONRPCException
from test_framework.messages import ser_string
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than_or_equal,
    assert_raises_rpc_error,
)

PASSPHRASE = "for regtest only"
KEYPOOL = 10  # a locked wallet has no more addresses than these, and the test takes seven of each kind
CACHE_RECORD = ser_string(b"walletdescriptorqcache")
NOT_LOADED = "is not the key that its seed gives"
NOT_UNLOCKED = "Error unlocking wallet: post-quantum keys kept in the wallet file are not the keys of its seed. Your wallet file may be corrupt."
NO_ADDRESS = "Error: Post-quantum keys kept in the wallet file are not the keys of its seed. The wallet file may be damaged."


class WalletQuantumCacheCheckTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [[f"-keypool={KEYPOOL}"]]
        self.uses_wallet = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_py_sqlite3()

    def wallet_db(self, name):
        return self.nodes[0].wallets_path / name / self.wallet_data_filename

    def cached_keys(self, name):
        """The records of PQ public keys: (descriptor id, key expression, index) -> (record key, value)"""
        conn = sqlite3.connect(self.wallet_db(name))
        rows = conn.execute('SELECT key, value FROM main').fetchall()
        conn.close()
        out = {}
        for key, value in rows:
            if not key.startswith(CACHE_RECORD):
                continue
            rest = key[len(CACHE_RECORD):]
            assert_equal(len(rest), 32 + 8)
            key_exp, index = struct.unpack("<II", rest[32:])
            out[(rest[:32], key_exp, index)] = (key, value)
        return out

    def write_value(self, name, record_key, value):
        conn = sqlite3.connect(self.wallet_db(name))
        with conn:
            conn.execute('UPDATE main SET value = ? WHERE key = ?', (value, record_key))
        conn.close()

    def put_wrong_key(self, name, index):
        """Puts the key of another descriptor in the place of a key of one descriptor.
        Returns what is needed to put the right key back."""
        keys = self.cached_keys(name)
        # Four descriptors, each with the keys of its pool
        assert_equal(len({desc_id for desc_id, _, _ in keys}), 4)
        assert_greater_than_or_equal(len(keys), 4 * KEYPOOL)
        desc_id, key_exp = sorted((d, e) for d, e, i in keys if i == index)[0]
        record_key, value = keys[(desc_id, key_exp, index)]
        wrong = [v for (d, _, _), (_, v) in keys.items() if d != desc_id and len(v) == len(value) and v != value][0]
        self.write_value(name, record_key, wrong)
        return record_key, value

    def addresses(self, wallet):
        """What the wallet answers when it is asked for an address of the two PQ types, receiving and change"""
        answers = []
        for address_type in ("quantum", "quantum-hybrid"):
            for call in (lambda t: wallet.getnewaddress("", t), wallet.getrawchangeaddress):
                try:
                    call(address_type)
                    answers.append("address")
                except JSONRPCException as e:
                    answers.append(e.error["message"])
        return answers

    def run_test(self):
        node = self.nodes[0]
        self.generate(node, 10)
        assert node.getdeploymentinfo()["deployments"]["quantum_bells"]["active"]

        self.log.info("A wallet that is not encrypted: compared when it is loaded")
        node.createwallet("plain")
        plain = node.get_wallet_rpc("plain")
        assert_equal(self.addresses(plain), ["address"] * 4)
        node.unloadwallet("plain")
        with node.assert_debug_log(["post-quantum public keys of the wallet file with their seeds"]):
            node.loadwallet("plain")
        node.unloadwallet("plain")
        for index in (0, KEYPOOL - 1):
            record_key, right = self.put_wrong_key("plain", index)
            with node.assert_debug_log([NOT_LOADED]):
                assert_raises_rpc_error(-4, "Wallet corrupted", node.loadwallet, "plain")
            assert "plain" not in node.listwallets()
            self.write_value("plain", record_key, right)
            node.loadwallet("plain")
            assert_equal(self.addresses(plain), ["address"] * 4)
            node.unloadwallet("plain")

        self.log.info("A damaged order position still allows loading only if the PQ keys match")
        conn = sqlite3.connect(self.wallet_db("plain"))
        with conn:
            conn.execute('INSERT OR REPLACE INTO main (key, value) VALUES (?, ?)', (ser_string(b"orderposnext"), b"\x00"))
        conn.close()
        record_key, right = self.put_wrong_key("plain", 0)
        with node.assert_debug_log([NOT_LOADED]):
            assert_raises_rpc_error(-4, "Wallet corrupted", node.loadwallet, "plain")
        assert "plain" not in node.listwallets()
        self.write_value("plain", record_key, right)
        warnings = node.loadwallet("plain")["warnings"]
        assert any("All keys read correctly" in warning for warning in warnings)
        node.unloadwallet("plain")

        self.log.info("An encrypted wallet: compared when it is unlocked")
        node.createwallet(wallet_name="locked", passphrase=PASSPHRASE)
        locked = node.get_wallet_rpc("locked")
        node.unloadwallet("locked")
        record_key, right = self.put_wrong_key("locked", 1)
        node.loadwallet("locked")
        for restart in (False, True):
            if restart:
                self.restart_node(0)
                if "locked" not in node.listwallets():
                    node.loadwallet("locked")
                locked = node.get_wallet_rpc("locked")
            # Locked, the wallet has nothing to compare the keys with and gives addresses from them
            assert_equal(self.addresses(locked), ["address"] * 4)
            for attempt in range(2):
                # The log names the descriptor when the key is found; after that the wallet knows
                with node.assert_debug_log([NOT_LOADED] if attempt == 0 else [], unexpected_msgs=[] if attempt == 0 else [NOT_LOADED]):
                    assert_raises_rpc_error(-1, NOT_UNLOCKED, locked.walletpassphrase, PASSPHRASE, 600)
                assert_equal(locked.getwalletinfo()["unlocked_until"], 0)
                assert_raises_rpc_error(-13, "Please enter the wallet passphrase with walletpassphrase first", locked.signmessage, locked.getnewaddress("", "legacy"), "text")
                # The descriptor with the wrong key gives no address any more, the three others do
                answers = self.addresses(locked)
                assert_equal(answers.count(NO_ADDRESS), 1)
                assert_equal(answers.count("address"), 3)
            # The other address types are not touched
            locked.getnewaddress("", "bech32")
            # A wrong passphrase is a wrong passphrase
            assert_raises_rpc_error(-14, "Error: The wallet passphrase entered was incorrect.", locked.walletpassphrase, "another", 600)

        self.log.info("With the right key in its place the wallet is unlocked")
        node.unloadwallet("locked")
        self.write_value("locked", record_key, right)
        node.loadwallet("locked")
        locked.walletpassphrase(PASSPHRASE, 600)
        assert_equal(self.addresses(locked), ["address"] * 4)
        locked.signmessage(locked.getnewaddress("", "legacy"), "text")
        locked.walletlock()
        locked.walletpassphrase(PASSPHRASE, 600)


if __name__ == '__main__':
    WalletQuantumCacheCheckTest(__file__).main()
