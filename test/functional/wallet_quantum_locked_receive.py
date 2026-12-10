#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A locked wallet that is paid to a PQ address remembers that the address is used.

The keys of a PQ descriptor cannot be made without the seed, so a locked wallet
has the addresses that it made while it was unlocked and no more. When a
payment comes to one of them, the wallet counts that address and those before
it as used. It has to write that down at once: it cannot refill the pool, and
the refill is where the count is written otherwise. A wallet that forgot the
count would give the used addresses again after a restart.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

PASSPHRASE = "for regtest only"
KEYPOOL = 4
# The descriptors of the two PQ address types, and the address type of each
KINDS = (("qsh(pk(", "quantum"), ("qsh(and(", "quantum-hybrid"))
OUT_OF_KEYS = "Error: Keypool ran out, please call keypoolrefill first"


class WalletQuantumLockedReceiveTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [[f"-keypool={KEYPOOL}"]]
        self.uses_wallet = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def descriptor(self, wallet, prefix, internal, private=False):
        found = [d for d in wallet.listdescriptors(private)["descriptors"]
                 if d["active"] and d["internal"] == internal and d["desc"].startswith(prefix)]
        assert_equal(len(found), 1)
        return found[0]

    def next_indexes(self, wallet):
        return [self.descriptor(wallet, prefix, internal)["next_index"] for prefix, _ in KINDS for internal in (False, True)]

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("funding")
        funding = node.get_wallet_rpc("funding")
        mining = funding.getnewaddress()
        for _ in range(11):  # in parts: one call for all of them is too long for a slow node
            self.generatetoaddress(node, 10, mining)

        node.createwallet(wallet_name="receiver", passphrase=PASSPHRASE)
        w = node.get_wallet_rpc("receiver")
        w.walletpassphrase(PASSPHRASE, 600)
        # The addresses of the pool, by index, without taking them from the wallet. Receiving
        # and change of each type.
        pools = []
        for prefix, _ in KINDS:
            for internal in (False, True):
                private = self.descriptor(w, prefix, internal, private=True)["desc"]
                pools.append(node.deriveaddresses(private, [0, KEYPOOL]))
        assert_equal(len({address for pool in pools for address in pool}), 4 * (KEYPOOL + 1))
        assert_equal(self.next_indexes(w), [0, 0, 0, 0])
        w.walletlock()

        self.log.info("Payments to addresses of a locked wallet that it has not given yet")
        # The third receiving address and the second change address of each type
        paid_index = [2, 1, 2, 1]
        txid = funding.sendmany("", {pool[index]: 1 for pool, index in zip(pools, paid_index)})
        self.generatetoaddress(node, 1, mining)
        assert_equal(w.gettransaction(txid)["confirmations"], 1)
        assert_equal(w.getbalances()["mine"]["trusted"], 4)
        used = [index + 1 for index in paid_index]
        assert_equal(self.next_indexes(w), used)

        self.log.info("The wallet file has the count: after a reload, and after a restart of the node")
        node.unloadwallet("receiver")
        node.loadwallet("receiver")
        w = node.get_wallet_rpc("receiver")
        assert_equal(self.next_indexes(w), used)
        self.restart_node(0)
        node.loadwallet("receiver")
        w = node.get_wallet_rpc("receiver")
        assert_equal(self.next_indexes(w), used)
        assert_equal(w.gettransaction(txid)["confirmations"], 1)

        self.log.info("Still locked: it gives the addresses that are left, none of the used ones, and then none")
        for (_, address_type), receive, change in zip(KINDS, pools[0::2], pools[1::2]):
            assert_equal(w.getnewaddress("", address_type), receive[3])
            assert_raises_rpc_error(-12, OUT_OF_KEYS, w.getnewaddress, "", address_type)
            assert_equal([w.getrawchangeaddress(address_type) for _ in range(2)], change[2:4])
            assert_raises_rpc_error(-12, OUT_OF_KEYS, w.getrawchangeaddress, address_type)
        assert_equal(self.next_indexes(w), [KEYPOOL] * 4)

        self.log.info("Unlocked: the pool is filled, and the next address is the next one")
        w.walletpassphrase(PASSPHRASE, 600)
        for (_, address_type), receive, change in zip(KINDS, pools[0::2], pools[1::2]):
            assert_equal(w.getnewaddress("", address_type), receive[KEYPOOL])
            assert_equal(w.getrawchangeaddress(address_type), change[KEYPOOL])

        self.log.info("The coins of the locked receipts are spent")
        paid = w.sendall(recipients=[mining])
        assert_equal(paid["complete"], True)
        self.generatetoaddress(node, 1, mining)
        assert_equal(w.gettransaction(paid["txid"])["confirmations"], 1)


if __name__ == '__main__':
    WalletQuantumLockedReceiveTest(__file__).main()
