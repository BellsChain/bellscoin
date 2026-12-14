#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Fees of imported qsh descriptors, including scripts that EC keys alone can satisfy."""

from decimal import Decimal

from rpc_psbt_quantum import KEY_A, KEY_B, XPRV
from test_framework.descriptors import descsum_create
from test_framework.messages import COIN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_greater_than_or_equal,
    find_vout_for_address,
)


class WalletQuantumImportedFeeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.uses_wallet = True
        # Keep the fallback below the first bump so the wallet's default increment applies.
        self.extra_args = [["-keypool=4", "-fallbackfee=0.00002"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def check_spend(self, signed, rate, estimate):
        assert_equal(signed["complete"], True)
        node = self.nodes[0]
        (result,) = node.testmempoolaccept([signed["hex"]])
        assert result["allowed"], result
        fee = result["fees"]["base"] * COIN
        assert_greater_than_or_equal(fee, rate * result["vsize"])
        # A confirmed input and ample change leave no reason to pay more.
        # The unsigned estimate allows for the largest eligible signatures,
        # even when an EC key comes first and signs instead.
        assert_equal(fee, rate * estimate)
        assert_equal(node.analyzepsbt(signed["psbt"])["estimated_vsize"], result["vsize"])

    def check_bumpfee(self, wallet, miner, address, sink, change):
        self.log.info("Bump a 1-of-20 EC qsh payment twice")
        node = self.nodes[0]
        funding = miner.sendtoaddress(address, 1)
        coin = {"txid": funding, "vout": find_vout_for_address(node, funding, address)}
        self.generatetoaddress(node, 1, sink)

        def mempool_rate(txid, minimum):
            entry = node.getmempoolentry(txid)
            fee = entry["fees"]["base"] * COIN
            assert_greater_than_or_equal(fee, minimum * entry["vsize"])
            return fee / entry["vsize"]

        sent = wallet.send(outputs=[{sink: Decimal("0.4")}], inputs=[coin], change_address=change, fee_rate=2)
        txid = sent["txid"]
        original_rate = mempool_rate(txid, 2)
        # The blank wallet cannot recognize the miner's change address on its own.
        first = wallet.bumpfee(txid, original_change_index=find_vout_for_address(node, txid, change))["txid"]
        # The wallet adds 5 sat/vB and 1 sat/kvB for rounding.
        first_rate = mempool_rate(first, original_rate + Decimal("5.001"))
        assert_greater_than(first_rate, original_rate)
        second = wallet.bumpfee(first, original_change_index=find_vout_for_address(node, first, change), fee_rate=10)["txid"]
        mempool_rate(second, 10)

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="miner")
        miner = node.get_wallet_rpc("miner")
        sink = miner.getnewaddress("", "bech32")
        change = miner.getnewaddress("", "bech32")
        self.generatetoaddress(node, 125, sink)

        ec = [f"{XPRV}/{i}" for i in range(20)]
        falcon, ml44 = KEY_B, KEY_A

        def multi(required, keys):
            return f"multi({required},{','.join(keys)})"

        cases = [
            ("ec_pk", f"pk({ec[0]})"),
            ("ec_1_of_20", multi(1, ec)),
            ("falcon_1_of_16", multi(1, [falcon] + ec[:15])),
            ("falcon_1_of_17_first", multi(1, [falcon] + ec[:16])),
            ("falcon_1_of_17_last", multi(1, ec[:16] + [falcon])),
            ("falcon_2_of_20", multi(2, [falcon] + ec[:19])),
            ("ml44_first", multi(1, [ml44, ec[0]])),
            ("ml44_last", multi(1, [ec[0], ml44])),
        ]
        addresses = {}
        for name, script in cases:
            desc = descsum_create(f"qsh({script})")
            node.createwallet(wallet_name=name, blank=True)
            wallet = node.get_wallet_rpc(name)
            (result,) = wallet.importdescriptors([{"desc": desc, "timestamp": "now"}])
            assert result["success"], result
            addresses[name] = node.deriveaddresses(desc)[0]
        miner.sendmany("", {address: 1 for address in addresses.values()})
        self.generatetoaddress(node, 1, sink)

        # Reuse the same confirmed coin without broadcasting either spend.
        outputs = [{sink: Decimal("0.4")}]
        for name, _ in cases:
            self.log.info("Check fees for %s", name)
            wallet = node.get_wallet_rpc(name)
            versions = (0, 2) if name in ("falcon_1_of_17_first", "ml44_last") else (0,)
            for rate in (1, 10):
                options = {"change_address": change, "fee_rate": rate}
                for version in versions:
                    funded = wallet.walletcreatefundedpsbt([], outputs, options=options, psbt_version=version)
                    estimate = node.analyzepsbt(funded["psbt"])["estimated_vsize"]
                    assert_equal(funded["fee"] * COIN, rate * estimate)
                    self.check_spend(wallet.walletprocesspsbt(funded["psbt"]), rate, estimate)
                self.check_spend(wallet.send(outputs=outputs, options={**options, "add_to_wallet": False}), rate, estimate)

        self.check_bumpfee(node.get_wallet_rpc("ec_1_of_20"), miner, addresses["ec_1_of_20"], sink, change)


if __name__ == "__main__":
    WalletQuantumImportedFeeTest(__file__).main()
