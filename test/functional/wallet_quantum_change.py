#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The change of post-quantum coins goes to a post-quantum address.

A transaction that spends coins of the address types quantum or quantum-hybrid
gets its change at an address of the same type, whatever its other inputs and
-changetype are, unless the change address or the change type is chosen for
the transaction.
"""

from decimal import Decimal

from test_framework.descriptors import descsum_create
from test_framework.quantum_wallet import create_wallet_without_quantum_keys
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

SEED = "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"
NO_CHANGE_ADDRESS = "The transaction spends post-quantum coins, and the wallet has no post-quantum change address for what is left of them. Create one with createwalletdescriptor, or choose the change address or the change type of this transaction"


class WalletQuantumChangeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-keypool=5"]]
        self.uses_wallet = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def fund(self, wallet, wanted):
        """Pay new addresses of the wallet, one per (address type, amount); the coins in that order."""
        addresses = [wallet.getnewaddress("", address_type) for address_type, _ in wanted]
        txid = self.miner.sendmany("", {address: amount for address, (_, amount) in zip(addresses, wanted)})
        outputs = {out["scriptPubKey"]["address"]: out["n"] for out in self.nodes[0].getrawtransaction(txid, True)["vout"]}
        self.generatetoaddress(self.nodes[0], 1, self.sink)
        return [{"txid": txid, "vout": outputs[address]} for address in addresses]

    def kind(self, wallet, address):
        """Address type and side (True: change) of the descriptor of an address of the wallet."""
        parent = wallet.getaddressinfo(address)["parent_desc"]
        entry = next(d for d in wallet.listdescriptors()["descriptors"] if d["desc"] == parent)
        for prefix, address_type in (("qsh(and(", "quantum-hybrid"), ("qsh(", "quantum"), ("wpkh(", "bech32"), ("tr(", "bech32m"), ("sh(wpkh(", "p2sh-segwit"), ("pkh(", "legacy")):
            if parent.startswith(prefix):
                return address_type, entry.get("internal")
        raise AssertionError(parent)

    def change_addresses(self, tx):
        return [out["scriptPubKey"]["address"] for out in tx["vout"] if out["scriptPubKey"]["address"] != self.sink]

    def psbt_tx(self, psbt):
        """Inputs and outputs of a version 2 PSBT in the form of a decoded transaction."""
        decoded = self.nodes[0].decodepsbt(psbt)
        return {"vin": [{"txid": i["previous_txid"], "vout": i["previous_vout"]} for i in decoded["inputs"]],
                "vout": [{"scriptPubKey": o["script"]} for o in decoded["outputs"]]}

    def change(self, wallet, coins, amount=1, **options):
        """Change of a payment made of the given coins (not sent): type and side of its address, None without change."""
        result = wallet.send(outputs=[{self.sink: amount}], inputs=coins, add_to_wallet=False, fee_rate=25, **options)
        assert_equal(result["complete"], True)
        tx = self.nodes[0].decoderawtransaction(result["hex"])
        assert_equal(sorted((i["txid"], i["vout"]) for i in tx["vin"]), sorted((c["txid"], c["vout"]) for c in coins))
        addresses = self.change_addresses(tx)
        assert len(addresses) <= 1
        return self.kind(wallet, addresses[0]) if addresses else None

    def next_index(self, wallet, address_type, internal):
        prefix = {"quantum": "qsh(pk(", "quantum-hybrid": "qsh(and(", "bech32": "wpkh("}[address_type]
        return next(d["next_index"] for d in wallet.listdescriptors()["descriptors"] if d["desc"].startswith(prefix) and d.get("internal") == internal)

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="miner")
        self.miner = node.get_wallet_rpc("miner")
        self.sink = self.miner.getnewaddress()
        for _ in range(13):  # in parts: one call for all of them is too long for a slow node
            self.generatetoaddress(node, 10, self.sink)

        create_wallet_without_quantum_keys(node, "w")
        w = node.get_wallet_rpc("w")
        w.createwalletdescriptor("quantum")
        w.createwalletdescriptor("quantum-hybrid")
        q3, q2, h3, h2, b4, t4 = self.fund(w, [("quantum", 3), ("quantum", 2), ("quantum-hybrid", 3), ("quantum-hybrid", 2), ("bech32", 4), ("bech32m", 4)])

        self.log.info("Coins of one kind")
        bech32_index = self.next_index(w, "bech32", True)
        quantum_index = self.next_index(w, "quantum", True)
        assert_equal(self.change(w, [q3]), ("quantum", True))
        # No change address of the usual type was used up for it.
        assert_equal(self.next_index(w, "bech32", True), bech32_index)
        assert_equal(self.next_index(w, "quantum", True), quantum_index + 1)
        assert_equal(self.change(w, [h3]), ("quantum-hybrid", True))
        assert_equal(self.change(w, [b4]), ("bech32", True))
        assert_equal(self.change(w, [t4]), ("bech32", True))
        assert_equal(self.next_index(w, "bech32", True), bech32_index + 2)

        self.log.info("PQ coins among other coins")
        assert_equal(self.change(w, [b4, q2]), ("quantum", True))
        assert_equal(self.change(w, [t4, b4, h2]), ("quantum-hybrid", True))

        self.log.info("Coins of both PQ types: the type that holds more of the value, quantum-hybrid if the same")
        assert_equal(self.change(w, [q3, h2]), ("quantum", True))
        assert_equal(self.change(w, [q2, h3]), ("quantum-hybrid", True))
        assert_equal(self.change(w, [q3, h3]), ("quantum-hybrid", True))
        assert_equal(self.change(w, [q3, q2, h3]), ("quantum", True))
        assert_equal(self.change(w, [q2, h2, h3, b4]), ("quantum-hybrid", True))

        self.log.info("A change type or a change address chosen for the transaction is kept")
        assert_equal(self.change(w, [q3], change_type="bech32"), ("bech32", True))
        assert_equal(self.change(w, [q3], change_type="legacy"), ("legacy", True))
        assert_equal(self.change(w, [q3], change_type="quantum-hybrid"), ("quantum-hybrid", True))
        assert_equal(self.change(w, [h3], change_type="quantum"), ("quantum", True))
        assert_equal(self.change(w, [b4], change_type="quantum"), ("quantum", True))
        own = w.getrawchangeaddress("bech32m")
        result = w.send(outputs=[{self.sink: 1}], inputs=[q3, h3], add_to_wallet=False, fee_rate=25, change_address=own)
        assert_equal(self.change_addresses(node.decoderawtransaction(result["hex"])), [own])

        self.log.info("No change, no rule")
        assert_equal(self.change(w, [q3], amount=3, subtract_fee_from_outputs=[0]), None)

        self.log.info("The other commands that build a transaction")
        funded = w.fundrawtransaction(node.createrawtransaction([q3], {self.sink: 1}), fee_rate=25)
        (address,) = self.change_addresses(node.decoderawtransaction(funded["hex"]))
        assert_equal(self.kind(w, address), ("quantum", True))
        funded = w.fundrawtransaction(node.createrawtransaction([q3], {self.sink: 1}), fee_rate=25, change_type="bech32")
        (address,) = self.change_addresses(node.decoderawtransaction(funded["hex"]))
        assert_equal(self.kind(w, address), ("bech32", True))
        psbt = w.walletcreatefundedpsbt([h3], [{self.sink: 1}], 0, {"fee_rate": 25})
        (address,) = self.change_addresses(self.psbt_tx(psbt["psbt"]))
        assert_equal(self.kind(w, address), ("quantum-hybrid", True))
        psbt = w.walletcreatefundedpsbt([h3], [{self.sink: 1}], 0, {"fee_rate": 25, "changeAddress": own})
        assert_equal(self.change_addresses(self.psbt_tx(psbt["psbt"])), [own])

        self.log.info("A coin of another wallet among the inputs counts as quantum")
        create_wallet_without_quantum_keys(node, "only")
        only = node.get_wallet_rpc("only")
        only.createwalletdescriptor("quantum")
        (foreign,) = self.fund(only, [("quantum", 6)])
        psbt = w.walletcreatefundedpsbt([{**foreign, "weight": 4000}], [{self.sink: 7}], 0, {"fee_rate": 25, "add_inputs": True, "inputs": [b4]})
        tx = self.psbt_tx(psbt["psbt"])
        assert foreign["txid"] in [i["txid"] for i in tx["vin"]]
        (address,) = self.change_addresses(tx)
        assert_equal(self.kind(w, address), ("quantum", True))

        self.log.info("Coins chosen by the wallet")
        # A wallet that holds PQ coins only.
        sent = only.sendtoaddress(self.sink, 1)
        (address,) = self.change_addresses(only.gettransaction(txid=sent, verbose=True)["decoded"])
        assert_equal(self.kind(only, address), ("quantum", True))
        # A wallet that holds coins of all kinds: whenever a PQ coin is taken, the change is PQ.
        coins = {(c["txid"], c["vout"]): c["desc"] for c in w.listunspent()}
        seen = set()
        for amount in (Decimal("0.5"), Decimal("1.5"), 3, 5, 8, 11, 15):
            result = w.send(outputs=[{self.sink: amount}], add_to_wallet=False, fee_rate=25)
            tx = node.decoderawtransaction(result["hex"])
            spends_quantum = any(coins[(i["txid"], i["vout"])].startswith("qsh(") for i in tx["vin"])
            for address in self.change_addresses(tx):
                address_type, internal = self.kind(w, address)
                assert_equal(internal, True)
                assert_equal(address_type in ("quantum", "quantum-hybrid"), spends_quantum)
                seen.add(spends_quantum)
        # 15 of the 18 in the wallet cannot be paid without a PQ coin.
        assert True in seen

        self.log.info("Raising the fee keeps the change address")
        paid = w.send(outputs=[{self.sink: 1}], inputs=[q2], fee_rate=25)
        (address,) = self.change_addresses(w.gettransaction(txid=paid["txid"], verbose=True)["decoded"])
        assert_equal(self.kind(w, address), ("quantum", True))
        bumped = w.bumpfee(paid["txid"])
        assert_equal(self.change_addresses(w.gettransaction(txid=bumped["txid"], verbose=True)["decoded"]), [address])
        self.generatetoaddress(node, 1, self.sink)
        assert_equal(w.gettransaction(bumped["txid"])["confirmations"], 1)

        self.log.info("-changetype does not send the change of PQ coins to another type")
        self.restart_node(0, extra_args=["-keypool=5", "-changetype=bech32m"])
        for name in ("miner", "w"):
            node.loadwallet(name)
        w = node.get_wallet_rpc("w")
        assert_equal(self.change(w, [b4]), ("bech32m", True))
        assert_equal(self.change(w, [q3]), ("quantum", True))
        assert_equal(self.change(w, [b4, h3]), ("quantum-hybrid", True))
        assert_equal(self.change(w, [q3], change_type="bech32m"), ("bech32m", True))
        self.restart_node(0, extra_args=["-keypool=5", "-changetype=quantum-hybrid"])
        for name in ("miner", "w"):
            node.loadwallet(name)
        w = node.get_wallet_rpc("w")
        assert_equal(self.change(w, [b4]), ("quantum-hybrid", True))
        assert_equal(self.change(w, [q3]), ("quantum-hybrid", True))
        self.restart_node(0, extra_args=["-keypool=5"])
        for name in ("miner", "w"):
            node.loadwallet(name)
        self.miner = node.get_wallet_rpc("miner")

        self.log.info("A wallet with a change descriptor of one PQ type only")
        create_wallet_without_quantum_keys(node, "one")
        one = node.get_wallet_rpc("one")
        one.createwalletdescriptor("quantum-hybrid", {"internal": False})
        one.createwalletdescriptor("quantum", {"internal": True})
        (hybrid_coin,) = self.fund(one, [("quantum-hybrid", 3)])
        assert_equal(self.change(one, [hybrid_coin]), ("quantum", True))

        self.log.info("A wallet without a PQ change descriptor")
        create_wallet_without_quantum_keys(node, "none")
        none = node.get_wallet_rpc("none")
        imported = descsum_create(f"qsh(pk(pqhdseed({SEED})/10002h/1h/9h/0h/0h/*h))")
        assert_equal(none.importdescriptors([{"desc": imported, "timestamp": "now", "active": True, "range": [0, 4]}])[0]["success"], True)
        coin, usual = self.fund(none, [("quantum", 3), ("bech32", 3)])
        index = self.next_index(none, "bech32", True)
        assert_raises_rpc_error(-4, NO_CHANGE_ADDRESS, none.send, outputs=[{self.sink: 1}], inputs=[coin], fee_rate=25)
        assert_raises_rpc_error(-4, NO_CHANGE_ADDRESS, none.send, outputs=[{self.sink: 4}], inputs=[coin, usual], fee_rate=25)
        assert_raises_rpc_error(-6, NO_CHANGE_ADDRESS, none.sendtoaddress, self.sink, 5)
        assert_raises_rpc_error(-4, NO_CHANGE_ADDRESS, none.walletcreatefundedpsbt, [coin], [{self.sink: 1}])
        # The refused attempts used up no change address.
        assert_equal(self.next_index(none, "bech32", True), index)
        # Without the PQ coin, without change, or with the change chosen, it is paid.
        assert_equal(self.change(none, [usual]), ("bech32", True))
        assert_equal(self.change(none, [coin], amount=3, subtract_fee_from_outputs=[0]), None)
        assert_equal(self.change(none, [coin], change_type="bech32"), ("bech32", True))
        assert_equal(self.change(none, [coin], change_type="bech32m"), ("bech32m", True))
        own = none.getnewaddress()
        result = none.send(outputs=[{self.sink: 1}], inputs=[coin], add_to_wallet=False, fee_rate=25, change_address=own)
        assert_equal(self.change_addresses(node.decoderawtransaction(result["hex"])), [own])
        # A change descriptor made now is used.
        none.createwalletdescriptor("quantum", {"internal": True, "seedid": none.getwalletinfo()["quantum"][0]["seedid"]})
        assert_equal(self.change(none, [coin]), ("quantum", True))
        swept = none.sendall(recipients=[self.sink])
        self.generatetoaddress(node, 1, self.sink)
        assert_equal(none.gettransaction(swept["txid"])["confirmations"], 1)
        assert_equal(none.getbalance(), 0)


if __name__ == '__main__':
    WalletQuantumChangeTest(__file__).main()
