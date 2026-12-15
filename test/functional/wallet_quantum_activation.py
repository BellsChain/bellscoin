#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The wallet and mining RPCs avoid PQ payouts before the deployment quantum_bells is active.

Before that, an output of the post-quantum output type can be spent by anyone.
The wallet makes and keeps PQ descriptors at any time, and gives their addresses
from the block on for which getdeploymentinfo reports the deployment as active.
From that block on its sending commands pay to PQ addresses, too. Raw
transactions are not the wallet's: createrawtransaction and the signing of
its result are as ever.
"""

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.descriptors import descsum_create
from test_framework.messages import create_auxpow
from test_framework.quantum_wallet import create_wallet_without_quantum_keys
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

# Signalling from the first block; active from height 432 at the earliest.
SCHEDULE = "-vbparams=quantum_bells:0:9223372036854775807:432"
NEVER_ACTIVE = "-vbparams=quantum_bells:-2:9223372036854775807"
REFUSAL = "Error: Post-quantum addresses are not given before the deployment quantum_bells is active on the block chain. Until then anyone could spend the coins sent to them"
PAY_REFUSAL = "Error: The wallet does not pay to post-quantum addresses before the deployment quantum_bells is active on the block chain. Until then anyone could spend the coins sent to them"
MINE_REFUSAL = "Error: Cannot mine to post-quantum addresses before the deployment quantum_bells is active on the block chain. Until then anyone could spend the coins sent to them"
SEED = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"


class WalletQuantumActivationTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [[SCHEDULE, "-keypool=3"]]
        self.uses_wallet = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def active(self):
        # A deployment that can never become active is not listed.
        return self.nodes[0].getdeploymentinfo()["deployments"].get("quantum_bells", {"active": False})["active"]

    def assert_refused(self, wallet):
        for address_type in ("quantum", "quantum-hybrid"):
            assert_raises_rpc_error(-12, REFUSAL, wallet.getnewaddress, "", address_type)
            assert_raises_rpc_error(-12, REFUSAL, wallet.getrawchangeaddress, address_type)
            assert_raises_rpc_error(-12, REFUSAL, wallet.getnewaddress, "", address_type, "ml-dsa-44")
            assert_raises_rpc_error(-12, REFUSAL, wallet.getnewaddress, "", address_type, "ml-dsa-65")
            assert_raises_rpc_error(-12, REFUSAL, wallet.getrawchangeaddress, address_type, "ml-dsa-65")

    def assert_no_payment(self, wallet, pq_address):
        """No sending command of the wallet pays to a PQ address, as a recipient or as change."""
        other = wallet.getnewaddress()
        balance = wallet.getbalances()["mine"]
        assert_raises_rpc_error(-6, PAY_REFUSAL, wallet.sendtoaddress, pq_address, 1)
        assert_raises_rpc_error(-6, PAY_REFUSAL, wallet.sendmany, "", {other: 1, pq_address: 1})
        assert_raises_rpc_error(-4, PAY_REFUSAL, wallet.send, outputs=[{other: 1}, {pq_address: 1}])
        assert_raises_rpc_error(-4, PAY_REFUSAL, wallet.send, outputs=[{pq_address: 1}], add_to_wallet=False)
        assert_raises_rpc_error(-4, PAY_REFUSAL, wallet.sendall, recipients=[pq_address])
        assert_raises_rpc_error(-4, PAY_REFUSAL, wallet.sendall, recipients=[{pq_address: 1}, other])
        assert_raises_rpc_error(-4, PAY_REFUSAL, wallet.walletcreatefundedpsbt, [], [{pq_address: 1}])
        raw = self.nodes[0].createrawtransaction([], [{pq_address: 1}])
        assert_raises_rpc_error(-4, PAY_REFUSAL, wallet.fundrawtransaction, raw)
        # Change to an address that the caller names
        assert_raises_rpc_error(-4, PAY_REFUSAL, wallet.send, outputs=[{other: 1}], change_address=pq_address)
        assert_raises_rpc_error(-4, PAY_REFUSAL, wallet.walletcreatefundedpsbt, [], [{other: 1}], 0, {"changeAddress": pq_address})
        assert_raises_rpc_error(-4, PAY_REFUSAL, wallet.fundrawtransaction, self.nodes[0].createrawtransaction([], [{other: 1}]), {"changeAddress": pq_address})
        assert_equal(wallet.getbalances()["mine"], balance)

    def next_indexes(self, wallet):
        return {d["desc"]: d["next_index"] for d in wallet.listdescriptors()["descriptors"] if d["desc"].startswith("qsh(")}

    def check_mining_boundary(self, payouts, *, active):
        """Check all four RPCs on the same tip, without advancing it."""
        node = self.nodes[0]
        for address, desc in payouts:
            script = node.validateaddress(address)["scriptPubKey"]
            # At activation use maxtries=0 to build templates without solving them.
            maxtries = 0 if active else 1
            for rpc, args in (
                (self.generatetoaddress, (node, 1, address, maxtries)),
                (self.generatetodescriptor, (node, 1, desc, maxtries)),
                (self.generatetodescriptor, (node, 1, f"addr({address})", maxtries)),
                (self.generateblock, (node, address, [], False)),
                (self.generateblock, (node, desc, [], False)),
                (self.generateblock, (node, f"raw({script})", [], False)),
                (node.createauxblock, (address,)),
            ):
                if active:
                    rpc(*args)
                else:
                    assert_raises_rpc_error(-5, MINE_REFUSAL, rpc, *args)

    def mine_payouts(self, address, desc):
        """Mine and check the coinbase of each block, including a merged-mined block."""
        node = self.nodes[0]
        hashes = self.generatetoaddress(node, 1, address)
        hashes.extend(self.generatetodescriptor(node, 1, desc))
        hashes.append(self.generateblock(node, address, [])["hash"])
        hashes.append(self.generateblock(node, desc, [])["hash"])
        work = node.createauxblock(address)
        target = int.from_bytes(bytes.fromhex(work["_target"]), "little")
        proof = create_auxpow(work["hash"], target)
        assert_equal(node.submitauxblock(work["hash"], proof.serialize().hex()), True)
        assert_equal(node.getbestblockhash(), work["hash"])
        hashes.append(work["hash"])
        assert_equal(len(hashes), 5)
        for block_hash in hashes:
            coinbase = node.getblock(block_hash, 2)["tx"][0]
            assert_equal(coinbase["vout"][0]["scriptPubKey"]["address"], address)

    def run_test(self):
        node = self.nodes[0]
        create_wallet_without_quantum_keys(node, "w")
        w = node.get_wallet_rpc("w")
        coinbase_address = w.getnewaddress()
        for _ in range(11):  # in parts: one call for all of them is too long for a slow node
            self.generatetoaddress(node, 10, coinbase_address)
        assert_equal(self.active(), False)

        self.log.info("Before activation: descriptors are made, addresses are not given")
        created = w.createwalletdescriptor("quantum")
        assert_equal((created["seed_created"], created["scheme"], len(created["descs"])), (True, "ml-dsa-44", 2))
        w.createwalletdescriptor("quantum-hybrid")
        assert_equal(len(w.getwalletinfo()["quantum"]), 4)
        self.assert_refused(w)
        # The attempts made the descriptors of ML-DSA-65 for receiving and change of both types, and used no key.
        indexes = self.next_indexes(w)
        assert_equal(len(indexes), 8)
        assert_equal(set(indexes.values()), {0})
        # Changing the scheme is a matter of descriptors, too.
        assert_equal([e["changed"] for e in w.setquantumscheme("ml-dsa-65", "quantum")], [True, True])
        assert_equal([e["changed"] for e in w.setquantumscheme("ml-dsa-44", "quantum")], [True, True])
        # A descriptor that is imported gives no address either.
        imported = descsum_create(f"qsh(pk(pqhdseed({SEED})/10002h/1h/9h/0h/0h/*h))")
        node.createwallet(wallet_name="imported", blank=True)
        other = node.get_wallet_rpc("imported")
        assert_equal(other.importdescriptors([{"desc": imported, "timestamp": "now", "active": True, "range": [0, 2]}])[0]["success"], True)
        assert_raises_rpc_error(-12, REFUSAL, other.getnewaddress, "", "quantum")

        self.log.info("Before activation: the wallet pays to no PQ address")
        # An address as another party could have made it, from a descriptor with its seed
        pq_address = node.deriveaddresses(descsum_create(f"qsh(pk(pqhdseed({SEED})/10002h/1h/7h/0h/0h/*h))"), [5, 5])[0]
        assert_equal(node.validateaddress(pq_address)["witness_version"], 2)
        self.assert_no_payment(w, pq_address)
        # A raw transaction is the caller's own business
        coin = w.listunspent()[0]
        raw = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], [{pq_address: 1}, {w.getnewaddress(): coin["amount"] - 2}])
        assert_equal(w.signrawtransactionwithwallet(raw)["complete"], True)
        # The other address types are given as ever, and a payment with change works.
        for address_type in ("legacy", "p2sh-segwit", "bech32", "bech32m"):
            assert_equal(w.getaddressinfo(w.getnewaddress("", address_type))["ismine"], True)
            assert_equal(w.getaddressinfo(w.getrawchangeaddress(address_type))["ischange"], True)
            # And they are paid to, with change of that type
            assert_equal(w.send(outputs=[{w.getnewaddress("", address_type): 1}], change_type=address_type)["complete"], True)
        w.sendtoaddress(w.getnewaddress(), 1)
        # Change of a PQ type cannot be had.
        assert_raises_rpc_error(-4, REFUSAL, w.send, outputs=[{w.getnewaddress(): 1}], change_type="quantum")
        assert_raises_rpc_error(-4, REFUSAL, w.walletcreatefundedpsbt, [], [{w.getnewaddress(): 1}], 0, {"change_type": "quantum-hybrid"})

        self.log.info("Before activation all mining RPCs still pay to bech32")
        bech32 = w.getnewaddress("", "bech32")
        self.mine_payouts(bech32, f"addr({bech32})")
        # A version 2 program of another length is not a PQ output.
        self.generateblock(node, "raw(5202abcd)", [], False)

        # Derive both address types without asking the wallet to give them out.
        # The first key belongs to the imported wallet above.
        pubkey = w.getaddressinfo(bech32)["pubkey"]
        quantum = descsum_create(f"qsh(pk(pqhdseed({SEED})/10002h/1h/9h/0h/0h/0h))")
        hybrid = descsum_create(f"qsh(and({pubkey},pqhdseed({SEED})/10003h/1h/9h/0h/0h/0h))")
        quantum_address = node.deriveaddresses(quantum)[0]
        payouts = [(quantum_address, quantum), (node.deriveaddresses(hybrid)[0], hybrid)]
        assert_equal(other.getaddressinfo(quantum_address)["ismine"], True)

        self.log.info("Block by block to the activation")
        refused_at = []
        given_at = []
        while not given_at or len(given_at) < 3:
            height = node.getblockcount()
            if self.active():
                address = w.getnewaddress("", "quantum")
                assert_equal(w.getaddressinfo(address)["ismine"], True)
                given_at.append(height)
            else:
                assert_raises_rpc_error(-12, REFUSAL, w.getnewaddress, "", "quantum")
                assert_raises_rpc_error(-6, PAY_REFUSAL, w.sendtoaddress, pq_address, 1)
                refused_at.append(height)
            assert height < 600
            if height == 430:
                self.check_mining_boundary(payouts, active=False)
                self.generatetoaddress(node, 1, bech32)
            elif height == 431:
                self.check_mining_boundary(payouts, active=True)
                self.generatetoaddress(node, 1, quantum_address)
            elif height < 420:
                # In parts: one call for all of them is too long for a slow node.
                self.generatetoaddress(node, min(10, 420 - height), coinbase_address)
            else:
                self.generatetoaddress(node, 1, coinbase_address)
        # The deployment is active for block 432: the wallet gives addresses from the tip 431 on.
        assert_equal(refused_at[-1], 430)
        assert_equal(given_at, [431, 432, 433])
        # And it pays to them: every command that was refused
        paid = [w.sendtoaddress(pq_address, 1), w.sendmany("", {pq_address: 1}), w.send(outputs=[{pq_address: 1}])["txid"]]
        funded = w.walletcreatefundedpsbt([], [{pq_address: 1}], 0, {"changeAddress": pq_address})
        assert funded["changepos"] in (0, 1)
        w.fundrawtransaction(node.createrawtransaction([], [{pq_address: 1}]))
        assert_equal(w.sendall(recipients=[{pq_address: 1}, w.getnewaddress()], add_to_wallet=False)["complete"], True)
        self.generatetoaddress(node, 1, coinbase_address)
        for txid in paid:
            assert_equal(w.gettransaction(txid)["confirmations"], 1)
        assert_equal(self.next_indexes(w)[created["descs"][0]], 3)

        self.log.info("After activation every command gives addresses, and coins sent to them are spent")
        addresses = [w.getnewaddress("", "quantum"), w.getrawchangeaddress("quantum"), w.getnewaddress("", "quantum-hybrid"), w.getrawchangeaddress("quantum-hybrid"),
                     w.getnewaddress("", "quantum", "ml-dsa-65"), w.getrawchangeaddress("quantum-hybrid", "ml-dsa-65"), other.getnewaddress("", "quantum")]
        assert_equal(len(set(addresses)), 7)
        txid = w.sendmany("", {address: 1 for address in addresses[:6]})
        self.generatetoaddress(node, 1, coinbase_address)
        coins = [{"txid": c["txid"], "vout": c["vout"]} for c in w.listunspent() if c["txid"] == txid and c["address"] in addresses]
        assert_equal(len(coins), 6)
        paid = w.send(outputs=[{coinbase_address: 5}], inputs=coins, change_type="quantum", fee_rate=25)
        assert_equal(paid["complete"], True)
        self.generatetoaddress(node, 1, coinbase_address)
        assert_equal(w.gettransaction(paid["txid"])["confirmations"], 1)

        self.log.info("After activation mine to both PQ types and spend the first protected coinbase")
        for address, desc in payouts:
            self.mine_payouts(address, desc)
        coinbase = node.getblock(node.getblockhash(432), 2)["tx"][0]
        assert_equal(coinbase["vout"][0]["scriptPubKey"]["address"], quantum_address)
        mature_height = 432 + COINBASE_MATURITY
        for height in range(node.getblockcount(), mature_height, 10):
            self.generatetoaddress(node, min(10, mature_height - height), bech32)
        spent = other.sendall(recipients=[bech32], inputs=[{"txid": coinbase["txid"], "vout": 0}], fee_rate=25)
        self.generatetoaddress(node, 1, bech32)
        assert_equal(other.gettransaction(spent["txid"])["confirmations"], 1)

        self.log.info("A chain that falls back below the activation: no addresses again")
        tip_height = node.getblockcount()
        fork_point = node.getblockhash(431)
        node.invalidateblock(fork_point)
        assert_equal(node.getblockcount(), 430)
        assert_equal(self.active(), False)
        self.check_mining_boundary(payouts, active=False)
        self.assert_refused(w)
        assert_raises_rpc_error(-12, REFUSAL, other.getnewaddress, "", "quantum")
        self.assert_no_payment(w, pq_address)
        node.reconsiderblock(fork_point)
        assert_equal(node.getblockcount(), tip_height)
        assert_equal(self.active(), True)
        assert_equal(w.getaddressinfo(w.getnewaddress("", "quantum"))["ismine"], True)

        self.log.info("A node on which the deployment never becomes active")
        self.restart_node(0, extra_args=[NEVER_ACTIVE, "-keypool=3"])
        node.loadwallet("w")
        w = node.get_wallet_rpc("w")
        assert_equal(node.getblockcount(), tip_height)
        assert "quantum_bells" not in node.getdeploymentinfo()["deployments"]
        self.assert_refused(w)
        self.assert_no_payment(w, pq_address)
        assert_equal(w.getaddressinfo(w.getnewaddress())["ismine"], True)

        self.log.info("Regtest by default: active from the first block")
        self.restart_node(0, extra_args=["-keypool=3"])
        node.loadwallet("w")
        w = node.get_wallet_rpc("w")
        assert_equal(self.active(), True)
        assert_equal(w.getaddressinfo(w.getnewaddress("", "quantum-hybrid"))["ismine"], True)


if __name__ == '__main__':
    WalletQuantumActivationTest(__file__).main()
