#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Complete joined PSBTs and PQ multisigs with a damaged signature record."""

from rpc_psbt_quantum import KEY_A, KEY_B, KEY_C, PSBTQuantumTest
from test_framework.descriptors import descsum_create
from test_framework.psbt import PSBT
from test_framework.script import hash160
from test_framework.util import assert_equal, assert_not_equal
from test_framework.wallet_util import generate_keypair

SIG_PREFIX = b"\xfc\x05bells\x01"
UPDATER: tuple[str, list[str]] = ("updater", [])
FINALIZER: tuple[str, list[str]] = ("finalizer", [])
EXTRACTOR: tuple[str, list[str]] = ("extractor", [])


def signer(keys):
    return "signer", sorted(hash160(bytes.fromhex(key)).hex() for key in keys)


class PSBTQuantumCompletionTest(PSBTQuantumTest):
    def set_test_params(self):
        super().set_test_params()
        self.extra_args = [["-minrelaytxfee=0.00001"]]

    def check_state(self, psbt, *expected):
        analysis = self.nodes[0].analyzepsbt(psbt)
        roles = ["updater", "signer", "finalizer", "extractor"]
        assert_equal(analysis["next"], min((role for role, _ in expected), key=roles.index))
        assert_equal(len(analysis["inputs"]), len(expected))
        for entry, (role, missing) in zip(analysis["inputs"], expected):
            assert_equal(entry["next"], role)
            assert_equal(entry["is_final"], role == "extractor")
            assert_equal(sorted(entry.get("missing", {}).get("signatures", [])), missing)
        return analysis.get("estimated_vsize")

    def check_final(self, psbt, count=1):
        node = self.nodes[0]
        final = node.finalizepsbt(psbt, extract=False)
        assert_equal(final["complete"], True)
        self.check_state(final["psbt"], *([EXTRACTOR] * count))
        tx = node.finalizepsbt(final["psbt"])["hex"]
        (result,) = node.testmempoolaccept([tx])
        assert result["allowed"], result
        return node.decoderawtransaction(tx)

    def test_join(self, wallets, kind):
        self.log.info(f"Join signed version 0 PSBTs for {kind}")
        node = self.nodes[0]
        taproot = kind == "bech32m"
        field = {"bech32": "partial_signatures", "bech32m": "taproot_key_path_sig"}.get(kind, "quantum_signatures")
        mode = "DEFAULT" if taproot else "ALL"
        signed = []
        records = {}
        for wallet in wallets:
            (coin,) = self.fund(wallet.getnewaddress("", kind))
            packet = self.unsigned(wallet, coin, version=0)
            partial = wallet.walletprocesspsbt(packet, sighashtype=mode, finalize=False)["psbt"]
            self.check_state(partial, FINALIZER)
            signed.append(partial)
            records[coin["txid"]] = node.decodepsbt(partial)["inputs"][0][field]

        joined = node.joinpsbts(signed)
        decoded = node.decodepsbt(joined)
        # joinpsbts shuffles the inputs. Track each wallet by its funding transaction.
        order = [txin["txid"] for txin in decoded["tx"]["vin"]]
        for entry, txid in zip(decoded["inputs"], order):
            if taproot:
                assert_equal(entry[field], records[txid])
            else:
                assert field not in entry
                assert_equal(len(records[txid]), 2 if kind == "quantum-hybrid" else 1)

        states = [UPDATER if taproot else signer(records[txid]) for txid in order]
        self.check_state(joined, *states)
        for wallet, txid in zip(wallets, records):
            joined = wallet.walletprocesspsbt(joined, sighashtype=mode, finalize=False)["psbt"]
            if not taproot:
                states[order.index(txid)] = FINALIZER
            self.check_state(joined, *states)
        if taproot:
            # Bitcoin Core keeps the stale key-path signatures even after both wallets sign.
            assert_equal([i[field] for i in node.decodepsbt(joined)["inputs"]], [records[t] for t in order])
            assert_equal(node.finalizepsbt(joined)["complete"], False)
        else:
            self.check_final(joined, count=2)

    def test_multisig(self, kind, secrets, pubs):
        node = self.nodes[0]
        wallets = []
        for owner in range(3):
            args = ",".join(secrets[i] if owner == i else pubs[i] for i in range(3))
            desc = descsum_create(f"qsh(multi(2,{args}))")
            wallets.append(self.new_wallet(f"{kind}_{owner}", [desc]))
        (coin,) = self.fund(node.deriveaddresses(desc)[0])
        a, b, c = pubs
        for version in (0, 2):
            self.log.info(f"Damaged first signature in {kind} 2-of-3, version {version}")
            base = self.unsigned(wallets[0], coin, version)
            estimate = self.check_state(base, signer(pubs))
            assert estimate > 0
            partials = [w.walletprocesspsbt(base, finalize=False)["psbt"] for w in wallets]
            for pub, partial in zip(pubs, partials):
                assert_equal(self.signatures(partial), [pub])
                self.check_state(partial, signer([k for k in pubs if k != pub]))

            packet = PSBT.from_base64(partials[0])
            key = SIG_PREFIX + bytes.fromhex(a)
            damaged = bytearray(packet.i[0].map[key])
            damaged[len(damaged) // 2] ^= 1
            packet.i[0].map[key] = bytes(damaged)
            bad = packet.to_base64()
            assert_equal(self.check_state(bad, signer(pubs)), estimate)
            assert_equal(node.finalizepsbt(bad)["complete"], False)

            ab = node.combinepsbt([bad, partials[1]])
            self.check_state(ab, signer([a, c]))
            pending = node.finalizepsbt(ab)
            assert_equal(pending["complete"], False)
            self.check_state(pending["psbt"], signer([a, c]))
            assert_equal(node.decodepsbt(pending["psbt"])["inputs"][0]["quantum_signatures"][a], damaged.hex())

            bc = node.combinepsbt(partials[1:])
            self.check_state(bc, FINALIZER)
            expected = self.check_final(bc)["vin"][0]["txinwitness"]
            abc = node.combinepsbt([bad, *partials[1:]])
            assert_equal(self.signatures(abc), sorted(pubs))
            self.check_state(abc, FINALIZER)
            assert_equal(self.check_final(abc)["vin"][0]["txinwitness"], expected)

            # A can repair the record even when B and C already meet the threshold.
            for original in (ab, abc):
                repaired = wallets[0].walletprocesspsbt(original, finalize=False)["psbt"]
                self.check_state(repaired, FINALIZER)
                sigs = node.decodepsbt(repaired)["inputs"][0]["quantum_signatures"]
                assert_not_equal(sigs[a], damaged.hex())
                assert_equal(self.check_final(repaired)["vin"][0]["txinwitness"][1:3], [sigs[a], sigs[b]])

            # C can complete the input without replacing or deleting A's record.
            completed = wallets[2].walletprocesspsbt(ab)
            assert_equal(completed["complete"], True)
            self.check_state(completed["psbt"], EXTRACTOR)
            assert_equal(node.decodepsbt(completed["psbt"])["inputs"][0]["quantum_signatures"], {a: damaged.hex()})
            assert node.testmempoolaccept([completed["hex"]])[0]["allowed"]

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="miner")
        self.miner = node.get_wallet_rpc("miner")
        self.sink = self.miner.getnewaddress()
        for _ in range(12):
            self.generatetoaddress(node, 10, self.sink)
        wallets = []
        for name in ("left", "right"):
            node.createwallet(wallet_name=name)
            wallets.append(node.get_wallet_rpc(name))
        for kind in ("quantum", "quantum-hybrid", "bech32", "bech32m"):
            self.test_join(wallets, kind)

        self.key_wallets = 0
        secrets = [KEY_A, KEY_B, KEY_C]
        pubs = [self.public_key(key) for key in secrets]
        self.test_multisig("quantum", secrets, pubs)
        # The hybrid's damaged record belongs to an ECDSA key in a PQ script.
        ec_secret, ec_pub = generate_keypair(wif=True)
        self.test_multisig("quantum-hybrid", [ec_secret, KEY_B, KEY_C], [ec_pub.hex(), *pubs[1:]])


if __name__ == "__main__":
    PSBTQuantumCompletionTest(__file__).main()
