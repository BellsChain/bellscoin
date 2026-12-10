#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The descriptor of the PQ output type, qsh(), through the RPCs.

A PQ key is written as the key of a seed, pqhd(SEEDID)/path, with the seed itself as
pqhdseed(SEED)/path, or as the public key in hex. The unit tests check that the keys are
the keys of the path; this test checks what the RPCs do with the descriptor.
"""

from test_framework.descriptors import descsum_create
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet

SEED = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
XPRV = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK"
XPUB = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B"
PATH = "10002h/1h/9h/0h/0h"


class QuantumDescriptorsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        # The last part needs a wallet and is left out without one.
        self.uses_wallet = None

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)

        self.log.info("getdescriptorinfo: the form with the seed id is the public one")
        private = f"qsh(pk(pqhdseed({SEED})/{PATH}/*h))"
        info = node.getdescriptorinfo(private)
        assert_equal(info["isrange"], True)
        assert_equal(info["issolvable"], True)
        assert_equal(info["hasprivatekeys"], True)
        assert_equal(info["checksum"], descsum_create(private)[-8:])
        public = info["descriptor"]
        assert public.startswith("qsh(pk(pqhd(") and SEED not in public
        assert_equal(public, descsum_create(public[:-9]))
        seed_id = public[len("qsh(pk(pqhd("):][:64]
        assert_equal(public[:-9], f"qsh(pk(pqhd({seed_id})/{PATH}/*h))")
        info = node.getdescriptorinfo(public)
        assert_equal(info["descriptor"], public)
        assert_equal(info["hasprivatekeys"], False)
        assert_equal(info["isrange"], True)
        # The apostrophe is read and written as h.
        assert_equal(node.getdescriptorinfo(public[:-9].replace("h/", "'/").replace("*h", "*'"))["descriptor"], public)

        self.log.info("deriveaddresses: PQ addresses, from the seed only")
        addresses = node.deriveaddresses(descsum_create(private), [0, 3])
        assert_equal(len(addresses), 4)
        assert_equal(len(set(addresses)), 4)
        for i, address in enumerate(addresses):
            validated = node.validateaddress(address)
            assert_equal(validated["isvalid"], True)
            assert_equal(validated["witness_version"], 2)
            assert_equal(validated["isscript"], True)
            assert_equal(len(validated["witness_program"]), 64)
            # The key of one position, written without a range.
            single = descsum_create(f"qsh(pk(pqhdseed({SEED})/{PATH}/{i}h))")
            assert_equal(node.deriveaddresses(single), [address])
        # The change branch, another scheme and the other purpose give other addresses.
        for other_path in ("10002h/1h/9h/0h/1h", "10002h/1h/7h/0h/0h", "10003h/1h/9h/0h/0h", "10002h/762h/9h/0h/0h", "10002h/1h/9h/1h/0h"):
            other = node.deriveaddresses(descsum_create(f"qsh(pk(pqhdseed({SEED})/{other_path}/*h))"), [0, 0])
            assert other[0] not in addresses
        assert_raises_rpc_error(-5, "Cannot derive script without private keys", node.deriveaddresses, public, [0, 0])

        self.log.info("deriveaddresses: a secp256k1 key with a PQ key, and two of three")
        hybrid_private = descsum_create(f"qsh(and({XPRV}/0/*,pqhdseed({SEED})/10003h/1h/9h/0h/0h/*h))")
        hybrid_public = node.getdescriptorinfo(hybrid_private)["descriptor"]
        assert_equal(hybrid_public, descsum_create(f"qsh(and({XPUB}/0/*,pqhd({seed_id})/10003h/1h/9h/0h/0h/*h))"))
        hybrid_addresses = node.deriveaddresses(hybrid_private, [0, 1])
        assert_equal(len(set(hybrid_addresses + addresses)), 6)
        # The public key of the first key is not enough: the PQ key needs the seed.
        assert_raises_rpc_error(-5, "Cannot derive script without private keys", node.deriveaddresses, hybrid_public, [0, 0])
        mixed = descsum_create(f"qsh(and({XPUB}/0/*,pqhdseed({SEED})/10003h/1h/9h/0h/0h/*h))")
        assert_equal(node.deriveaddresses(mixed, [0, 1]), hybrid_addresses)
        multi = descsum_create(f"qsh(multi(2,{XPUB}/1/*,pqhdseed({SEED})/{PATH}/*h,pqhdseed({SEED})/10002h/1h/11h/0h/0h/*h))")
        assert_equal(node.getdescriptorinfo(multi)["isrange"], True)
        assert_equal(len(node.deriveaddresses(multi, [0, 1])), 2)

        self.log.info("Descriptors that are refused")
        for desc, error in (
            (f"qsh(pk(pqhd({seed_id})/{PATH}/*))", "pk(): pqhd() path element '*' is not a hardened index"),
            (f"qsh(pk(pqhd({seed_id})/44h/1h/9h/0h/0h/*h))", "pk(): pqhd() purpose 44 is not known"),
            (f"qsh(pk(pqhd({seed_id})/10002h/1h/6h/0h/0h/*h))", "pk(): pqhd() scheme 6 is not known"),
            (f"qsh(wpkh({XPUB}/0/*))", "qsh() needs pk(), and() or multi()"),
            (f"sh(qsh(pk({XPUB}/0/*)))", "Can only have qsh() at top level"),
            (f"wsh(qsh(pk({XPUB}/0/*)))", "Can only have qsh() at top level"),
        ):
            assert_raises_rpc_error(-5, error, node.getdescriptorinfo, desc)

        self.log.info("scantxoutset finds the coins of a qsh() descriptor")
        amounts = {1: 100_000, 2: 250_000}
        for index, amount in amounts.items():
            script_pubkey = bytes.fromhex(node.validateaddress(addresses[index])["scriptPubKey"])
            wallet.send_to(from_node=node, scriptPubKey=script_pubkey, amount=amount)
        hybrid_script = bytes.fromhex(node.validateaddress(hybrid_addresses[1])["scriptPubKey"])
        wallet.send_to(from_node=node, scriptPubKey=hybrid_script, amount=70_000)
        self.generate(node, 1)
        scan = node.scantxoutset("start", [{"desc": descsum_create(private), "range": 3}])
        assert_equal(scan["success"], True)
        assert_equal(sorted(int(u["amount"] * 100_000_000) for u in scan["unspents"]), sorted(amounts.values()))
        for unspent in scan["unspents"]:
            index = next(i for i, a in amounts.items() if a == int(unspent["amount"] * 100_000_000))
            assert_equal(unspent["scriptPubKey"], node.validateaddress(addresses[index])["scriptPubKey"])
            # The coin is described with its public key written out, and that form gives the address back.
            assert unspent["desc"].startswith("qsh(pk(09")
            assert_equal(len(unspent["desc"]), len("qsh(pk(") + 2 * 1313 + len("))") + 9)
            assert_equal(node.deriveaddresses(unspent["desc"]), [addresses[index]])
            assert_equal(node.getdescriptorinfo(unspent["desc"])["isrange"], False)
        written_out = scan["unspents"][0]["desc"]
        # A range that ends before the coins finds nothing, and the other descriptor finds its coin.
        assert_equal(node.scantxoutset("start", [{"desc": descsum_create(private), "range": 0}])["unspents"], [])
        scan = node.scantxoutset("start", [{"desc": hybrid_private, "range": 3}])
        assert_equal(len(scan["unspents"]), 1)
        assert_equal(int(scan["unspents"][0]["amount"] * 100_000_000), 70_000)
        assert scan["unspents"][0]["desc"].startswith("qsh(and([")
        assert_equal(node.deriveaddresses(scan["unspents"][0]["desc"]), [hybrid_addresses[1]])
        # The address form finds the same coin.
        scan = node.scantxoutset("start", [f"addr({addresses[1]})"])
        assert_equal(len(scan["unspents"]), 1)
        assert_equal(scan["unspents"][0]["desc"], descsum_create(f"addr({addresses[1]})"))

        if self.is_wallet_compiled():
            self.log.info("A wallet does not take a qsh() descriptor yet")
            node.createwallet(wallet_name="w", blank=True)
            w = node.get_wallet_rpc("w")
            for desc in (descsum_create(private), public, hybrid_private, written_out):
                request = {"desc": desc, "timestamp": "now"}
                if "*" in desc:
                    request["range"] = [0, 3]
                result = w.importdescriptors([request])
                assert_equal(result[0]["success"], False)
                assert_equal(result[0]["error"]["code"], -4)
                assert_equal(result[0]["error"]["message"], "qsh() descriptors cannot be imported into a wallet yet")
            assert_equal(w.listdescriptors()["descriptors"], [])


if __name__ == '__main__':
    QuantumDescriptorsTest(__file__).main()
