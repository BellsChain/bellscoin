#!/usr/bin/env python3
# Copyright (c) 2014-2019 Daniel Kraft
# Copyright (c) 2026 The Bells developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the merged mining RPCs: getauxblock, createauxblock, submitauxblock."""

from decimal import Decimal

from test_framework.messages import (
    CHAIN_ID,
    COIN,
    create_auxpow,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than_or_equal,
    assert_raises_rpc_error,
)


def target_of(auxblock):
    """The target of the work, from the field that holds its bytes in reversed order."""
    return int.from_bytes(bytes.fromhex(auxblock["_target"]), "little")


def compute_auxpow(auxblock, ok):
    """A serialized auxpow in hex that solves the work (ok) or does not."""
    return create_auxpow(auxblock["hash"], target_of(auxblock), valid=ok).serialize().hex()


def mine_auxpow_block(create, submit):
    """Mine a block with the given methods for creation and submission."""
    auxblock = create()
    assert_equal(submit(auxblock["hash"], compute_auxpow(auxblock, True)), True)
    return auxblock["hash"]


def get_coinbase_addr(node, block_hash):
    """The address that the coinbase of the block pays to."""
    txids = node.getblock(block_hash)["tx"]
    assert_greater_than_or_equal(len(txids), 1)
    tx = node.getrawtransaction(txids[0], True, block_hash)
    assert len(tx["vout"]) >= 1 and len(tx["vin"]) == 1
    assert "coinbase" in tx["vin"][0]
    addr = tx["vout"][0]["scriptPubKey"]["address"]
    assert len(addr) > 0
    return addr


class AuxpowMiningTest(BitcoinTestFramework):
    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def set_test_params(self):
        self.num_nodes = 2

    def run_test(self):
        self.test_getauxblock()
        self.test_create_submit_auxblock()
        self.test_block_per_address_is_refreshed()

    def test_common(self, create, submit):
        """The part shared by getauxblock and the createauxblock / submitauxblock pair."""
        # Verify data that can be found in another way.
        auxblock = create()
        assert_equal(auxblock["chainid"], CHAIN_ID)
        assert_equal(auxblock["height"], self.nodes[0].getblockcount() + 1)
        assert_equal(auxblock["previousblockhash"], self.nodes[0].getblockhash(auxblock["height"] - 1))

        # Calling again should give the same block.
        auxblock2 = create()
        assert_equal(auxblock2, auxblock)

        # If we receive a new block, the old hash will be replaced.
        self.sync_all()
        self.generate(self.nodes[1], 1)
        auxblock2 = create()
        assert auxblock["hash"] != auxblock2["hash"]
        assert_raises_rpc_error(-8, "block hash unknown", submit, auxblock["hash"], "x")

        # Invalid format for auxpow.
        assert_raises_rpc_error(-1, None, submit, auxblock2["hash"], "x")

        # Invalidate the block again, send a transaction and query for the
        # auxblock to solve that contains the transaction.
        self.generate(self.nodes[0], 1)
        addr = self.nodes[1].get_deterministic_priv_key().address
        txid = self.nodes[0].sendtoaddress(addr, 1)
        self.sync_all()
        assert_equal(self.nodes[1].getrawmempool(), [txid])
        auxblock = create()

        # Cross-check target value with GBT to make explicitly sure that it is
        # correct (not just implicitly by successfully mining blocks for it
        # later on).
        gbt = self.nodes[0].getblocktemplate({"rules": ["segwit"]})
        assert_equal(f"{target_of(auxblock):064x}", gbt["target"])
        assert_equal(auxblock["bits"], gbt["bits"])
        assert_equal(auxblock["coinbasevalue"], gbt["coinbasevalue"])
        assert_equal(auxblock["previousblockhash"], gbt["previousblockhash"])

        # Compute invalid auxpow.
        apow = compute_auxpow(auxblock, False)
        res = submit(auxblock["hash"], apow)
        assert_equal(res, False)
        assert_equal(self.nodes[0].getblockcount(), auxblock["height"] - 1)

        # Compute and submit valid auxpow.
        apow = compute_auxpow(auxblock, True)
        res = submit(auxblock["hash"], apow)
        assert_equal(res, True)

        # Make sure that the block is indeed accepted.
        self.sync_all()
        assert_equal(self.nodes[1].getrawmempool(), [])
        height = self.nodes[1].getblockcount()
        assert_equal(height, auxblock["height"])
        assert_equal(self.nodes[1].getblockhash(height), auxblock["hash"])

        # Call getblock and verify the auxpow field.
        data = self.nodes[1].getblock(auxblock["hash"])
        assert "auxpow" in data
        aux_json = data["auxpow"]
        assert_equal(aux_json["chainindex"], 0)
        assert_equal(aux_json["merklebranch"], [])
        assert_equal(aux_json["chainmerklebranch"], [])
        assert_equal(aux_json["parentblock"], apow[-160:])
        assert_equal(data["tx"][1:], [txid])
        # The transaction of the other chain: its hex first, then decoded, then the hash of that block
        parent_hash = self.nodes[1].decoderawtransaction(aux_json["tx"]["hex"])
        assert_equal(aux_json["tx"]["txid"], parent_hash["txid"])
        assert_equal(list(aux_json["tx"])[0], "hex")
        assert_equal(list(aux_json["tx"])[-1], "blockhash")
        assert_equal(apow.startswith(aux_json["tx"]["hex"]), True)

        # Blocks made by "generate" are not merge-mined and have no such field.
        old_hash = self.nodes[1].getblockhash(100)
        data = self.nodes[1].getblock(old_hash)
        assert "auxpow" not in data

        # Check that it paid correctly to the first node.
        t = self.nodes[0].listtransactions("*", 1)
        assert_equal(len(t), 1)
        t = t[0]
        assert_equal(t["category"], "immature")
        assert_equal(t["blockhash"], auxblock["hash"])
        assert t["generated"]
        assert_greater_than_or_equal(t["amount"], Decimal("1"))
        assert_equal(t["confirmations"], 1)

        # Verify the coinbase script. Ensure that it includes the block height
        # to make the coinbase tx unique. The expected block height is around
        # 200, so that the serialisation of the CScriptNum ends in an extra 00.
        # The vector has length 2, which makes up for 02XX00 as the serialised
        # height. Check this.
        assert 128 <= auxblock["height"] <= 255
        blk = self.nodes[1].getblock(auxblock["hash"])
        tx = self.nodes[1].getrawtransaction(blk["tx"][0], True, blk["hash"])
        coinbase = tx["vin"][0]["coinbase"]
        assert_equal("02%02x00" % auxblock["height"], coinbase[0:6])

    def test_getauxblock(self):
        self.log.info("getauxblock")
        create = self.nodes[0].getauxblock
        submit = self.nodes[0].getauxblock
        self.test_common(create, submit)

        # Ensure that the payout address is changed from one block to the next.
        hash1 = mine_auxpow_block(create, submit)
        hash2 = mine_auxpow_block(create, submit)
        self.sync_all()
        addr1 = get_coinbase_addr(self.nodes[1], hash1)
        addr2 = get_coinbase_addr(self.nodes[1], hash2)
        assert addr1 != addr2
        info = self.nodes[0].getaddressinfo(addr1)
        assert info["ismine"]
        info = self.nodes[0].getaddressinfo(addr2)
        assert info["ismine"]

        # The address stays the same while no block with it is accepted
        auxblock = create()
        self.generate(self.nodes[1], 1)
        auxblock2 = create()
        assert auxblock["hash"] != auxblock2["hash"]
        assert_equal(submit(auxblock2["hash"], compute_auxpow(auxblock2, False)), False)
        hash3 = mine_auxpow_block(create, submit)
        assert_equal(hash3, auxblock2["hash"])
        self.sync_all()
        addr3 = get_coinbase_addr(self.nodes[1], hash3)
        assert addr3 not in (addr1, addr2)
        assert self.nodes[0].getaddressinfo(addr3)["ismine"]

        # The hash of a submission can be written in upper case. The block
        # is accepted, so the next one pays to another address.
        auxblock = create()
        assert auxblock["hash"].upper() != auxblock["hash"]
        assert_equal(submit(auxblock["hash"].upper(), compute_auxpow(auxblock, True)), True)
        assert_equal(self.nodes[0].getbestblockhash(), auxblock["hash"])
        hash5 = mine_auxpow_block(create, submit)
        self.sync_all()
        addr4 = get_coinbase_addr(self.nodes[1], auxblock["hash"])
        addr5 = get_coinbase_addr(self.nodes[1], hash5)
        assert addr4 != addr5
        assert addr4 not in (addr1, addr2, addr3)

        # A hash alone is neither a request for work nor a submission
        assert_raises_rpc_error(-8, "getauxblock takes either no arguments, or the hash and the auxpow", self.nodes[0].getauxblock, hash3)

        # A wallet without private keys cannot be paid
        self.nodes[0].createwallet(wallet_name="watchonly", disable_private_keys=True)
        watchonly = self.nodes[0].get_wallet_rpc("watchonly")
        assert_raises_rpc_error(-4, "Private keys are disabled for this wallet", watchonly.getauxblock)
        watchonly.unloadwallet()

    def test_create_submit_auxblock(self):
        self.log.info("createauxblock and submitauxblock")
        # Check for errors with wrong parameters.
        assert_raises_rpc_error(-1, None, self.nodes[0].createauxblock)
        assert_raises_rpc_error(-5, "Invalid coinbase payout address", self.nodes[0].createauxblock, "this_an_invalid_address")

        # Fix a coinbase address and construct methods for it.
        addr1 = self.nodes[0].get_deterministic_priv_key().address

        def create():
            return self.nodes[0].createauxblock(addr1)
        submit = self.nodes[0].submitauxblock

        # Run common tests.
        self.test_common(create, submit)

        # Ensure that the payout address is the one which we specify
        hash1 = mine_auxpow_block(create, submit)
        hash2 = mine_auxpow_block(create, submit)
        self.sync_all()
        actual1 = get_coinbase_addr(self.nodes[1], hash1)
        actual2 = get_coinbase_addr(self.nodes[1], hash2)
        assert_equal(actual1, addr1)
        assert_equal(actual2, addr1)

        # Ensure that different payout addresses will generate different auxblocks
        addr2 = self.nodes[1].get_deterministic_priv_key().address
        auxblock1 = self.nodes[0].createauxblock(addr1)
        auxblock2 = self.nodes[0].createauxblock(addr2)
        assert auxblock1["hash"] != auxblock2["hash"]

        # Both stay available for submission, in any order
        assert_equal(self.nodes[0].createauxblock(addr1), auxblock1)
        assert_equal(submit(auxblock2["hash"], compute_auxpow(auxblock2, True)), True)
        assert_equal(self.nodes[0].getbestblockhash(), auxblock2["hash"])
        # The other one is kept until work is requested for the new tip. It
        # is a valid block at the same height, so it is stored and the tip stays.
        assert_equal(submit(auxblock1["hash"], compute_auxpow(auxblock1, True)), True)
        assert_equal(self.nodes[0].getbestblockhash(), auxblock2["hash"])
        fork = [tip for tip in self.nodes[0].getchaintips() if tip["hash"] == auxblock1["hash"]]
        assert_equal(len(fork), 1)
        assert_equal(fork[0]["status"], "valid-headers")
        self.nodes[0].createauxblock(addr1)
        assert_raises_rpc_error(-8, "block hash unknown", submit, auxblock1["hash"], compute_auxpow(auxblock1, True))

    def test_block_per_address_is_refreshed(self):
        self.log.info("createauxblock: the block of each address follows the mempool")
        node = self.nodes[0]
        addr1 = node.get_deterministic_priv_key().address
        addr2 = self.nodes[1].get_deterministic_priv_key().address
        self.generate(node, 1)
        now = node.getblockheader(node.getbestblockhash())["time"] + 10
        node.setmocktime(now)

        first = node.createauxblock(addr1)
        txid = node.sendtoaddress(addr2, 1)
        fee = -node.gettransaction(txid)["fee"]
        assert fee > 0
        # A new transaction alone does not make a new block in the first minute.
        node.setmocktime(now + 60)
        assert_equal(node.createauxblock(addr1), first)

        # After that, another address gets a block with the transaction ...
        node.setmocktime(now + 61)
        other = node.createauxblock(addr2)
        assert_equal(other["coinbasevalue"], first["coinbasevalue"] + int(fee * COIN))
        # ... and so does the first address. That the other address has a
        # block as new as the mempool says nothing about this one.
        second = node.createauxblock(addr1)
        assert second["hash"] != first["hash"]
        assert_equal(second["coinbasevalue"], other["coinbasevalue"])

        # Without a change in the mempool the blocks stay, however long it takes.
        node.setmocktime(now + 1000)
        assert_equal(node.createauxblock(addr1), second)
        assert_equal(node.createauxblock(addr2), other)

        # The minute of an address starts with its own block. After another
        # transaction, the address whose block is old enough gets a new one,
        # and the address that got its block 40 seconds ago does not.
        addr3 = self.nodes[1].getnewaddress()
        node.setmocktime(now + 1030)
        third = node.createauxblock(addr3)
        assert_equal(third["coinbasevalue"], second["coinbasevalue"])
        txid2 = node.sendtoaddress(addr2, 1)
        fee2 = -node.gettransaction(txid2)["fee"]
        node.setmocktime(now + 1070)
        refreshed = node.createauxblock(addr1)
        assert_equal(refreshed["coinbasevalue"], second["coinbasevalue"] + int(fee2 * COIN))
        assert_equal(node.createauxblock(addr3), third)
        node.setmocktime(now + 1091)
        assert_equal(node.createauxblock(addr3)["coinbasevalue"], refreshed["coinbasevalue"])

        # Every block handed out for this tip can still be submitted.
        assert_equal(node.submitauxblock(first["hash"], compute_auxpow(first, True)), True)
        assert_equal(node.getbestblockhash(), first["hash"])
        node.setmocktime(0)
        self.sync_all()


if __name__ == '__main__':
    AuxpowMiningTest(__file__).main()
