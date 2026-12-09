#!/usr/bin/env python3
# Copyright (c) 2019 Daniel Kraft
# Copyright (c) 2026 The Bells developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test a valid block that arrives with an invalid auxpow.

The block must not be accepted, but its hash must not be marked as invalid
either: the hash does not cover the auxpow. The same block with a valid
auxpow must be accepted afterwards.
"""

import copy

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.messages import (
    CBlockHeader,
    CTxInWitness,
    CTxOut,
    HeaderAndShortIDs,
    MAGIC_BYTES,
    MAX_BLOCK_WEIGHT,
    WITNESS_SCALE_FACTOR,
    create_auxpow,
    msg_cmpctblock,
    msg_sendcmpct,
    uint256_from_compact,
)
from test_framework.p2p import P2PDataStore
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class AuxpowInvalidPoWTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-whitelist=127.0.0.1"]]

    def run_test(self):
        node = self.nodes[0]
        node.add_p2p_connection(P2PDataStore())

        self.log.info("Sending block with invalid auxpow over P2P...")
        tip = node.getbestblockhash()
        blk, blk_hash = self.create_block()
        blk = self.add_auxpow(blk, blk_hash, False)
        node.p2ps[0].send_blocks_and_test([blk], node, force_send=True, success=False, reject_reason="high-hash")
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("Sending the same block with valid auxpow...")
        blk = self.add_auxpow(blk, blk_hash, True)
        node.p2ps[0].send_blocks_and_test([blk], node, success=True)
        assert_equal(node.getbestblockhash(), blk_hash)

        self.log.info("Submitting block with invalid auxpow...")
        tip = node.getbestblockhash()
        blk, blk_hash = self.create_block()
        blk = self.add_auxpow(blk, blk_hash, False)
        assert_equal(node.submitblock(blk.serialize().hex()), "high-hash")
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("Submitting block with valid auxpow...")
        blk = self.add_auxpow(blk, blk_hash, True)
        assert_equal(node.submitblock(blk.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), blk_hash)

        self.log.info("Submitting a valid auxpow block with standard parent witness...")
        blk, blk_hash = self.create_block()
        blk = self.add_auxpow(blk, blk_hash, True)
        witnessed = self.add_parent_witness(blk, 32)
        assert_equal(node.submitblock(witnessed.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), blk_hash)

        self.log.info("Sending an overweight mutation over P2P...")
        tip = node.getbestblockhash()
        blk, blk_hash = self.create_block()
        blk = self.add_auxpow(blk, blk_hash, True)
        mutated = self.add_parent_witness(blk, 3_999_000)
        node.p2ps[0].send_blocks_and_test([mutated], node, force_send=True, success=False, reject_reason="bad-blk-weight")
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("Sending the compact form after the P2P mutation...")
        node.p2ps[0].send_blocks_and_test([blk], node, success=True)
        assert_equal(node.getbestblockhash(), blk_hash)

        self.log.info("Submitting an overweight mutation of a valid auxpow block...")
        tip = node.getbestblockhash()
        blk, blk_hash = self.create_block()
        blk = self.add_auxpow(blk, blk_hash, True)
        mutated = self.add_parent_witness(blk, 3_999_000)
        assert_equal(node.submitblock(mutated.serialize().hex()), "bad-blk-weight")
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("Restarting before submitting the compact form...")
        self.restart_node(0)
        node = self.nodes[0]
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("Submitting the compact form after the mutation and restart...")
        assert_equal(node.submitblock(blk.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), blk_hash)

        # The remaining cases need no witness in the auxpow. A second auxpow
        # for the same block is then a second proof of work of the other chain,
        # which a miner of that chain can have.
        self.test_overweight_without_parent_witness(via_p2p=False)
        self.test_overweight_without_parent_witness(via_p2p=True)
        self.test_import_of_block_with_oversized_auxpow()
        self.test_import_of_block_with_invalid_auxpow()
        self.test_overweight_block_without_auxpow()
        self.test_compact_block_with_invalid_auxpow()

    def test_overweight_without_parent_witness(self, *, via_p2p):
        self.log.info(f"An overweight block whose auxpow has no witness ({'P2P' if via_p2p else 'submitblock'})...")
        node = self.nodes[0]
        if via_p2p and not node.p2ps:
            node.add_p2p_connection(P2PDataStore())
        tip = node.getbestblockhash()
        blk, blk_hash = self.create_block(witness_commitment=True)
        heavy = self.with_auxpow_of_stripped_size(blk, blk_hash, MAX_BLOCK_WEIGHT // WITNESS_SCALE_FACTOR)
        # Inside the size limit, over the weight limit: only the weight check refuses it.
        stripped_size = len(heavy.serialize(with_witness=False))
        assert_equal(stripped_size * WITNESS_SCALE_FACTOR, MAX_BLOCK_WEIGHT)
        assert heavy.get_weight() > MAX_BLOCK_WEIGHT
        assert_equal(heavy.auxpow.coinbase_tx.wit.vtxinwit, [])
        assert_equal(heavy.hash_hex, blk_hash)
        if via_p2p:
            node.p2ps[0].send_blocks_and_test([heavy], node, force_send=True, success=False, reject_reason="bad-blk-weight")
        else:
            assert_equal(node.submitblock(heavy.serialize().hex()), "bad-blk-weight")
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(self.tip_status(blk_hash), "headers-only")

        self.restart_node(0)
        node = self.nodes[0]
        assert_equal(self.tip_status(blk_hash), "headers-only")

        self.log.info("The same block with a small auxpow is accepted")
        blk = self.add_auxpow(blk, blk_hash, True)
        assert_equal(node.submitblock(blk.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), blk_hash)

    def test_import_of_block_with_oversized_auxpow(self):
        self.log.info("Importing a block file in which the auxpow makes a block too long...")
        node = self.nodes[0]
        tip = node.getbestblockhash()
        blk, blk_hash = self.create_block()
        long_block = self.with_auxpow_of_stripped_size(blk, blk_hash, MAX_BLOCK_WEIGHT // WITNESS_SCALE_FACTOR + 1)
        assert long_block.has_valid_pow()
        self.import_block_file(long_block, expected_log="bad-blk-length")
        node = self.nodes[0]
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(self.tip_status(blk_hash), "headers-only")

        self.log.info("The same block with a small auxpow is accepted")
        blk = self.add_auxpow(blk, blk_hash, True)
        assert_equal(node.submitblock(blk.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), blk_hash)

    def test_import_of_block_with_invalid_auxpow(self):
        self.log.info("Importing a block file with an invalid auxpow for a header the node knows...")
        node = self.nodes[0]
        tip = node.getbestblockhash()
        blk, blk_hash = self.create_block()
        blk = self.add_auxpow(blk, blk_hash, True)
        node.submitheader(CBlockHeader(blk).serialize().hex())
        assert_equal(self.tip_status(blk_hash), "headers-only")
        bad = copy.deepcopy(blk)
        bad = self.add_auxpow(bad, blk_hash, False)
        assert_equal(bad.hash_hex, blk_hash)
        self.import_block_file(bad, expected_log="high-hash")
        node = self.nodes[0]
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(self.tip_status(blk_hash), "headers-only")

        self.log.info("The block with its valid auxpow is accepted")
        assert_equal(node.submitblock(blk.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), blk_hash)

    def test_overweight_block_without_auxpow(self):
        self.log.info("An overweight block without auxpow is marked invalid, as before...")
        node = self.nodes[0]
        tip = node.getbestblockhash()
        best_block = node.getblock(tip)
        block = create_block(int(tip, 16), create_coinbase(best_block["height"] + 1), ntime=best_block["time"] + 1)
        assert not block.is_auxpow()
        # Pad the coinbase so that the block is exactly at the size limit; its
        # witness then puts it over the weight limit.
        probe = 70_000
        block.vtx[0].vout.append(CTxOut(0, bytes(probe)))
        add_witness_commitment(block)
        padding = probe + MAX_BLOCK_WEIGHT // WITNESS_SCALE_FACTOR - len(block.serialize(with_witness=False))
        block.vtx[0].vout[-2] = CTxOut(0, bytes(padding))
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        assert_equal(len(block.serialize(with_witness=False)) * WITNESS_SCALE_FACTOR, MAX_BLOCK_WEIGHT)
        assert block.get_weight() > MAX_BLOCK_WEIGHT
        assert_equal(node.submitblock(block.serialize().hex()), "bad-blk-weight")
        assert_equal(node.getbestblockhash(), tip)
        # Its hash covers everything that was checked: no other block has it.
        assert_equal(self.tip_status(block.hash_hex), "invalid")
        assert_equal(node.submitblock(block.serialize().hex()), "duplicate-invalid")

    def test_compact_block_with_invalid_auxpow(self):
        self.log.info("A compact block whose header has an invalid auxpow counts against the sender...")
        node = self.nodes[0]
        peer = node.add_p2p_connection(P2PDataStore())
        peer.send_and_ping(msg_sendcmpct(announce=True, version=2))
        tip = node.getbestblockhash()
        blk, blk_hash = self.create_block()
        blk = self.add_auxpow(blk, blk_hash, False)
        compact = HeaderAndShortIDs()
        compact.initialize_from_block(blk, prefill_list=[0])
        assert compact.header.auxpow is not None
        with node.assert_debug_log(["Misbehaving", "invalid header via cmpctblock"]):
            peer.send_and_ping(msg_cmpctblock(compact.to_p2p()))
        assert_equal(node.getbestblockhash(), tip)
        assert blk_hash not in [t["hash"] for t in node.getchaintips()]

        self.log.info("The same block with a valid auxpow is accepted")
        blk = self.add_auxpow(blk, blk_hash, True)
        assert_equal(node.submitblock(blk.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), blk_hash)

    def tip_status(self, block_hash):
        """The status of the block in getchaintips; it must be the tip of a branch."""
        (status,) = [t["status"] for t in self.nodes[0].getchaintips() if t["hash"] == block_hash]
        return status

    def with_auxpow_of_stripped_size(self, block, blk_hash, stripped_size):
        """A copy of the block with a valid auxpow without witness, padded so that
        the block without witnesses has exactly this size."""
        sized = copy.deepcopy(block)
        target = uint256_from_compact(block.nBits)
        # The length prefix of the padding has its final width of five bytes
        # from 65536 bytes on, so the size grows by one per byte from there.
        probe = 70_000
        sized.auxpow = create_auxpow(blk_hash, target, coinbase_padding=probe)
        padding = probe + stripped_size - len(sized.serialize(with_witness=False))
        assert padding >= 65536
        sized.auxpow = create_auxpow(blk_hash, target, coinbase_padding=padding)
        assert_equal(len(sized.serialize(with_witness=False)), stripped_size)
        assert_equal(sized.hash_hex, blk_hash)
        assert sized.has_valid_pow()
        return sized

    def import_block_file(self, block, *, expected_log):
        """Restart the node with a file that holds the block, in the layout of a blk*.dat file."""
        path = self.nodes[0].datadir_path / "import.dat"
        data = block.serialize()
        path.write_bytes(MAGIC_BYTES["regtest"] + len(data).to_bytes(4, "little") + data)
        self.stop_node(0)
        with self.nodes[0].assert_debug_log([expected_log], timeout=30):
            self.start_node(0, extra_args=self.extra_args[0] + [f"-loadblock={path}"])
            self.wait_until(lambda: self.nodes[0].getblockchaininfo()["initialblockdownload"] in (True, False))
        path.unlink()
        self.restart_node(0)

    def create_block(self, *, witness_commitment=False):
        """A new block that is valid for the current tip. Its version says
        that it is merge-mined, but the auxpow is not yet filled in."""
        best_hash = self.nodes[0].getbestblockhash()
        best_block = self.nodes[0].getblock(best_hash)
        block = create_block(int(best_hash, 16), create_coinbase(best_block["height"] + 1), ntime=best_block["time"] + 1, use_auxpow=True)
        if witness_commitment:
            # Gives the block witness data of its own, so that it can be
            # over the weight limit while it is inside the size limit.
            add_witness_commitment(block)
        assert block.is_auxpow()
        return block, block.hash_hex

    def add_auxpow(self, block, blk_hash, ok):
        """Fill in the auxpow of the block, valid (ok) or with insufficient work."""
        block.auxpow = create_auxpow(blk_hash, uint256_from_compact(block.nBits), valid=ok)
        assert_equal(block.has_valid_pow(), ok)
        return block

    def add_parent_witness(self, block, size):
        """Add a witness that nothing commits to to the coinbase of the block of the other chain."""
        witnessed = copy.deepcopy(block)
        witnessed.auxpow.coinbase_tx.wit.vtxinwit = [CTxInWitness()]
        witnessed.auxpow.coinbase_tx.wit.vtxinwit[0].scriptWitness.stack = [b'\x00' * size]
        assert_equal(witnessed.hash_hex, block.hash_hex)
        assert_equal(witnessed.auxpow.coinbase_tx.txid_hex, block.auxpow.coinbase_tx.txid_hex)
        assert len(witnessed.serialize()) > len(block.serialize()) + size
        return witnessed


if __name__ == '__main__':
    AuxpowInvalidPoWTest(__file__).main()
