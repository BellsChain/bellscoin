#!/usr/bin/env python3
# Copyright (c) 2024-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test support for XORed block data and undo files (`-blocksxor` option)."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import (
    ErrorMatch,
    NULL_BLK_XOR_KEY,
)
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    util_xor,
)
from test_framework.wallet import MiniWallet


class BlocksXORTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [[
            '-blocksxor=1',
            '-fastprune=1',             # use smaller block files
        ]]

    def run_test(self):
        self.log.info("Mine some blocks, to create multiple blk*.dat/rev*.dat files")
        node = self.nodes[0]
        wallet = MiniWallet(node)
        for _ in range(5):
            wallet.send_self_transfer(from_node=node, target_vsize=20000)
            self.generate(wallet, 1)

        block_files = list(node.blocks_path.glob('blk[0-9][0-9][0-9][0-9][0-9].dat'))
        undo_files  = list(node.blocks_path.glob('rev[0-9][0-9][0-9][0-9][0-9].dat'))
        assert_equal(len(block_files), len(undo_files))
        assert_greater_than(len(block_files), 1)  # we want at least one full block file

        self.log.info("Check that restarting with 'blocksxor=0' fails if XOR key is present")
        self.stop_node(0)
        xor_key = node.read_xor_key()
        assert xor_key != NULL_BLK_XOR_KEY
        node.assert_start_raises_init_error(['-blocksxor=0'],
            'The blocksdir XOR-key can not be disabled when a random key was already stored!',
            match=ErrorMatch.PARTIAL_REGEX)
        assert_equal(node.read_xor_key(), xor_key)

        self.log.info("Check that the key is kept over a restart while the files are XORed")
        self.start_node(0)
        node.verifychain(checklevel=2, nblocks=0)
        self.stop_node(0)
        assert_equal(node.read_xor_key(), xor_key)

        self.log.info("Un-XOR block/undo files manually")
        for data_file in sorted(block_files + undo_files):
            self.log.debug(f"Rewriting file {data_file}...")
            with open(data_file, 'rb+') as f:
                xored_data = f.read()
                f.seek(0)
                f.write(util_xor(xored_data, xor_key, offset=0))

        # Bells 3.0 wrote the files without XOR. Next to a key (as when they
        # were copied into a directory that a later version had started in)
        # they cannot be read with it, and the key is replaced by zeros.
        self.log.info("Check that a key next to files that are not XORed is replaced by zeros")
        with node.assert_debug_log(expected_msgs=[f"holds the key '{xor_key.hex()}'. Replacing the key by zeros."]):
            self.start_node(0)
        assert_equal(node.read_xor_key(), NULL_BLK_XOR_KEY)
        assert not (node.blocks_path / "xor.dat.tmp").exists()
        node.verifychain(checklevel=2, nblocks=0)
        wallet.send_self_transfer(from_node=node, target_vsize=20000)
        self.generate(wallet, 1)
        self.log.info("Check that this is done with 'blocksxor=0' as well, and only once")
        self.stop_node(0)
        with open(node.blocks_key_path, 'wb') as f:
            f.write(xor_key)
        with node.assert_debug_log(expected_msgs=["Replacing the key by zeros."]):
            self.start_node(0, extra_args=['-blocksxor=0'])
        node.verifychain(checklevel=2, nblocks=0)
        with node.assert_debug_log(expected_msgs=["Using obfuscation key for blocksdir"], unexpected_msgs=["Replacing the key by zeros."]):
            self.restart_node(0)
        self.stop_node(0)

        self.log.info("Delete XOR key, restart node with '-blocksxor=0', check blk*.dat/rev*.dat file integrity")
        node.blocks_key_path.unlink()
        self.start_node(0, extra_args=['-blocksxor=0'])
        # checklevel=2 -> verify block validity + undo data
        # nblocks=0    -> verify all blocks
        node.verifychain(checklevel=2, nblocks=0)
        self.log.info("Check that blocks XOR key is recreated")
        assert_equal(node.read_xor_key(), NULL_BLK_XOR_KEY)


if __name__ == '__main__':
    BlocksXORTest(__file__).main()
