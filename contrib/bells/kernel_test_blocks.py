#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit.
"""Write src/test/kernel/block_data.h: the regtest chain that the tests of the
kernel library validate.

The chain has 206 blocks after the genesis block. Some of them are merge-mined
(their header is followed by an auxpow), and the last three hold a transaction
each: the first spends a coinbase, the next two spend the output of the one
before. The last block is merge-mined and holds a transaction.

The blocks depend on the time of the run and on the nonces found, so every run
writes another chain. The file states what the tests need to know of it.

Usage, from the top of the source tree, with a build that has bellsd:

    contrib/bells/kernel_test_blocks.py --configfile=build/test/config.ini \\
        --output=src/test/kernel/block_data.h
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "test", "functional"))

from test_framework.messages import (  # noqa: E402
    CBlock,
    create_auxpow,
    from_hex,
)
from test_framework.test_framework import BitcoinTestFramework  # noqa: E402
from test_framework.util import assert_equal  # noqa: E402
from test_framework.wallet import MiniWallet  # noqa: E402

BLOCKS = 206
# Heights of the merge-mined blocks. The first block, a run of blocks, single
# blocks between ordinary ones, and the last block.
AUXPOW_HEIGHTS = [1, 5, 50, 101, 102, 103, 104, 105, 150, 203, 206]
# Heights of the blocks that hold a transaction besides the coinbase.
TX_HEIGHTS = [204, 205, 206]


class KernelTestBlocks(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--output", dest="output", required=True, help="The header file to write")

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def mine(self, node, height):
        if height in AUXPOW_HEIGHTS:
            work = node.createauxblock(self.wallet.get_address())
            target = int.from_bytes(bytes.fromhex(work["_target"]), "little")
            assert_equal(node.submitauxblock(work["hash"], create_auxpow(work["hash"], target).serialize().hex()), True)
        else:
            self.generate(self.wallet, 1)
        assert_equal(node.getblockcount(), height)

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        spent = None
        coin = None
        for height in range(1, BLOCKS + 1):
            if height in TX_HEIGHTS:
                if coin is None:
                    # The coinbase of the second block: mature, and of an ordinary block
                    block = node.getblock(node.getblockhash(2), 2)
                    coinbase = block["tx"][0]
                    coin = {"txid": coinbase["txid"], "vout": 0, "value": coinbase["vout"][0]["value"], "height": 2, "coinbase": True, "confirmations": height - 2}
                spent = (height, coin)
                coin = dict(self.wallet.send_self_transfer(from_node=node, utxo_to_spend=coin)["new_utxo"])
                coin["confirmed_at"] = height
            self.mine(node, height)

        blocks = []
        auxpow_heights = []
        for height in range(1, BLOCKS + 1):
            raw = node.getblock(node.getblockhash(height), 0)
            block = from_hex(CBlock(), raw)
            assert_equal(block.serialize().hex(), raw)
            if block.auxpow is not None:
                auxpow_heights.append(height)
            assert_equal(len(block.vtx), 2 if height in TX_HEIGHTS else 1)
            blocks.append(raw)
        assert_equal(auxpow_heights, AUXPOW_HEIGHTS)

        # The coin that the transaction of the last block spends
        last_height, last_coin = spent
        assert_equal(last_height, BLOCKS)
        amount = int(last_coin["value"] * 100_000_000)

        lines = [
            "// Copyright (c) The Bitcoin Core developers",
            "// Copyright (c) 2026 The Bells Core developers",
            "// Distributed under the MIT software license, see the accompanying",
            "// file COPYING or https://opensource.org/license/mit.",
            "",
            "#ifndef BITCOIN_TEST_KERNEL_BLOCK_DATA_H",
            "#define BITCOIN_TEST_KERNEL_BLOCK_DATA_H",
            "#include <array>",
            "#include <cstddef>",
            "#include <cstdint>",
            "#include <string_view>",
            "",
            "// This file is written by contrib/bells/kernel_test_blocks.py.",
            "",
            "//! Heights of the merge-mined blocks of REGTEST_BLOCK_DATA. The block at index i has the height i + 1.",
            f"inline constexpr std::array<int, {len(auxpow_heights)}> REGTEST_AUXPOW_HEIGHTS{{{', '.join(str(h) for h in auxpow_heights)}}};",
            "//! The height at which the coin that the transaction of the last block spends was confirmed, and its amount.",
            f"inline constexpr uint32_t REGTEST_LAST_SPENT_COIN_HEIGHT{{{last_coin['confirmed_at']}}};",
            f"inline constexpr int64_t REGTEST_LAST_SPENT_COIN_AMOUNT{{{amount}}};",
            "",
            f"inline constexpr std::array<std::string_view, {len(blocks)}> REGTEST_BLOCK_DATA {{",
        ]
        lines += [f'"{raw}",' for raw in blocks]
        lines += ["};", "#endif // BITCOIN_TEST_KERNEL_BLOCK_DATA_H", ""]
        with open(self.options.output, "w", encoding="utf8") as f:
            f.write("\n".join(lines))
        self.log.info(f"Wrote {len(blocks)} blocks, {len(auxpow_heights)} of them merge-mined, to {self.options.output}")


if __name__ == "__main__":
    KernelTestBlocks(__file__).main()
