#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The v2 transport between this build, with -pqtransport, and released Bells 3.x nodes.

A 3.x node knows the v2 transport and nothing of the post-quantum key exchange. A connection
with it has to be the v2 connection it always was, whoever opens it: the ML-KEM public key at
the start of the garbage and the contents of the version packet must not disturb it.

The other tests with 3.x nodes run on the v1 transport (the default of the test framework), so
they say nothing about this.

Options: --bells31-bindir=DIR  directory with the bellsd of Bells 3.1 (or $BELLS31_BINDIR)
         --bells30-bindir=DIR  directory with the bellsd of Bells 3.0.0 (or $BELLS30_BINDIR)
Without both the test is skipped.
"""
import os

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import Binaries, assert_equal, assert_greater_than, p2p_port

# What TestNode needs to know to leave out options that 3.x does not have.
BELLS3_BASE_VERSION = 280000

UPGRADED = "v2 keys upgraded with ML-KEM-512"


class PQTransportBells3Test(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--bells31-bindir", dest="bells31_bindir", default=os.getenv("BELLS31_BINDIR"),
                            help="Directory with the bellsd of Bells 3.1 (default: $BELLS31_BINDIR)")
        parser.add_argument("--bells30-bindir", dest="bells30_bindir", default=os.getenv("BELLS30_BINDIR"),
                            help="Directory with the bellsd of Bells 3.0.0 (default: $BELLS30_BINDIR)")

    def set_test_params(self):
        self.setup_clean_chain = True
        # Node 0: this build with its defaults for the transport, written out. Nodes 1 and 2:
        # Bells 3.1 and 3.0.0 with the v2 transport on (3.0.0 has it off by default). A node whose
        # directory is not given is not started.
        self.num_nodes = 3
        self.extra_args = [["-v2transport=1", "-pqtransport=1"], ["-v2transport=1"], ["-v2transport=1"]]
        self.uses_wallet = None

    def skip_test_if_missing_module(self):
        if not self.options.bells31_bindir and not self.options.bells30_bindir:
            raise SkipTest("no Bells 3.x binaries given (--bells31-bindir, --bells30-bindir or the environment variables)")

    def setup_network(self):
        dirs = [self.options.bells31_bindir, self.options.bells30_bindir]
        self.old_nodes = [1 + i for i, d in enumerate(dirs) if d]
        any_dir = next(d for d in dirs if d)
        self.extra_init = [{}] + [{"binaries": Binaries(self.binary_paths, d or any_dir)} for d in dirs]
        self.add_nodes(self.num_nodes, self.extra_args, versions=[None, BELLS3_BASE_VERSION, BELLS3_BASE_VERSION])
        self.start_node(0)
        for index in self.old_nodes:
            self.start_node(index)

    def connect_v2(self, a, b):
        """Have a open a v2 connection to b. Asked for explicitly: without the argument 3.0.0
        opens v1 connections from addnode, whatever its -v2transport says."""
        node_a, node_b = self.nodes[a], self.nodes[b]
        node_a.addnode(node=f"127.0.0.1:{p2p_port(b)}", command="onetry", v2transport=True)

        def connected(node):
            peers = node.getpeerinfo()
            return len(peers) == 1 and all(peers[0][key].get("verack", 0) > 0 for key in ("bytessent_per_msg", "bytesrecv_per_msg"))
        self.wait_until(lambda: connected(node_a) and connected(node_b))

    def check_pair(self, a, b, *, new):
        """Connect a to b; node `new` is this build, the other one a 3.x node."""
        old = b if new == a else a
        with self.nodes[new].assert_debug_log(expected_msgs=[], unexpected_msgs=[UPGRADED, "retrying with v1 transport protocol"]):
            self.connect_v2(a, b)
            info_new, info_old = self.nodes[new].getpeerinfo(), self.nodes[old].getpeerinfo()
            assert_equal(len(info_new), 1)
            assert_equal(len(info_old), 1)
            assert_equal(info_new[0]["inbound"], new == b)
            assert_equal(info_new[0]["transport_protocol_type"], "v2")
            assert_equal(info_old[0]["transport_protocol_type"], "v2")
            assert_equal(info_new[0]["pq_key_exchange"], "")
            assert "pq_key_exchange" not in info_old[0]
            assert_equal(len(info_new[0]["session_id"]), 64)
            assert_equal(info_new[0]["session_id"], info_old[0]["session_id"])
            # Blocks in both directions
            pair = [self.nodes[a], self.nodes[b]]
            self.sync_blocks(pair)
            self.generate(self.nodes[new], 3, sync_fun=lambda: self.sync_blocks(pair))
            self.generate(self.nodes[old], 3, sync_fun=lambda: self.sync_blocks(pair))
            assert_equal(self.nodes[new].getbestblockhash(), self.nodes[old].getbestblockhash())
        self.disconnect_nodes(a, b)

    def run_test(self):
        new = self.nodes[0]
        assert_greater_than(new.getnetworkinfo()["version"], 39999)
        for index in self.old_nodes:
            old = self.nodes[index]
            version = old.getnetworkinfo()
            assert_greater_than(40000, version["version"])
            self.log.info(f"{version['subversion']}: this build opens the connection (its garbage starts with an ML-KEM key)")
            self.check_pair(0, index, new=0)
            self.log.info(f"{version['subversion']}: the 3.x node opens the connection (our version packet announces the upgrade)")
            self.check_pair(index, 0, new=0)

            self.log.info(f"{version['subversion']}: with the v2 transport off, a v2 attempt of this build ends in a v1 connection")
            self.restart_node(index, extra_args=["-v2transport=0"])
            with new.assert_debug_log(expected_msgs=["retrying with v1 transport protocol for peer"], unexpected_msgs=[UPGRADED]):
                self.connect_nodes(0, index, peer_advertises_v2=True)
                self.wait_until(lambda: any(p["transport_protocol_type"] == "v1" for p in new.getpeerinfo()))
            assert_equal(new.getpeerinfo()[0]["pq_key_exchange"], "")
            self.generate(new, 1, sync_fun=lambda: self.sync_blocks([new, old]))
            self.disconnect_nodes(0, index)


if __name__ == '__main__':
    PQTransportBells3Test(__file__).main()
