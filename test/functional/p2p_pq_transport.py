#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The post-quantum key exchange inside the v2 transport (-pqtransport).

Two nodes that both have it derive the keys of their connection from ML-KEM-512 as well. With
every other peer the connection is the one it would be without the option: v2 with a node that
has it off or with a peer that knows only v2, v1 with a peer that knows only v1.
"""
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_not_equal
from test_framework.v2_p2p import PQ_VERSION_CONTENTS

UPGRADED_INITIATOR = "v2 keys upgraded with ML-KEM-512 (initiator)"
UPGRADED_RESPONDER = "v2 keys upgraded with ML-KEM-512 (responder)"
UPGRADED = "v2 keys upgraded with ML-KEM-512"


class PQTransportTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 4
        # 0 and 1: the default (v2 with the upgrade). 2: v2 without the upgrade. 3: v1 only.
        self.extra_args = [["-v2transport=1"], ["-v2transport=1", "-pqtransport=1"], ["-v2transport=1", "-pqtransport=0"], ["-v2transport=0"]]

    def setup_network(self):
        self.setup_nodes()

    def peers(self, a, b):
        """The one connection between two nodes, as each side reports it."""
        info_a, info_b = self.nodes[a].getpeerinfo(), self.nodes[b].getpeerinfo()
        assert_equal(len(info_a), 1)
        assert_equal(len(info_b), 1)
        return info_a[0], info_b[0]

    def check_pair(self, a, b, *, transport, pq, blocks, many_packets=False):
        """Connect a to b and check what both report; then use the connection in both directions."""
        expected, unexpected = ([UPGRADED_INITIATOR], []) if pq else ([], [UPGRADED])
        expected_b, unexpected_b = ([UPGRADED_RESPONDER], []) if pq else ([], [UPGRADED])
        with self.nodes[a].assert_debug_log(expected_msgs=expected, unexpected_msgs=unexpected), \
                self.nodes[b].assert_debug_log(expected_msgs=expected_b, unexpected_msgs=unexpected_b):
            self.connect_nodes(a, b)
            info_a, info_b = self.peers(a, b)
            for info in (info_a, info_b):
                assert_equal(info["transport_protocol_type"], transport)
                assert_equal(info["pq_key_exchange"], "ml-kem-512" if pq else "")
            assert_equal(info_a["inbound"], False)
            assert_equal(info_b["inbound"], True)
            if transport == "v2":
                assert_equal(len(info_a["session_id"]), 64)
                assert_equal(info_a["session_id"], info_b["session_id"])
            else:
                assert_equal(info_a["session_id"], "")
            # Blocks one way, then the other: both directions carry application messages.
            self.sync_blocks([self.nodes[a], self.nodes[b]])
            self.generate(self.nodes[a], 3, sync_fun=lambda: self.sync_blocks([self.nodes[a], self.nodes[b]]))
            self.generate(self.nodes[b], 3, sync_fun=lambda: self.sync_blocks([self.nodes[a], self.nodes[b]]))
            if many_packets:
                # More packets in each direction than one key lasts (the cipher takes a new key every 224 packets)
                def pongs():
                    return self.nodes[a].getpeerinfo()[0]["bytesrecv_per_msg"].get("pong", 0)
                for _ in range(240):
                    before = pongs()
                    self.nodes[a].ping()
                    self.wait_until(lambda: pongs() > before)
            self.generate(self.nodes[b], 1, sync_fun=lambda: self.sync_blocks([self.nodes[a], self.nodes[b]]))
            assert_equal(self.nodes[a].getblockcount(), blocks)
            assert_equal(self.nodes[b].getblockcount(), blocks)
        session_id = info_a["session_id"]
        self.disconnect_nodes(a, b)
        return session_id

    def run_test(self):
        self.log.info("Two nodes with the option: the keys come from ML-KEM-512 too")
        first = self.check_pair(0, 1, transport="v2", pq=True, blocks=7, many_packets=True)
        second = self.check_pair(1, 0, transport="v2", pq=True, blocks=14)
        assert_not_equal(first, second)

        self.log.info("A node with the option and a node without it: v2 as before, in both directions")
        self.check_pair(0, 2, transport="v2", pq=False, blocks=21)
        self.check_pair(2, 0, transport="v2", pq=False, blocks=28)

        self.log.info("Two nodes without the option")
        self.restart_node(1, extra_args=["-v2transport=1", "-pqtransport=0"])
        self.check_pair(1, 2, transport="v2", pq=False, blocks=35)
        self.restart_node(1, extra_args=["-v2transport=1"])

        self.log.info("A v1 node: v1 as before")
        self.connect_nodes(0, 1)
        self.sync_blocks(self.nodes[0:2])
        self.disconnect_nodes(0, 1)
        self.check_pair(3, 0, transport="v1", pq=False, blocks=42)
        with self.nodes[0].assert_debug_log(expected_msgs=["retrying with v1 transport protocol for peer"], unexpected_msgs=[UPGRADED]):
            self.connect_nodes(0, 3, peer_advertises_v2=True)
            self.wait_until(lambda: any(p["transport_protocol_type"] == "v1" for p in self.nodes[0].getpeerinfo()))
        assert_equal(self.nodes[0].getpeerinfo()[0]["pq_key_exchange"], "")
        self.disconnect_nodes(0, 3)

        self.log.info("A peer that knows v2 and nothing more: v2 as before, inbound and outbound")
        node = self.nodes[0]
        with node.assert_debug_log(expected_msgs=[], unexpected_msgs=[UPGRADED]):
            peer = node.add_p2p_connection(P2PInterface(), supports_v2_p2p=True)
            peer.sync_with_ping()
            info = node.getpeerinfo()[0]
            assert_equal(info["transport_protocol_type"], "v2")
            assert_equal(info["pq_key_exchange"], "")
            peer.peer_disconnect()
            peer.wait_for_disconnect()
            self.wait_until(lambda: len(node.getpeerinfo()) == 0)

            peer = node.add_outbound_p2p_connection(P2PInterface(), p2p_idx=0, supports_v2_p2p=True, advertise_v2_p2p=True)
            peer.sync_with_ping()
            info = node.getpeerinfo()[0]
            assert_equal(info["transport_protocol_type"], "v2")
            assert_equal(info["pq_key_exchange"], "")
            peer.peer_disconnect()
            peer.wait_for_disconnect()

        self.log.info("A test peer with its own ML-KEM-512 and its own key schedule, as initiator and as responder")
        # Node 0 has the option, node 2 has it off.
        for index, pq in ((0, True), (2, False)):
            node = self.nodes[index]
            for outbound in (False, True):
                peer = P2PInterface()
                peer.supports_pq_transport = True
                expected = [UPGRADED_INITIATOR if outbound else UPGRADED_RESPONDER] if pq else []
                with node.assert_debug_log(expected_msgs=expected, unexpected_msgs=[] if pq else [UPGRADED]):
                    if outbound:
                        node.add_outbound_p2p_connection(peer, p2p_idx=index + 1, supports_v2_p2p=True, advertise_v2_p2p=True)
                    else:
                        node.add_p2p_connection(peer, supports_v2_p2p=True)
                    # Messages in both directions with the keys that the peer computed
                    for _ in range(3):
                        peer.sync_with_ping()
                state = peer.v2_state
                assert_equal(state.initiating, not outbound)
                assert_equal(state.pq_active, pq)
                assert_equal(state.version_contents, PQ_VERSION_CONTENTS if pq else b"")
                info = node.getpeerinfo()[0]
                assert_equal(info["transport_protocol_type"], "v2")
                assert_equal(info["pq_key_exchange"], "ml-kem-512" if pq else "")
                assert_equal(info["session_id"], state.peer["session_id"].hex())
                if pq:
                    assert_not_equal(state.peer["session_id"], state.peer["session_id_before_pq"])
                    assert_equal(len(state.kem_ciphertext), 768)
                    # The key is the first 800 bytes of the initiator's garbage
                    garbage = state.peer_garbage if outbound else state.sent_garbage
                    assert_equal(garbage[:800], state.kem_public_key)
                peer.peer_disconnect()
                peer.wait_for_disconnect()
                self.wait_until(lambda: len(node.getpeerinfo()) == 0)

        node = self.nodes[0]
        self.log.info("The result is in the help of getpeerinfo")
        assert "pq_key_exchange" in node.help("getpeerinfo")


if __name__ == '__main__':
    PQTransportTest(__file__).main()
