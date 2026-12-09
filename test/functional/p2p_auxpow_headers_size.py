#!/usr/bin/env python3
# Copyright (c) 2026 The Bells developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Headers messages when headers are large.

A header goes over the network with its auxpow, and an auxpow can be almost as
large as a block. 2000 headers then do not fit into one message. A node stops
filling a headers message when it has reached HEADERS_SIZE_THRESHOLD, and a
node that gets such a message asks for more, as it does after 2000 headers.

- what a node sends: the messages, their sizes and where they are cut
- what a node does with a message that was cut by size, and with one that was not
- a new node downloads a chain with large headers
- the same when the new node first checks the work of the chain (-minimumchainwork).
  It then gets the headers twice and keeps those of the second time in a buffer,
  without their auxpow. An auxpow that is refused the second time is refused.

With --bells3-bindir (or BELLS3_BINDIR) the test also shows Bells 3.x on the
first part of the chain: whether a 3.x node gets the headers from another 3.x
node (3.1 does not: the message is larger than it accepts), and that it gets
them from this build, one message for each new block.
"""

import copy
import os

from test_framework.messages import (
    HEADERS_SIZE_THRESHOLD,
    MAX_HEADERS_RESULTS,
    MAX_PROTOCOL_MESSAGE_LENGTH,
    CAuxPow,
    CBlock,
    CBlockHeader,
    CBlockLocator,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    MERGED_MINING_HEADER,
    SEQUENCE_FINAL,
    create_auxpow,
    from_hex,
    msg_getheaders,
    msg_headers,
    uint256_from_compact,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    Binaries,
    assert_equal,
    assert_greater_than,
    assert_greater_than_or_equal,
    p2p_port,
)

BELLS3_BASE_VERSION = 280000

# Sizes of the parent coinbase of the blocks the test mines, in order.
# (bytes in an output script, bytes in the witness)
SMALL = (0, 0)
LARGE = (800_000, 0)
# About the largest header there can be: the witness counts once in the block weight
HUGE = (0, 3_900_000)
# Every headers message for this part is smaller than the 4 MiB that Bells 3.1 accepts
CHAIN_A = [SMALL] * 10 + [LARGE] * 10 + [SMALL] * 3 + [HUGE] + [SMALL] * 5
# With this part there is a message that ends with the largest header
CHAIN_B = [LARGE] * 5 + [HUGE] + [SMALL] * 5
# Bells 3.1 accepts messages up to this size, Bells 3.0 up to 100 MiB
BELLS31_MAX_MESSAGE = 4 * 1024 * 1024


def large_auxpow(block_hash_hex, target, script_size, witness_size):
    commitment = MERGED_MINING_HEADER + bytes.fromhex(block_hash_hex) + (1).to_bytes(4, "little") + (0).to_bytes(4, "little")
    coinbase = CTransaction()
    coinbase.vin = [CTxIn(COutPoint(0, 0xffffffff), bytes([len(commitment)]) + commitment, SEQUENCE_FINAL)]
    coinbase.vout = [CTxOut(0, bytes(script_size))]
    if witness_size:
        coinbase.wit.vtxinwit = [CTxInWitness()]
        coinbase.wit.vtxinwit[0].scriptWitness.stack = [bytes(witness_size)]
    auxpow = CAuxPow()
    auxpow.coinbase_tx = coinbase
    parent = auxpow.parent_block
    parent.nVersion = 1
    parent.hashMerkleRoot = coinbase.txid_int
    while parent.pow_hash_int > target:
        parent.nNonce += 1
    return auxpow


def headers_message_size(headers):
    return len(msg_headers(headers).serialize())


class HeadersPeer(P2PInterface):
    """Answers each getheaders with the next prepared list of headers."""

    def __init__(self, batches):
        super().__init__()
        self.batches = list(batches)
        self.requests = []

    def on_getheaders(self, message):
        self.requests.append(message.locator.vHave[0])
        if self.batches:
            self.send_without_ping(msg_headers(self.batches.pop(0)))


class AuxpowHeadersSizeTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--bells3-bindir", dest="bells3_bindir", default=os.getenv("BELLS3_BINDIR"),
                            help="Directory with bellsd and bells-cli of Bells 3.x (default: $BELLS3_BINDIR)")

    def set_test_params(self):
        self.num_nodes = 4
        self.setup_clean_chain = True
        self.rpc_timeout = 240

    def setup_chain(self):
        # Three more nodes, of Bells 3.x, if there are binaries for them
        self.with_bells3 = bool(self.options.bells3_bindir)
        self.num_new = self.num_nodes
        if self.with_bells3:
            self.num_nodes += 3
        super().setup_chain()

    def setup_nodes(self):
        versions = [None] * self.num_new + [BELLS3_BASE_VERSION] * (self.num_nodes - self.num_new)
        self.extra_init = [{} for _ in range(self.num_new)]
        self.extra_init += [{"binaries": Binaries(self.binary_paths, self.options.bells3_bindir)} for _ in range(self.num_nodes - self.num_new)]
        self.add_nodes(self.num_nodes, [["-debug=net"]] * self.num_nodes, versions=versions)
        self.start_nodes()

    def setup_network(self):
        # Nodes are connected when the test needs it
        self.setup_nodes()

    def mine(self, node, script_size, witness_size):
        work = node.createauxblock(self.address)
        target = int.from_bytes(bytes.fromhex(work["_target"]), "little")
        auxpow = large_auxpow(work["hash"], target, script_size, witness_size)
        assert_equal(node.submitauxblock(work["hash"], auxpow.serialize().hex()), True)
        assert_equal(node.getbestblockhash(), work["hash"])
        return work["hash"]

    def headers(self, hashes):
        return [CBlockHeader(from_hex(CBlock(), self.nodes[0].getblock(h, 0))) for h in hashes]

    def expected_messages(self, headers):
        """Cut the list as the rule says: a message ends with the header that
        takes it to the threshold, or with the 2000th."""
        messages, current, size = [], [], 0
        for header in headers:
            current.append(header)
            size += len(CBlock(header).serialize())
            if size >= HEADERS_SIZE_THRESHOLD or len(current) == MAX_HEADERS_RESULTS:
                messages.append(current)
                current, size = [], 0
        if current:
            messages.append(current)
        return messages

    def run_test(self):
        source = self.nodes[0]
        self.address = source.get_deterministic_priv_key().address

        self.log.info("Mine a chain with large headers")
        hashes = [self.mine(source, *sizes) for sizes in CHAIN_A]
        if self.with_bells3:
            self.bells3(hashes)
        hashes = [source.getblockhash(height) for height in range(1, source.getblockcount() + 1)]
        hashes += [self.mine(source, *sizes) for sizes in CHAIN_B]
        headers = self.headers(hashes)
        sizes = [len(CBlock(h).serialize()) for h in headers]
        self.log.info(f"  {len(headers)} headers, {sum(sizes)} bytes, largest {max(sizes)}")
        assert_greater_than(sum(sizes), 3 * HEADERS_SIZE_THRESHOLD)
        messages = self.expected_messages(headers)
        # The test is about these cases
        assert_greater_than(len(messages), 2)
        assert all(len(m) < MAX_HEADERS_RESULTS for m in messages)
        assert all(sum(len(CBlock(h).serialize()) for h in m) >= HEADERS_SIZE_THRESHOLD for m in messages[:-1])
        assert_greater_than(HEADERS_SIZE_THRESHOLD, sum(len(CBlock(h).serialize()) for h in messages[-1]))
        largest = max(headers_message_size(m) for m in messages)
        self.log.info(f"  expected messages: {[len(m) for m in messages]} headers, {[headers_message_size(m) for m in messages]} bytes")
        # One of them is larger than a block can be, and close to the largest that is possible
        assert_greater_than(largest, 7_000_000)
        assert_greater_than_or_equal(MAX_PROTOCOL_MESSAGE_LENGTH, largest)

        self.log.info("What the node sends")
        peer = source.add_p2p_connection(P2PInterface())
        last = int(source.getblockhash(0), 16)
        for expected in messages:
            request = msg_getheaders()
            request.locator = CBlockLocator()
            request.locator.vHave = [last]
            peer.last_message.pop("headers", None)
            peer.send_and_ping(request)
            got = peer.last_message["headers"].headers
            assert_equal([h.hash_hex for h in got], [h.hash_hex for h in expected])
            assert_equal(msg_headers(got).serialize(), msg_headers(expected).serialize())
            last = got[-1].hash_int
        # Nothing after the last one
        request = msg_getheaders()
        request.locator.vHave = [last]
        peer.last_message.pop("headers", None)
        peer.send_and_ping(request)
        assert_equal(peer.last_message["headers"].headers, [])
        source.disconnect_p2ps()

        self.log.info("What a node does with the messages it gets")
        receiver = self.nodes[1]
        peer = receiver.add_p2p_connection(HeadersPeer(messages))
        peer.wait_until(lambda: len(peer.requests) == len(messages))
        peer.sync_with_ping()
        # The first request starts at the genesis block, each later one at the
        # last header of the message before. After the message that is below
        # the threshold there is no request.
        assert_equal(peer.requests, [int(receiver.getblockhash(0), 16)] + [m[-1].hash_int for m in messages[:-1]])
        assert_equal(receiver.getblockchaininfo()["headers"], len(headers))
        self.wait_until(lambda: "getdata" in peer.last_message)
        peer.sync_with_ping()
        assert_equal(len(peer.requests), len(messages))
        receiver.disconnect_p2ps()

        self.log.info("A message with fewer bytes and fewer headers than the limits is the last one")
        receiver = self.nodes[2]
        # Cut where the rule would not: two headers below the threshold
        first = messages[0][:-1]
        assert_greater_than(HEADERS_SIZE_THRESHOLD, sum(len(CBlock(h).serialize()) for h in first))
        peer = receiver.add_p2p_connection(HeadersPeer([first, messages[0][-1:]]))
        peer.wait_until(lambda: len(peer.requests) == 1)
        self.wait_until(lambda: receiver.getblockchaininfo()["headers"] == len(first))
        peer.sync_with_ping()
        assert_equal(len(peer.requests), 1)
        receiver.disconnect_p2ps()

        self.log.info("A new node downloads the chain")
        self.connect_nodes(1, 0)
        self.sync_blocks([source, self.nodes[1]])
        self.connect_nodes(2, 0)
        self.sync_blocks([source, self.nodes[2]])

        self.log.info("A new node that first checks the work of the chain downloads it")
        tip = source.getblockheader(source.getbestblockhash())
        self.restart_node(3, extra_args=["-debug=net", "-minimumchainwork=0x" + tip["chainwork"]])
        checker = self.nodes[3]

        self.log.info("  a peer whose headers have a refused auxpow the second time")
        # The header is the same, and its auxpow was valid the first time.
        changed = copy.deepcopy(messages[0])
        changed[-1].auxpow = create_auxpow(changed[-1].hash_hex, uint256_from_compact(changed[-1].nBits), valid=False)
        assert_equal(changed[-1].hash_hex, messages[0][-1].hash_hex)
        peer = checker.add_p2p_connection(HeadersPeer(messages + [changed]))
        with checker.assert_debug_log(["Initial headers sync transition with peer", "header with invalid proof of work"], timeout=120):
            peer.wait_for_disconnect(timeout=120)
        # First the genesis block, then the header after each message, then the genesis block again
        assert_equal(peer.requests, [int(source.getblockhash(0), 16)] + [m[-1].hash_int for m in messages[:-1]] + [int(source.getblockhash(0), 16)])
        assert_equal(peer.batches, [])
        assert_equal(checker.getblockchaininfo()["headers"], 0)

        self.log.info("  a node with the valid chain")
        with checker.assert_debug_log(["Initial headers sync started with peer", "Initial headers sync transition with peer"], timeout=120):
            self.connect_nodes(3, 0)
            self.sync_blocks([source, checker], timeout=240)
        assert_equal(checker.getbestblockhash(), tip["hash"])

    def bells3(self, hashes):
        source = self.nodes[0]
        old_source, old_fresh, old_from_new = self.nodes[4], self.nodes[5], self.nodes[6]
        version = old_source.getnetworkinfo()["version"]
        assert_greater_than(40000, version)
        headers = self.headers(hashes)
        messages = self.expected_messages(headers)
        sizes = [headers_message_size(m) for m in messages]
        self.log.info(f"Bells {version}: {len(headers)} headers, {headers_message_size(headers)} bytes in one message, cut by size {sizes}")
        assert_greater_than(len(messages), 2)
        assert_greater_than(headers_message_size(headers), 2 * BELLS31_MAX_MESSAGE)
        assert_greater_than(BELLS31_MAX_MESSAGE, max(sizes))

        self.log.info(f"Bells {version}: the blocks are valid there too")
        for block_hash in hashes:
            # Bells 3.0 answers "inconclusive" for a block it takes
            old_source.submitblock(source.getblock(block_hash, 0))
            assert_equal(old_source.getbestblockhash(), block_hash)
        assert_equal(old_source.getbestblockhash(), source.getbestblockhash())

        # The answer to the first request of a new node has all headers
        if version >= 30100:
            self.log.info(f"Bells {version}: a new node cannot get the headers from another node of that version")
            with old_fresh.assert_debug_log(["Header error: Size too large (headers,"], timeout=60):
                old_fresh.addnode(f"127.0.0.1:{p2p_port(4)}", "onetry")
            assert_equal(old_fresh.getblockchaininfo()["headers"], 0)
        else:
            self.log.info(f"Bells {version}: a new node gets the headers from another node of that version in one message")
            self.connect_nodes(5, 4)
            self.sync_blocks([old_source, old_fresh], timeout=120)

        self.log.info(f"Bells {version}: it gets them from this build, one message for each new block")
        self.connect_nodes(6, 0)
        height = len(messages[0])
        self.wait_until(lambda: old_from_new.getblockcount() == height, timeout=120)
        for message in messages[1:]:
            # It took the message for all there is. A new block makes it ask again.
            assert_equal(old_from_new.getblockchaininfo()["headers"], height)
            self.mine(source, *SMALL)
            height += len(message)
            self.wait_until(lambda: old_from_new.getblockchaininfo()["headers"] >= height, timeout=120)
            self.wait_until(lambda: old_from_new.getblockcount() >= height, timeout=120)
        self.sync_blocks([source, old_from_new], timeout=120)
        self.disconnect_nodes(6, 0)


if __name__ == '__main__':
    AuxpowHeadersSizeTest(__file__).main()
