# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Exercise linearize-data.py with local files and no running node."""

from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().with_name("linearize-data.py")

# Mainnet and testnet share the genesis block (src/kernel/chainparams.cpp).
GENESIS_HASH = "e5be24df57c43a82d15c2f06bda961296948f8f8eb48501bed1efb929afe0698"
GENESIS_BLOCK = bytes.fromhex(
    "0100000000000000000000000000000000000000000000000000000000000000"
    "00000000696ad20e2dd4365c7459b4a4a5af743d5e92c6da3229e6532cd605f6"
    "533f2a5b1aae7652f0ff0f1ec1ad000001010000000100000000000000000000"
    "00000000000000000000000000000000000000000000ffffffff1004ffff001d"
    "0104084e696e746f6e646fffffffff010058850c020000004341040184710fa6"
    "89ad5023690c80f3a49c8f13f8d45b8c857fbcbc8bc4a8e4d3eb4b10f4d4604f"
    "a08dce601aaf0f470216fe1b51850b4acf21b179c45070ac7b03a9ac00000000"
)


def record(block: bytes, magic: str = "c0c0c0c0") -> bytes:
    return bytes.fromhex(magic) + len(block).to_bytes(4, "little") + block


def block_at(timestamp: int) -> bytes:
    # Synthetic records only exercise storage. Pick dates away from month boundaries.
    return GENESIS_BLOCK[:68] + timestamp.to_bytes(4, "little") + GENESIS_BLOCK[72:]


def block_hash(block: bytes) -> str:
    return sha256(sha256(block[:80]).digest()).digest()[::-1].hex()


GENESIS = record(GENESIS_BLOCK)
LATER = block_at(1387108800)  # December 2013, one month after genesis.
BOTH = (GENESIS_HASH, block_hash(LATER))
MAINNET = f"netmagic=c0c0c0c0\ngenesis={GENESIS_HASH}\n"


class LinearizeTest(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory(prefix="linearize test ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.output = self.root / "bootstrap.dat"
        self.directory = self.root / "output"
        self.directory.mkdir()

    def export(self, *files: bytes, options: str = "", hashes: tuple[str, ...] = (GENESIS_HASH,),
               error: str | None = None) -> subprocess.CompletedProcess[str]:
        for n, data in enumerate(files):
            (self.root / f"blk{n:05d}.dat").write_bytes(data)
        (self.root / "hashlist.txt").write_text("\n".join(hashes) + "\n", encoding="ascii")
        config = "input=.\noutput_file=bootstrap.dat\n" + options
        (self.root / "linearize.cfg").write_text(config, encoding="ascii")
        result = subprocess.run([sys.executable, SCRIPT, "linearize.cfg"], cwd=self.root,
                                capture_output=True, text=True, timeout=10)
        if error is None:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"Done ({len(hashes)} blocks written)", result.stdout)
        else:
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn(error, result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertNotIn("Done (", result.stdout)
        return result

    def test_mainnet_defaults(self) -> None:
        self.export(GENESIS)
        self.assertEqual(self.output.read_bytes(), GENESIS)

    def test_testnet_magic_override(self) -> None:
        testnet = record(GENESIS_BLOCK, "c3c3c3c3")
        self.export(testnet, options="netmagic=c3c3c3c3\n")
        self.assertEqual(self.output.read_bytes(), testnet)

    def test_wrong_magic(self) -> None:
        self.export(record(GENESIS_BLOCK, "c3c3c3c3"), error="Premature end of block data")
        self.assertFalse(self.output.exists())

    def test_wrong_genesis(self) -> None:
        self.export(GENESIS, options=f"genesis={'0' * 64}\n", error="Genesis block not found")
        self.assertFalse(self.output.exists())

    def test_missing_next_file(self) -> None:
        self.export(GENESIS, options=MAINNET, hashes=BOTH, error="Premature end of block data")
        self.assertEqual(self.output.read_bytes(), GENESIS)

    def test_padding_before_next_file(self) -> None:
        # Seven bytes remain, too few for the magic and length of another block.
        self.export(GENESIS + bytes(7), record(LATER), options=MAINNET, hashes=BOTH)
        self.assertEqual(self.output.read_bytes(), GENESIS + record(LATER))

    def test_short_header(self) -> None:
        result = self.export(GENESIS[:87], options=MAINNET, error="blk00000.dat")
        self.assertIn("expected 80 bytes, got 79", result.stderr)
        self.assertFalse(self.output.exists())

    def test_size_smaller_than_header(self) -> None:
        self.export(GENESIS[:4] + (79).to_bytes(4, "little") + GENESIS[8:],
                    options=MAINNET, error="Invalid block size")
        self.assertFalse(self.output.exists())

    def test_short_payload(self) -> None:
        result = self.export(GENESIS + record(LATER)[:-1], options=MAINNET, hashes=BOTH, error="blk00000.dat")
        self.assertIn("expected 144 bytes, got 143", result.stderr)
        self.assertEqual(self.output.read_bytes(), GENESIS)

    def test_short_cached_payload(self) -> None:
        self.export(record(LATER)[:-1], GENESIS, options=MAINNET, hashes=BOTH, error="blk00000.dat")
        self.assertFalse(self.output.exists())

    def test_short_deferred_payload(self) -> None:
        self.export(record(LATER)[:-1], GENESIS, options=MAINNET + "out_of_order_cache_sz=0\n",
                    hashes=BOTH, error="blk00000.dat")
        self.assertEqual(self.output.read_bytes(), GENESIS)

    def test_month_split_requires_directory(self) -> None:
        self.output.write_bytes(b"previous export")
        self.export(GENESIS + record(LATER), hashes=BOTH, options=MAINNET + "split_timestamp=1\n",
                    error="split_timestamp")
        self.assertEqual(self.output.read_bytes(), b"previous export")

    def test_month_split_after_reordering(self) -> None:
        result = self.export(record(LATER) + GENESIS, hashes=BOTH,
                             options=MAINNET + "output=output\nsplit_timestamp=1\n")
        self.assertIn(f"New month 2013-12 @ {block_hash(LATER)}", result.stdout)
        self.assertEqual((self.directory / "blk00000.dat").read_bytes(), GENESIS)
        self.assertEqual((self.directory / "blk00001.dat").read_bytes(), record(LATER))

    def test_month_and_size_split_together(self) -> None:
        # The output directory takes precedence over output_file.
        self.export(record(LATER) + GENESIS, hashes=BOTH,
                    options=MAINNET + f"output=output\nsplit_timestamp=1\nmax_out_sz={len(GENESIS)}\n")
        self.assertFalse(self.output.exists())
        self.assertEqual({p.name: p.read_bytes() for p in self.directory.iterdir()},
                         {"blk00000.dat": GENESIS, "blk00001.dat": record(LATER)})

    def test_oversize_first_block(self) -> None:
        self.export(GENESIS + record(LATER), hashes=BOTH, options=MAINNET + "output=output\nmax_out_sz=1\n")
        self.assertEqual((self.directory / "blk00000.dat").read_bytes(), GENESIS)
        self.assertEqual((self.directory / "blk00001.dat").read_bytes(), record(LATER))

    def test_timestamp_per_file(self) -> None:
        # The newest time in the second file can precede that in the first.
        earlier = block_at(1383509500)
        self.export(GENESIS + record(earlier), hashes=(GENESIS_HASH, block_hash(earlier)),
                    options=MAINNET + f"output=output\nmax_out_sz={len(GENESIS)}\nfile_timestamp=1\n")
        for n, timestamp in enumerate([1383509530, 1383509500]):
            self.assertEqual((self.directory / f"blk{n:05d}.dat").stat().st_mtime, timestamp)

    def test_final_timestamp(self) -> None:
        self.export(GENESIS, options=MAINNET + "file_timestamp=1\n")
        self.assertEqual(self.output.stat().st_mtime, 1383509530)


if __name__ == "__main__":
    unittest.main()
