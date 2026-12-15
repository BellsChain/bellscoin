#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Check release documentation generation without using a node or wallet."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parent
PROGRAMS = ('bells', 'bellsd', 'bells-cli', 'bells-tx', 'bells-wallet', 'bells-util', 'bells-qt')
MANPAGES = (sys.executable, str(TOOLS / "gen-manpages.py"))
CONFIG = ("bash", str(TOOLS / "gen-bells-conf.sh"))
RELEASE = ('--expected-version', 'v4.0.0rc1')

# Check the flags on both invocations. Omit the final newline from help
# to exercise the configuration parser's last record.
PROGRAM = r'''#!/bin/sh
set -eu
name=${0##*/}
suffix=
case "$name" in
    bellsd|bells-qt)
        test "$1" != "${1#-datadir=}"
        test -d "${1#-datadir=}"
        test "$2" = -noconf
        test "$3" = -nosettings
        shift 3
        if test "$name" = bells-qt; then
            test "$1" = --lang=en
            shift
        else
            suffix=" bellsd"
        fi
        ;;
esac
test "$#" = 1
case "$1" in
    --version)
        v=v4.0.0rc1
        if test "$name" = "${MIXED:-}"; then v=v4.0.0; fi
        printf 'Bells Core daemon version %s%s\nCopyright (C) Example\n' "$v" "$suffix"
        ;;
    --help)
        printf 'Usage: %s [options]\n\nOptions:\n  -foo\n       Example.\n\n' "$name"
        if test "$name" = "${FAIL_HELP:-}"; then exit 1; fi
        if test -z "${TRUNCATE_HELP:-}"; then printf '  -server\n       Accept commands.'; fi
        ;;
    *) exit 1 ;;
esac
'''


class ReleaseDocsTest(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory(prefix="release docs ")
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.bin = root / "build" / "bin"
        self.bin.mkdir(parents=True)
        for name in PROGRAMS:
            binary = self.bin / name
            binary.write_text(PROGRAM, encoding="utf8")
            binary.chmod(0o755)
        self.man = root / "man"
        self.man.mkdir()
        self.conf = root / "bells.conf"
        self.env = dict(os.environ, TOPDIR=temp.name, TMPDIR=temp.name, BUILDDIR=str(self.bin.parent),
                        BELLSD=str(self.bin / "bellsd"), EXAMPLE_CONF_FILE=str(self.conf), MANDIR=str(self.man))

    def gen(self, *args: str, fail: bool = False, **env: str) -> None:
        result = subprocess.run(args, env={**self.env, **env}, capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, not fail, result.stderr)

    @unittest.skipUnless(shutil.which("help2man"), "requires help2man")
    def test_manuals(self) -> None:
        self.gen(*MANPAGES, *RELEASE)
        self.assertEqual({p.name for p in self.man.iterdir()}, {f"{name}.1" for name in PROGRAMS})
        for name in PROGRAMS:
            self.assertIn(f'"{name} v4.0.0rc1"', (self.man / f"{name}.1").read_text(encoding="utf8"))
        (self.man / "bells.1").write_bytes(b"keep")
        self.gen(*MANPAGES, *RELEASE, fail=True, FAIL_HELP="bells-qt")
        self.assertEqual((self.man / "bells.1").read_bytes(), b"keep")

    def test_release_requires_all_versions(self) -> None:
        self.gen(*MANPAGES, *RELEASE, fail=True, MIXED="bells-qt")
        self.gen(*MANPAGES, "--expected-version", "v4.0.0", fail=True)
        self.gen(*MANPAGES, *RELEASE, "--skip-missing-binaries", fail=True)
        (self.bin / "bells-qt").unlink()
        self.gen(*MANPAGES, *RELEASE, fail=True)
        self.assertEqual(list(self.man.iterdir()), [])

    def test_config(self) -> None:
        self.gen(*CONFIG)
        lines = self.conf.read_text(encoding="utf8").splitlines()
        for line in ("#foo=1", "#server=1", "[main]", "[test]", "[regtest]"):
            self.assertIn(line, lines)
        self.conf.write_bytes(b"keep")
        self.gen(*CONFIG, fail=True, FAIL_HELP="bellsd")
        self.gen(*CONFIG, fail=True, TRUNCATE_HELP="yes")
        # A parser failure in the middle of the pipeline must propagate.
        awk = self.bin / "awk"
        awk.write_text("#!/bin/sh\ncat >/dev/null\necho '#server=1'\nexit 1\n", encoding="utf8")
        awk.chmod(0o755)
        self.gen(*CONFIG, fail=True, PATH=f"{self.bin}:{os.environ['PATH']}")
        self.assertEqual(self.conf.read_bytes(), b"keep")


if __name__ == "__main__":
    unittest.main()
