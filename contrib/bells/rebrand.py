#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Apply the Bells names to a Bitcoin Core source tree.

Bells keeps upstream file names, CMake target names and C++ identifiers, and
changes only what users and other software see: the names of the installed
programs, the configuration/pid/data-directory names, the client and
user-agent names, the signed-message prefix and the currency unit.

The script is deterministic and idempotent. To merge a new upstream release,
run it on the upstream tree first and merge the result; lines that differ only
by these names then do not conflict.

    contrib/bells/rebrand.py            # rewrite the tree in place
    contrib/bells/rebrand.py --check    # exit 1 if anything would change

The GUI is covered except for its translations (src/qt/locale). Those are
brought in line by the build target `translate`, which carries a translation
over to an English text that only got its Bells name (see
contrib/translations). In the documentation under doc/ the script changes only
the names of programs, files and the currency unit.

Not done by this script, because it is not a matter of rules: the text of the
documentation, the scripts in contrib/, the packaging (share/, the installer
and bundle templates, cmake/), the name of the kernel library, and files that
are renamed (doc/bells-conf.md, share/pixmaps/bells*, libbellskernel.pc.in,
the icons src/qt/res/icons/bells*, the Qt resource files src/qt/bells*.qrc and
the Windows resource files src/bells*-res.rc, src/qt/res/bells-qt-res.rc).
These were changed by hand. test/lint/lint-bells-naming.py finds names of the
upstream project that come back there, for instance with a merge.

The C interface of the kernel library is an exception to "identifiers stay":
its functions and types have the prefix belk_ (upstream: btck_), its macros
BELLSKERNEL_, and its C++ wrapper the namespace belk.
"""

import argparse
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]

# Directories whose text is rewritten by the token rules.
SCOPE = ["src", "test"]
SUFFIXES = {".cpp", ".h", ".py", ".mm", ".rc", ".ui"}
EXCLUDE = [
    "src/crc32c/", "src/crypto/ctaes/", "src/ipc/libmultiprocess/", "src/leveldb/",
    "src/minisketch/", "src/secp256k1/", "src/qt/locale/", "src/test/data/",
    "test/functional/data/", "test/lint/",
]

# Documentation: only the token rules are applied (no prose rule), because a
# sentence about the upstream project does not become true by changing a name.
DOC_SCOPE = ["doc"]
DOC_SUFFIXES = {".md", ".txt"}
DOC_EXCLUDE = ["doc/release-notes", "doc/man/"]

# Not preceded by a word character or a dot (attribute access such as
# `paths.bitcoind` in the test framework is derived from environment variable
# names and must stay), and not part of an upstream file name.
_NO_FILE = r"(?!\.cpp|\.h\b|-res\.rc|\.rc\b|_|-test\.json)"
TOKEN_RULES = [
    (re.compile(r"(?<![\w.])(?<!\./)bitcoind\b" + _NO_FILE), "bellsd"),
    (re.compile(r"(?<![\w.])(?<!\./)bitcoin-(cli|tx|util|wallet|node|gui|chainstate|qt)\b" + _NO_FILE), r"bells-\1"),
    (re.compile(r"(?<![\w.])test_bitcoin\b" + _NO_FILE), "test_bells"),
    (re.compile(r"(?<![\w.])bench_bitcoin\b" + _NO_FILE), "bench_bells"),
    (re.compile(r"(?<![\w.])bitcoin\.conf\b"), "bells.conf"),
    (re.compile(r"(?<=[/\"'])\.bitcoin\b(?!\.)"), ".bells"),
    (re.compile(r"/Satoshi:"), "/Bells:"),
    # Not the enumerator BitcoinUnit::BTC of the GUI: C++ identifiers stay.
    (re.compile(r"(?<!::)\bBTC\b(?!,\n)"), "BEL"),
    (re.compile(r"(?<=\d)BTC\b"), "BEL"),  # "1BTC/kvB"
    (re.compile(r"\bbtc/kvb\b"), "bel/kvb"),
]

# The word "bitcoin" in user-facing text of the programs. Applied only inside
# quoted strings that contain a space, so that comments, copyright lines,
# identifiers and one-word data strings keep their upstream text. Not applied
# next to characters that make the word part of a URL, a file name or a
# compound name such as "x-bitcoin-unit", and never to "Bitcoin Core".
PROSE = re.compile(r"(?<![\w./:@-])([Bb])itcoins?(?![\w./:@-])(?! Core| kernel| Script)")
CPP_STRING = re.compile(r'"(?:\\.|[^"\\\n])*"')
# Test code contains strings that are data (hash inputs, BIP32 constants), so
# the general rule is not used there.
PROSE_EXCLUDE = ["src/test/", "src/wallet/test/", "src/ipc/test/", "src/qt/test/", "src/bench/", "test/"]

# The GUI: the scheme of payment URIs (BIP 21) is "bells:" as in Bells 3.x.
# Every "bitcoin:" under src/qt is that scheme.
# The C interface of the kernel library. Its names are not those of the
# upstream library, so that one program can use both libraries: with the same
# function names the dynamic linker would give every call to the library that
# was loaded first, and with the same include guard the second header would be
# skipped.
KERNEL_API_FILES = [
    "src/kernel/bitcoinkernel.h", "src/kernel/bitcoinkernel.cpp", "src/kernel/bitcoinkernel_wrapper.h",
    "src/kernel/CMakeLists.txt", "src/test/kernel/test_kernel.cpp", "src/bitcoin-chainstate.cpp",
]
KERNEL_API_RULES = [
    (re.compile(r"(?<![A-Za-z0-9])btck(?=_|\b)"), "belk"),
    (re.compile(r"\bBITCOINKERNEL_"), "BELLSKERNEL_"),
    (re.compile(r"\bBITCOIN_KERNEL_BITCOINKERNEL_"), "BELLS_KERNEL_BELLSKERNEL_"),
]

QT_PREFIX = "src/qt/"
QT_RULES = [
    (re.compile(r"\bbitcoin:"), "bells:"),
]
# Only these messages, which tests compare with program output, are changed.
TEST_PHRASES = [
    (re.compile(r"\b([Bb])itcoin address"), r"\1ells address"),
    (re.compile(r"safety of your Bitcoin\b"), "safety of your Bells"),
]


def prose(text):
    def in_string(match):
        if " " not in match.group(0):
            return match.group(0)
        return PROSE.sub(lambda m: m.group(1) + "ells", match.group(0))

    lines = []
    for line in text.split("\n"):
        start = line.lstrip()
        if "itcoin" in line and not start.startswith(("#include", "//", "*", "/*")):
            line = CPP_STRING.sub(in_string, line)
        lines.append(line)
    return "\n".join(lines)


# (file, upstream text, Bells text). The upstream text must occur exactly
# `count` times unless the Bells text is already present.
EXACT = [
    ("CMakeLists.txt", 'set(CLIENT_NAME "Bitcoin Core")', 'set(CLIENT_NAME "Bells Core")', 1),
    ("CMakeLists.txt", 'set(CLIENT_BUGREPORT "https://github.com/bitcoin/bitcoin/issues")',
     'set(CLIENT_BUGREPORT "https://github.com/BellsChain/bellscoin/issues")', 1),
    # Shown by --version: home page as in Bells 3.x, source at the repository of this tree.
    ("CMakeLists.txt", 'HOMEPAGE_URL "https://bitcoincore.org/"', 'HOMEPAGE_URL "https://bellscoin.com/"', 1),
    ("src/common/license_info.cpp", '"<https://github.com/bitcoin/bitcoin>"', '"<https://github.com/BellsChain/bellscoin>"', 1),
    # Name of the unit test module, shown in its summary line.
    ("src/test/main.cpp", '#define BOOST_TEST_MODULE Bitcoin Core Test Suite', '#define BOOST_TEST_MODULE Bells Core Test Suite', 1),
    # Shown when a tool ends with an unexpected error: "<name> in WalletAppInit()".
    ("src/util/exception.cpp", 'const char* pszModule = "bitcoin";', 'const char* pszModule = "bells";', 1),
    ("src/clientversion.cpp", 'const std::string UA_NAME("Satoshi");', 'const std::string UA_NAME("Bells");', 1),
    ("src/common/args.cpp", '/ "Bitcoin";', '/ "Bells";', 2),
    # The comment above them.
    ("src/common/args.cpp", '//   old: C:\\Users\\Username\\AppData\\Roaming\\Bitcoin', '//   old: C:\\Users\\Username\\AppData\\Roaming\\Bells', 1),
    ("src/common/args.cpp", '//   new: C:\\Users\\Username\\AppData\\Local\\Bitcoin', '//   new: C:\\Users\\Username\\AppData\\Local\\Bells', 1),
    ("src/common/args.cpp", '// macOS: ~/Library/Application Support/Bitcoin', '// macOS: ~/Library/Application Support/Bells', 1),
    # The directory of the unit tests under the temporary directory of the system.
    ("src/test/util/setup_common.cpp", 'TEST_DIR_PATH_ELEMENT{"test_common bitcoin"}', 'TEST_DIR_PATH_ELEMENT{"test_common bells"}', 1),
    # The default socket of a program is named after it without the prefix: node.sock for bells-node.
    ("src/ipc/process.cpp", 'RemovePrefixView(dest_exe_name, "bitcoin-")', 'RemovePrefixView(dest_exe_name, "bells-")', 1),
    ("src/bitcoin.cpp", 'Run bitcoin kernel chainstate util', 'Run Bells kernel chainstate util', 1),
    ("src/common/args.cpp", '"Library/Application Support/Bitcoin"', '"Library/Application Support/Bells"', 1),
    ("src/common/signmessage.cpp", '"Bitcoin Signed Message:\\n"', '"Bells Signed Message:\\n"', 1),
    ("test/functional/test_framework/util.py", '"bitcoin": "BITCOIN_BIN",', '"bells": "BITCOIN_BIN",', 1),
    ("test/functional/test_framework/util.py", 'datadir = temp_dir / "Bitcoin"', 'datadir = temp_dir / "Bells"', 1),
    ("test/functional/test_framework/util.py", 'datadir = temp_dir / "Library/Application Support/Bitcoin"', 'datadir = temp_dir / "Library/Application Support/Bells"', 1),
    # --- Port of the examples in the help of addnode, addconnection, disconnectnode and addpeeraddress
    ("src/rpc/mempool.cpp", "Ensure you're running Bitcoin Core with", "Ensure you're running Bells Core with", 2),
    ("test/functional/p2p_private_broadcast.py", "Ensure you're running Bitcoin Core with", "Ensure you're running Bells Core with", 2),
    ("src/rpc/server.cpp", '"version", "Bitcoin Core version string."', '"version", "Bells Core version string."', 1),
    ("src/wallet/rpc/coins.cpp", 'when spending bitcoins.\\n', 'when spending coins.\\n', 1),
    ("src/rpc/util.cpp", 'http://127.0.0.1:8332/', 'http://127.0.0.1:19918/', 2),
    ("src/bitcoin-cli.cpp", 'http://127.0.0.1:8332/wallet/', 'http://127.0.0.1:19918/wallet/', 1),
    ("src/rpc/net.cpp", '192.168.0.6:8333', '192.168.0.6:19919', 6),
    ("src/rpc/net.cpp", '"\\"1.2.3.4\\" 8333 true"', '"\\"1.2.3.4\\" 19919 true"', 1),
    ("src/rpc/net.cpp", '"\\"1.2.3.4\\", 8333, true"', '"\\"1.2.3.4\\", 19919, true"', 1),
    # --- Windows version resources of the programs
    ("src/bells-res.rc", '"InternalName",       "bitcoin"', '"InternalName",       "bells"', 1),
    ("src/bells-res.rc", '"OriginalFilename",   "bitcoin.exe"', '"OriginalFilename",   "bells.exe"', 1),
    ("src/bells-res.rc", '"ProductName",        "bitcoin"', '"ProductName",        "bells"', 1),
    # --- GUI. Organization and application names decide where the GUI keeps its
    # settings; they are those of Bells 3.x, so an upgraded GUI finds them.
    ("src/qt/guiconstants.h", '#define QAPP_ORG_NAME "Bitcoin"', '#define QAPP_ORG_NAME "Bells"', 1),
    ("src/qt/guiconstants.h", '#define QAPP_ORG_DOMAIN "bitcoin.org"', '#define QAPP_ORG_DOMAIN "bellscoin.com"', 1),
    ("src/qt/guiconstants.h", '#define QAPP_APP_NAME_DEFAULT "Bitcoin-Qt"', '#define QAPP_APP_NAME_DEFAULT "Bells-Qt"', 1),
    ("src/qt/guiconstants.h", '#define QAPP_APP_NAME_TESTNET "Bitcoin-Qt-testnet"', '#define QAPP_APP_NAME_TESTNET "Bells-Qt-testnet"', 1),
    ("src/qt/guiconstants.h", '#define QAPP_APP_NAME_SIGNET "Bitcoin-Qt-signet"', '#define QAPP_APP_NAME_SIGNET "Bells-Qt-signet"', 1),
    ("src/qt/guiconstants.h", '#define QAPP_APP_NAME_REGTEST "Bitcoin-Qt-regtest"', '#define QAPP_APP_NAME_REGTEST "Bells-Qt-regtest"', 1),
    ("src/qt/guiutil.cpp", 'uri.scheme() != QString("bitcoin")', 'uri.scheme() != QString("bells")', 1),
    # Example addresses with a wrong checksum, as in Bells 3.x
    ("src/qt/guiutil.cpp", '"bc1p35yvjel7srp783ztf8v6jdra7dhfzk5jaun8xz2qp6ws7z80n4tq2jku9f"',
     '"bel1pmjx3spmf8n0t0ekjlwmgj52meuar2udsprve45g8wqw892u5tklqrg5w7k"', 1),
    ("src/qt/guiutil.cpp", '"tb1p35yvjel7srp783ztf8v6jdra7dhfzk5jaun8xz2qp6ws7z80n4tqa6qnlg"',
     '"tbel1pmjx3spmf8n0t0ekjlwmgj52meuar2udsprve45g8wqw892u5tklqg8sspr"', 1),
    ("src/qt/guiutil.cpp", '/ "Bitcoin.lnk";', '/ "Bells.lnk";', 1),
    ("src/qt/guiutil.cpp", '/ "bitcoin.desktop";', '/ "bells.desktop";', 1),
    ("src/qt/guiutil.cpp", 'strprintf("bitcoin-%s.desktop"', 'strprintf("bells-%s.desktop"', 1),
    ("src/qt/guiutil.cpp", '"Name=Bitcoin\\n"', '"Name=Bells\\n"', 1),
    ("src/qt/bitcoinunits.cpp", 'return QString("mBTC");', 'return QString("mBEL");', 1),
    ("src/qt/bitcoinunits.cpp", 'QString::fromUtf8("µBTC (bits)")', 'QString::fromUtf8("µBEL (bits)")', 1),
    ("src/qt/bitcoinunits.cpp", 'return QString("Bitcoins");', 'return QString("Bells");', 1),
    ("src/qt/bitcoinunits.cpp", 'QString("Milli-Bitcoins (1 / 1"', 'QString("Milli-Bells (1 / 1"', 1),
    ("src/qt/bitcoinunits.cpp", 'QString("Micro-Bitcoins (bits) (1 / 1"', 'QString("Micro-Bells (bits) (1 / 1"', 1),
    ("src/qt/askpassphrasedialog.cpp", "<b>LOSE ALL OF YOUR BITCOINS</b>", "<b>LOSE ALL OF YOUR BELLS</b>", 1),
    # Year of the first block and name of the chain in the first-start dialog
    ("src/qt/intro.cpp", '        .arg(2009)\n        .arg(tr("Bitcoin"))', '        .arg(2023)\n        .arg(tr("Bells"))', 1),
    ("src/qt/intro.cpp", "nPowTargetSpacing = 10 * 60;", "nPowTargetSpacing = 60;", 1),
    ("src/qt/paymentserver.cpp", 'QString name("BitcoinQt");', 'QString name("BellsQt");', 1),
    ("src/qt/macnotificationhandler.mm", '@"org.bitcoinfoundation.Bitcoin-Qt"', '@"org.bellscoinfoundation.Bells-Qt"', 1),
    ("src/qt/forms/receiverequestdialog.ui", "bells:BC1…", "bells:BEL1…", 1),
    # Test vectors that depend on the signed-message prefix. The signatures are
    # the ones Bells 3.x produces for the same keys and messages; the address of
    # the third vector is the one its fixed signature recovers to.
    ("src/test/util_tests.cpp",
     "IPojfrX2dfPnH26UegfbGQQLrdK844DlHq5157/P6h57WyuS/Qsl+h/WSVGDF4MUi4rWSswW38oimDYfNNUBUOk=",
     "IDybRl5gqJ7KfIRAAWpiE8osocbkc1IJipWVc1RZXriiMLMmWX+27E5M1l317uhXrCYkBNlOLiX4vB5gDBosTMI=", 3),
    ("src/test/util_tests.cpp", "11canuhp9X2NocwCq7xNrQYTmUgZAnLK3", "18AzWpG1zXrwrqSSN5bGitisjstrdeVT7c", 1),
    ("test/functional/rpc_signmessagewithprivkey.py",
     "INbVnW4e6PeRmsv2Qgu8NuopvrVjkcxob+sX8OcZG0SALhWybUjzMLPdAsXI46YZGb0KQTRii+wWIQzRpG/U+S0=",
     "IAjyeoXUfMHjGYmpzWePnftnFK7DVU7keR45Lf9gA6StBzCNMeWg1EgEJQ6roqSR+pa49hp7UhbjneT+hSX58v0=", 1),
]

# Appended to the top-level CMakeLists.txt: programs keep their upstream target
# names, only the produced file names change.
CMAKE_MARKER = "# Bells: names of the installed programs."
CMAKE_BLOCK = CMAKE_MARKER + """
# Targets keep their upstream names so that upstream build changes merge cleanly.
foreach(bells_program_pair
    "bitcoin=bells"
    "bitcoind=bellsd"
    "bitcoin-node=bells-node"
    "bitcoin-cli=bells-cli"
    "bitcoin-tx=bells-tx"
    "bitcoin-util=bells-util"
    "bitcoin-wallet=bells-wallet"
    "bitcoin-chainstate=bells-chainstate"
    "bitcoin-qt=bells-qt"
    "bitcoin-gui=bells-gui"
    "test_bitcoin=test_bells"
    "test_bitcoin-qt=test_bells-qt"
    "bench_bitcoin=bench_bells"
)
  string(REPLACE "=" ";" bells_program_pair "${bells_program_pair}")
  list(GET bells_program_pair 0 bells_target)
  list(GET bells_program_pair 1 bells_output_name)
  if(TARGET ${bells_target})
    set_target_properties(${bells_target} PROPERTIES OUTPUT_NAME ${bells_output_name})
  endif()
endforeach()
"""


def tracked_files():
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "--"] + SCOPE,
                         capture_output=True, text=True, check=True).stdout
    for rel in out.splitlines():
        if pathlib.PurePosixPath(rel).suffix not in SUFFIXES:
            continue
        if any(rel.startswith(prefix) for prefix in EXCLUDE):
            continue
        yield rel


def doc_files():
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "--"] + DOC_SCOPE,
                         capture_output=True, text=True, check=True).stdout
    for rel in out.splitlines():
        if pathlib.PurePosixPath(rel).suffix not in DOC_SUFFIXES:
            continue
        if any(rel.startswith(prefix) for prefix in DOC_EXCLUDE):
            continue
        yield rel


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="report files that would change and exit 1 if any")
    args = parser.parse_args()

    changes = {}

    def read(rel):
        if rel in changes:
            return changes[rel]
        return (ROOT / rel).read_text(encoding="utf-8")

    for rel in KERNEL_API_FILES:
        text = read(rel)
        new = text
        for pattern, replacement in KERNEL_API_RULES:
            new = pattern.sub(replacement, new)
        if new != text:
            changes[rel] = new

    for rel in tracked_files():
        if rel == "contrib/bells/rebrand.py":
            continue
        text = read(rel)
        new = text
        for pattern, replacement in TOKEN_RULES:
            new = pattern.sub(replacement, new)
        if rel.startswith(QT_PREFIX):
            for pattern, replacement in QT_RULES:
                new = pattern.sub(replacement, new)
        if any(rel.startswith(prefix) for prefix in PROSE_EXCLUDE):
            for pattern, replacement in TEST_PHRASES:
                new = pattern.sub(replacement, new)
        elif rel.endswith(".ui"):
            # Designer forms are XML: the texts are not quoted. Widget and class
            # names are protected by the word boundaries of the rule.
            new = PROSE.sub(lambda m: m.group(1) + "ells", new)
        else:
            new = prose(new)
        if new != text:
            changes[rel] = new

    for rel in doc_files():
        text = read(rel)
        new = text
        for pattern, replacement in TOKEN_RULES:
            new = pattern.sub(replacement, new)
        if new != text:
            changes[rel] = new

    for rel, upstream, bells, count in EXACT:
        text = read(rel)
        found = text.count(upstream)
        if found == 0 and bells in text:
            continue
        if found != count:
            sys.exit(f"{rel}: expected {count} occurrence(s) of {upstream!r}, found {found}")
        changes[rel] = text.replace(upstream, bells)

    cmake = read("CMakeLists.txt")
    if CMAKE_MARKER not in cmake:
        changes["CMakeLists.txt"] = cmake.rstrip("\n") + "\n\n" + CMAKE_BLOCK

    if args.check:
        for rel in sorted(changes):
            print(rel)
        sys.exit(1 if changes else 0)

    for rel, text in changes.items():
        (ROOT / rel).write_text(text, encoding="utf-8")
    print(f"rewrote {len(changes)} files")


if __name__ == "__main__":
    main()
