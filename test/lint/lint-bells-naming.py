#!/usr/bin/env python3
#
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit.
"""Find names of the upstream project where a user or another program sees them.

Bells keeps the upstream names of source files, CMake targets, install
components and C++ identifiers. What a user or another program sees has a
Bells name: the installed programs and libraries, the configuration file and
data directories, bundle and package identifiers. This check looks for the old
names of those in the scripts, the documentation and the packaging files.

contrib/bells/rebrand.py --check covers the same for the source code and the
tests, where the names are rewritten by rule.
"""

import os
import re
import subprocess
import sys

PATHS = (
    "ci",
    "cmake",
    "contrib",
    "depends",
    "doc",
    "share",
    "libbellskernel.pc.in",
    "README.md",
    "CONTRIBUTING.md",
    "src/interfaces/README.md",
    "src/qt/README.md",
    "src/test/README.md",
    "test/lint/README.md",
    "test/README.md",
    "test/functional/README.md",
    "test/functional/test-shell.md",
)

EXCLUDE_PATHSPECS = (
    # Release notes of Bitcoin Core and of Bells 3.x: history, not to be rewritten.
    ":(exclude)doc/release-notes/**",
    # The release process of Bitcoin Core, kept as a reference and marked as such.
    ":(exclude)doc/release-process.md",
    # The rules of the renaming hold the old names.
    ":(exclude)contrib/bells/rebrand.py",
    # Developer tools that keep their upstream names.
    ":(exclude)contrib/devtools/bitcoin-tidy/**",
    ":(exclude)contrib/devtools/iwyu/**",
    # Binary files.
    ":(exclude)*.png", ":(exclude)*.ico", ":(exclude)*.bmp", ":(exclude)*.icns", ":(exclude)*.xpm",
    ":(exclude)*.patch",
)

# A name of a source file or of a build object is not a name of a program.
NOT_A_FILE = r"(?!\.cpp|\.h\b|-res\.rc|\.rc\b|_|-test\.json|\.exe\.manifest)"

FORBIDDEN_PATTERNS = (
    (re.compile(r"\bbitcoin\.conf\b"), "bells.conf"),
    (re.compile(r"(?<![\w.])bitcoind\b" + NOT_A_FILE), "bellsd"),
    (re.compile(r"(?<![\w.-])bitcoin-(cli|tx|util|wallet|node|gui|chainstate|qt)\b" + NOT_A_FILE), "bells-<name>"),
    (re.compile(r"(?<![\w.])(test|bench)_bitcoin\b" + NOT_A_FILE), "test_bells, bench_bells"),
    (re.compile(r"\blibbitcoinkernel\b(?!\.pc\.in)"), "libbellskernel"),
    (re.compile(r"(?<![A-Za-z0-9])\.bitcoin\b(?!\.)"), "the .bells data directory"),
    (re.compile(r"/etc/bitcoin\b"), "/etc/bells"),
    (re.compile(r"/var/lib/bitcoind\b"), "/var/lib/bellsd"),
    (re.compile(r"org\.bitcoin(?:\.bitcoind)?\b"), "an identifier of Bells"),
    (re.compile(r"Bitcoin-Qt\b"), "Bells-Qt"),
    (re.compile(r"Application Support/Bitcoin\b|\\Bitcoin\\"), "the Bells data directory"),
    (re.compile(r"\bBitcoin Core\b(?! [Dd]evelopers| v?\d| \[version|-era| in version)"), "Bells Core, unless the upstream project is meant"),
)

# Lines that name CMake targets, install components or options of the build,
# which keep their upstream names, or that say what the upstream project is.
ALLOWED_LINE = re.compile("|".join((
    r"--target\b", r"--component\b", r"\bCOMPONENT\b", r"\bTARGETS?\b", r"add_executable|add_library|add_custom_target|add_dependencies",
    r"install_binary_component|target_\w+\(|set_target_properties|add_windows_resources|add_windows_application_manifest",
    r"if\(TARGET |\$<TARGET|macos_app|BUILD_BITCOIN|-DBUILD_\w+", r"string\(REPLACE \"bitcoin\"", r"^\s*bitcoin(d|-\w+)$",
    r"\bCopyright\b", r"https?://\S*bitcoin", r"\b(of|from|by|in|to|with) Bitcoin Core\b", r"\bBitcoin Core'?s? (and|release|project|upstream)\b",
    r"lint-bells-naming|upstream",
)))


def list_files() -> list[str]:
    cmd = ["git", "ls-files", "--", *PATHS, *EXCLUDE_PATHSPECS]
    return subprocess.check_output(cmd, text=True, encoding="utf8").splitlines()


def main() -> None:
    violations: list[str] = []
    for path in list_files():
        if not os.path.isfile(path):
            # A file that is deleted in a dirty tree is still listed.
            continue
        with open(path, encoding="utf8", errors="replace") as f:
            for line_no, line in enumerate(f, start=1):
                if "itcoin" not in line or ALLOWED_LINE.search(line):
                    continue
                for pattern, hint in FORBIDDEN_PATTERNS:
                    if pattern.search(line):
                        violations.append(f"{path}:{line_no}: use {hint}: {line.strip()}")
                        break

    if violations:
        print("Names of the upstream project where Bells names belong:\n")
        print("\n".join(violations))
        sys.exit(1)

    print("No names of the upstream project where Bells names belong.")


if __name__ == "__main__":
    main()
