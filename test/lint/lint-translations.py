#!/usr/bin/env python3
#
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check the translation catalogs in src/qt/locale and the tools that maintain them.

See doc/translation_process.md and contrib/translations/README.md.
"""

import subprocess
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[2] / "contrib" / "translations"


def main() -> None:
    failed = False
    for script in ("test.py", "validate.py"):
        run = subprocess.run([sys.executable, "-B", str(TOOLS / script)], capture_output=True, text=True)
        if run.returncode != 0:
            failed = True
            print(f"contrib/translations/{script} failed:\n{run.stdout}{run.stderr}")
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
