#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Bring the English source file and the catalogs in line with the code.

The build target `translate` extracts the strings of the code into the English
source file and then runs this script:

    cmake --build build --target translate

The script sorts the English source, and fits the catalog of every language to
it: a translation of a string that only got a new name is carried over, a
translation of a string that left the code is removed. It can be run alone at
any time; a tree that is in line is left unchanged.
"""

import argparse
import collections
import sys
import tempfile
from pathlib import Path

import tslib


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="write nothing; exit 1 if a file would change")
    args = parser.parse_args()

    project = tslib.Project()
    path = project.source_path
    sources = tslib.sort_sources(tslib.load_source(path))
    changed = []

    def write(target, writer, *arguments):
        before = target.read_bytes() if target.exists() else b""
        if args.check:
            with tempfile.TemporaryDirectory() as directory:
                scratch = Path(directory) / target.name
                writer(scratch, *arguments)
                after = scratch.read_bytes()
        else:
            writer(target, *arguments)
            after = target.read_bytes()
        if before != after:
            changed.append(target.name)

    # English. Its entries are the plural forms of the numerus messages and a
    # few texts that differ from the text in the code. They are always shipped.
    old, _ = tslib.load_catalog(path)
    gone, _ = tslib.load_catalog(path, gone=True)
    english, counts = tslib.sync(project, project.source_language, sources, {**gone, **old})
    for entry in english.values():
        entry.finished = True
    write(path, tslib.write_full, project.source_language, sources, english, 2)
    without_plural = [src for src in sources if src.numerus and src.key not in english]

    total = collections.Counter()
    for language in project.catalog_languages():
        catalog = project.catalog_path(language)
        old, _ = tslib.load_catalog(catalog)
        entries, counts = tslib.sync(project, language, sources, old)
        total.update(counts)
        write(catalog, tslib.write_catalog, language, sources, entries)

    print(f"{len(sources)} messages in {path.name}, {len(project.catalog_languages())} catalogs")
    for name in ("carried", "carried as draft", "dropped"):
        if total[name]:
            print(f"  translations {name}: {total[name]}")
    if total["plural forms fitted to Qt"]:
        print(f"  inherited entries with other plural forms, fitted to Qt: {total['plural forms fitted to Qt']}")
    print(f"  files {'that would change' if args.check else 'changed'}: {len(changed)}")
    for src in without_plural:
        print(f"  no English plural forms in {path.name} for: {src.context}: {src.source!r}")
    if without_plural:
        print("  Write them into the file by hand (singular, plural) and run this script again.")
    if args.check and changed:
        print("Not in line:", ", ".join(changed[:8]), "..." if len(changed) > 8 else "")
        sys.exit(1)
    if without_plural:
        sys.exit(1)


if __name__ == "__main__":
    main()
