#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Take translations from the catalogs of another tree.

    import-catalogs.py DIR                 DIR holds <prefix><language>.ts files
    import-catalogs.py DIR -l ru -l de     these languages only
    import-catalogs.py DIR --dry-run

Meant for the catalogs of the upstream project, whose translators have
translated most of the texts that the two programs share. For every message
that has no shipped translation here, the translation of the other tree is
taken if it has one for the same text, or for the text before the renames of
project.json (the name is then changed in the translation as well; if that
cannot be done by rule, the translation is kept as a draft). A translation
with an error is not taken. Nothing that is shipped here is replaced.
"""

import argparse
import collections
import sys
from pathlib import Path

import tslib


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("directory", help="directory with the catalogs of the other tree")
    parser.add_argument("--prefix", help="file name prefix of its catalogs (default: that of this project)")
    parser.add_argument("-l", "--language", action="append", help="only this language (may be repeated)")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    project = tslib.Project()
    prefix = args.prefix if args.prefix is not None else project.prefix
    sources = tslib.load_source(project.source_path)
    by_key = {src.key: src for src in sources}
    total = collections.Counter()
    for language in args.language or project.catalog_languages():
        other_path = Path(args.directory) / f"{prefix}{language}.ts"
        if not other_path.exists():
            if args.language:
                sys.exit(f"error: {other_path} does not exist")
            continue
        path = project.catalog_path(language)
        own = {key: entry for key, entry in tslib.load_catalog(path)[0].items() if key in by_key}
        other, _ = tslib.load_catalog(other_path)
        pool = {key: entry for key, entry in other.items() if entry.finished}
        pool.update({key: entry for key, entry in own.items() if entry.finished or key not in pool})
        merged, _ = tslib.sync(project, language, sources, pool)
        counts = collections.Counter()
        for key, entry in merged.items():
            before = own.get(key)
            if before is not None and (before.finished or not entry.finished):
                merged[key] = before
                continue
            if entry.finished and tslib.check(project, language, by_key[key], entry.forms)[0]:
                counts["not taken, has an error"] += 1
                if before is None:
                    merged[key] = None
                else:
                    merged[key] = before
                continue
            counts["shipped" if entry.finished else "drafts"] += 1
        merged = {key: entry for key, entry in merged.items() if entry is not None}
        if counts["shipped"] or counts["drafts"]:
            if not args.dry_run:
                tslib.write_catalog(path, language, sources, merged)
            print(f"{path.name}: " + ", ".join(f"{count} {name}" for name, count in sorted(counts.items())))
        total.update(counts)
    print("total: " + (", ".join(f"{count} {name}" for name, count in sorted(total.items())) or "nothing to take"))


if __name__ == "__main__":
    main()
