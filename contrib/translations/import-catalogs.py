#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Take translations from the catalogs of another tree.

    import-catalogs.py DIR                 DIR holds <prefix><language>.ts files
    import-catalogs.py DIR -l ru -l de     these languages only
    import-catalogs.py DIR -l ru --reviewed-by NAME
    import-catalogs.py DIR --dry-run

Meant for the catalogs of the upstream project, whose translators have
translated most of the texts that the two programs share. For every message
that has no local entry (even a draft), the translation of the other tree is
taken if it has one for the same text, or for the text before the renames of
project.json (the name is then changed in the translation as well; if that
cannot be done by rule, the translation is kept as a draft).

The translations pass the same gate as those of apply.py: one with an error
is not taken, no local entry is replaced, and a translation of
a sensitive message is kept as a draft unless --reviewed-by names a person
who knows the language and has read these translations. A file that declares
another language than its name says is refused.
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
    parser.add_argument("--reviewed-by", default="", help="person who knows the language and has read the sensitive translations")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.reviewed_by.strip() and not tslib.reviewer(args.reviewed_by):
        parser.error("--reviewed-by needs the name of a person")
    if args.reviewed_by.strip() and not args.language:
        parser.error("--reviewed-by needs --language: a person vouches for the languages they know")

    project = tslib.Project()
    prefix = args.prefix if args.prefix is not None else project.prefix
    sources = tslib.load_source(project.source_path)
    by_key = {src.key: src for src in sources}
    total = collections.Counter()
    refused = []
    for language in args.language or project.catalog_languages():
        if language not in project.languages or language == project.source_language:
            sys.exit(f"error: {language} is not a language of languages.json")
        other_path = Path(args.directory) / f"{prefix}{language}.ts"
        if not other_path.exists():
            if args.language:
                sys.exit(f"error: {other_path} does not exist")
            continue
        declared = tslib.read_language(other_path)
        if declared != language:
            refused.append(f"{other_path}: declares the language '{declared}', not '{language}'")
            continue
        path = project.catalog_path(language)
        own = {key: entry for key, entry in tslib.read_unique(path).items() if key in by_key} if path.exists() else {}
        other = {key: entry for key, entry in tslib.read_unique(other_path).items() if entry.finished}
        offered, _ = tslib.sync(project, language, sources, other)
        items = []
        drafts = 0
        for key, entry in offered.items():
            if key in own:
                continue
            if entry.finished:
                items.append((by_key[key].id, key[1], entry.forms))
            else:
                own[key] = entry  # carried over by rule, a translator has to look
                drafts += 1
        merged, report = tslib.merge(project, language, sources, own, items, args.reviewed_by)
        counts = collections.Counter({
            "shipped": len(report["accepted"]),
            "drafts": drafts + len(report["draft"]),
            "not taken, has an error": len(report["rejected"]),
        })
        if counts["shipped"] or counts["drafts"]:
            if not args.dry_run:
                tslib.save_merge(project, language, sources, merged, report, args.reviewed_by)
        if +counts:
            print(f"{path.name}: " + ", ".join(f"{count} {name}" for name, count in sorted((+counts).items())))
        total.update(counts)
    print("total: " + (", ".join(f"{count} {name}" for name, count in sorted((+total).items())) or "nothing to take"))
    for line in refused:
        print("error:", line)
    if refused:
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except tslib.Problem as error:
        sys.exit(f"error: {error}")
