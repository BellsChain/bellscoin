#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Report how much of the program each language covers.

    coverage.py              a table, best covered language first
    coverage.py -l ru        one language
    coverage.py --json       the same numbers for a program

shipped: translations that users see. drafts: kept in the catalog for a
translator or reviewer, not shipped. sensitive: the messages about wallet
encryption, backups, irreversible actions and post-quantum keys (project.json
says which), counted apart because a wrong translation of one of them can cost
a user coins.
"""

import argparse
import json
import sys

import tslib


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-l", "--language", action="append", help="only this language (may be repeated)")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args()

    project = tslib.Project()
    sources = tslib.load_source(project.source_path)
    by_key = {src.key: src for src in sources}
    sensitive = {src.key for src in sources if project.is_sensitive(src)}
    rows = []
    for language in args.language or project.catalog_languages():
        path = project.catalog_path(language)
        if not path.exists():
            sys.exit(f"error: no catalog for language {language}")
        entries, _ = tslib.load_catalog(path)
        shipped = {key for key, entry in entries.items() if entry.finished and key in by_key}
        drafts = sum(1 for key, entry in entries.items() if not entry.finished and key in by_key)
        rows.append({
            "language": language,
            "name": project.languages.get(language, {}).get("name", ""),
            "priority": project.languages.get(language, {}).get("priority"),
            "messages": len(sources),
            "shipped": len(shipped),
            "drafts": drafts,
            "missing": len(sources) - len(shipped) - drafts,
            "coverage": round(100 * len(shipped) / len(sources), 1),
            "sensitive_messages": len(sensitive),
            "sensitive_shipped": len(shipped & sensitive),
        })
    rows.sort(key=lambda row: (row["priority"] is None, row["priority"] or 0, -row["shipped"], row["language"]))

    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return
    print(f"{len(sources)} messages, {len(sensitive)} of them sensitive\n")
    print(f"{'language':<19}{'name':<34}{'shipped':>8}{'drafts':>8}{'missing':>9}{'coverage':>10}{'sensitive':>11}")
    for row in rows:
        print(f"{row['language']:<19}{row['name']:<34}{row['shipped']:>8}{row['drafts']:>8}{row['missing']:>9}"
              f"{row['coverage']:>9.1f}%{row['sensitive_shipped']:>7}/{row['sensitive_messages']}")


if __name__ == "__main__":
    main()
