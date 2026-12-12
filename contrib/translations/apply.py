#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Put the translations of a batch into the catalog of its language.

    apply.py ru.json                      a batch of prepare.py, filled in
    apply.py --ts ru.ts -l ru             a file edited with Qt Linguist
    apply.py ru.json --reviewed-by NAME   NAME knows the language and has read the batch
    apply.py ru.json --dry-run            say what would happen, write nothing

Every translation is checked first (validate.py has the same checks). If one
has an error nothing is written, unless --skip-invalid is given: then the
others go in.

A translation of a sensitive message (wallet encryption, backups, irreversible
actions, post-quantum keys) is shipped only with --reviewed-by, or with
"reviewed_by" filled in in the batch. Without that it is kept in the catalog
as a draft: users see the English text, and the draft waits for a reviewer.
"""

import argparse
import json
import sys

import tslib


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("batch", nargs="?", help="batch file of prepare.py with translations filled in")
    parser.add_argument("--ts", help="a TS file: its finished translations are taken")
    parser.add_argument("-l", "--language", help="language of the TS file")
    parser.add_argument("--reviewed-by", default="", help="person who knows the language and has read these translations")
    parser.add_argument("--skip-invalid", action="store_true", help="leave out translations with an error and take the others")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if bool(args.batch) == bool(args.ts):
        parser.error("give a batch file or --ts FILE")

    project = tslib.Project()
    sources = tslib.load_source(project.source_path)
    reviewed_by = args.reviewed_by
    items = []
    if args.ts:
        if not args.language:
            parser.error("--ts needs --language")
        language = args.language
        by_key = {src.key: src for src in sources}
        entries_in, _ = tslib.load_catalog(args.ts)
        for key, entry in entries_in.items():
            if entry.finished and key in by_key:
                items.append((by_key[key].id, key[1], entry.forms))
    else:
        batch = tslib.load_json(args.batch)
        language = batch["language"]
        reviewed_by = reviewed_by or batch.get("reviewed_by", "")
        for message in batch["messages"]:
            translation = message.get("translation")
            forms = translation if isinstance(translation, list) else [translation]
            if all(form is None or form == "" for form in forms):
                continue
            items.append((message["id"], message["source"], ["" if form is None else form for form in forms]))
    if language not in project.languages:
        sys.exit(f"error: {language} is not in languages.json")

    path = project.catalog_path(language)
    entries = tslib.load_catalog(path)[0] if path.exists() else {}
    current = {src.key for src in sources}
    entries = {key: entry for key, entry in entries.items() if key in current}
    if args.ts:
        # A file of the whole language repeats what the catalog has: only what differs is new.
        by_id = {src.id: src for src in sources}
        items = [item for item in items
                 if not (by_id[item[0]].key in entries and entries[by_id[item[0]].key].finished
                         and entries[by_id[item[0]].key].forms == item[2])]
    result, report = tslib.merge(project, language, sources, entries, items, reviewed_by)

    def label(message):
        return message if isinstance(message, str) else f"{message.context}: {message.source[:70]!r}"

    for outcome in ("rejected", "kept", "draft"):
        for message, reasons in report[outcome]:
            print(f"{outcome}: {label(message)}: {'; '.join(reasons)}")
    for message, reasons in report["accepted"]:
        if reasons:
            print(f"warning: {label(message)}: {'; '.join(reasons)}")
    print(f"{path.name}: {len(report['accepted'])} shipped, {len(report['draft'])} drafts, "
          f"{len(report['kept'])} left as they were, {len(report['rejected'])} rejected"
          + (f"; reviewed by {reviewed_by}" if reviewed_by else ""))
    if report["rejected"] and not args.skip_invalid:
        print("Nothing was written. Correct the rejected translations, or use --skip-invalid.")
        sys.exit(1)
    if not args.dry_run:
        tslib.write_catalog(path, language, sources, result)
    if report["rejected"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
