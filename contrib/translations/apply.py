#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Put the translations of a batch into the catalog of its language.

    apply.py ru.json                      a batch of prepare.py, filled in
    apply.py --ts ru.ts                   a file edited with Qt Linguist
    apply.py ru.json --reviewed-by NAME   NAME knows the language and has read the batch
    apply.py ru.json --dry-run            say what would happen, write nothing

Every translation is checked first (validate.py has the same checks). If one
has an error nothing is written, unless --skip-invalid is given: then the
others go in.

A translation of a sensitive message (wallet encryption, backups, irreversible
actions, post-quantum keys) is shipped only with --reviewed-by. The name is
given on the command line by the person who runs the tool; nothing in a file
stands for it. Without it the translation is kept in the catalog as a draft:
the base language or English is shown until review.

The language is the one that the file declares. If -l is given as well, it
must be the same: a file of one language does not go into the catalog of
another.
"""

import argparse
import sys
from pathlib import Path

import tslib


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("batch", nargs="?", help="batch file of prepare.py with translations filled in")
    parser.add_argument("--ts", help="a TS file: its finished translations are taken")
    parser.add_argument("-l", "--language", help="the language that the file must declare")
    parser.add_argument("--reviewed-by", default="", help="person who knows the language and has read these translations")
    parser.add_argument("--skip-invalid", action="store_true", help="leave out translations with an error and take the others")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if bool(args.batch) == bool(args.ts):
        parser.error("give a batch file or --ts FILE")

    project = tslib.Project()
    sources = tslib.load_source(project.source_path)
    reviewed_by = tslib.reviewer(args.reviewed_by)
    if args.reviewed_by.strip() and not reviewed_by:
        parser.error("--reviewed-by needs the name of a person")
    by_id = {src.id: src for src in sources}
    proposals = {}
    if args.ts:
        path = Path(args.ts)
        language = tslib.read_language(path)
        bases = {}
        incoming = tslib.read_unique(path, baselines=bases)
        by_key = {src.key: src for src in sources}
        for key, entry in incoming.items():
            if not entry.finished:
                continue
            if key not in by_key:
                raise tslib.Problem(f"obsolete source {key}, prepare a fresh file")
            proposals[by_key[key].id] = (key[1], entry.forms, bases[key])
    else:
        batch = tslib.load_json(args.batch)
        if not isinstance(batch, dict) or batch.get("format") != 2 or not isinstance(batch.get("messages"), list):
            raise tslib.Problem("expected a format 2 batch from prepare.py")
        language = batch.get("language")
        if not isinstance(language, str):
            raise tslib.Problem("missing or invalid language")
        seen = set()
        for message in batch["messages"]:
            if not isinstance(message, dict) or not isinstance(message.get("id"), str):
                raise tslib.Problem("missing or invalid message ID")
            ident = message["id"]
            if ident in seen:
                raise tslib.Problem(f"duplicate message ID: {ident}")
            seen.add(ident)
            translation = message.get("translation")
            forms = translation if isinstance(translation, list) else [translation]
            if any(form is not None and not isinstance(form, str) for form in forms):
                raise tslib.Problem(f"{ident}: expected text")
            if any(forms):
                proposals[ident] = (message.get("source"), [form or "" for form in forms], message.get("base"))
    if args.language and args.language != language:
        sys.exit(f"error: the file declares the language '{language}', not '{args.language}'")
    if language not in project.languages or language == project.source_language:
        sys.exit(f"error: '{language}' is not a language of languages.json")

    path = project.catalog_path(language)
    entries = tslib.read_unique(path) if path.exists() else {}
    items = []
    for ident, (text, forms, base) in proposals.items():
        src = by_id.get(ident)
        if src is None or src.source != text:
            raise tslib.Problem(f"{ident}: source changed, prepare a fresh batch")
        existing = entries.get(src.key)
        proposal = tslib.Entry(forms, True)
        if not base:
            raise tslib.Problem(f"{ident}: missing export fingerprint, prepare a fresh batch")
        # A full Linguist export repeats the original finished translations.
        # Ignore those even if the repository has changed in the meantime.
        if existing == proposal or tslib.fingerprint(language, src.key, proposal) == base:
            continue
        if tslib.fingerprint(language, src.key, existing) != base:
            raise tslib.Problem(f"{ident}: catalog changed since export, prepare again and reconcile the edits")
        items.append((ident, text, forms))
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
    if not args.dry_run and result != entries:
        tslib.save_merge(project, language, sources, result, report, reviewed_by)
    if report["rejected"]:
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except (tslib.Problem, ValueError, OSError) as error:
        sys.exit(f"error: {error}")
