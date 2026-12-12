#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Write what the GUI test needs to check the compiled catalogs.

    runtime-data.py --output FILE

Run by the build of the GUI tests (src/qt/test/translationtests.cpp). The
test loads every compiled catalog as the program does and compares what Qt
returns with this file: for every shipped message with plural forms the form
that Qt has to pick for each of the numbers in languages.json, a share of the
other shipped messages, and every draft, which must not be in the program.
"""

import argparse
import json

import tslib

EVERY = 20  # of the shipped messages without plural forms, every 20th is checked


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    project = tslib.Project()
    sources = tslib.load_source(project.source_path)
    languages = []
    for language in [project.source_language] + project.catalog_languages():
        entries, _ = tslib.load_catalog(project.catalog_path(language))
        examples = project.plural_examples(language)
        numerus = []
        plain = []
        drafts = []
        for position, src in enumerate(sources):
            entry = entries.get(src.key)
            if entry is None:
                continue
            if not entry.finished:
                drafts.append([src.context, src.source, src.comment, src.numerus])
            elif src.numerus:
                # lrelease ships as many forms as Qt has for the language.
                numerus.append([src.context, src.source, src.comment, entry.forms[:len(examples)]])
            elif position % EVERY == 0:
                plain.append([src.context, src.source, src.comment, entry.forms[0]])
        languages.append({"language": language, "examples": examples, "numerus": numerus, "plain": plain, "drafts": drafts})
    with open(args.output, "w", encoding="utf8", newline="\n") as f:
        json.dump({"languages": languages}, f, ensure_ascii=False, separators=(",", ":"))
        f.write("\n")


if __name__ == "__main__":
    main()
