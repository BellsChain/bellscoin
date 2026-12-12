#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Write a batch of the messages of a language that need a translator.

    prepare.py -l ru -o ru.json               what is not translated, and the drafts
    prepare.py -l ru --suspicious -o ru.json  also shipped translations with a warning
    prepare.py -l ru --limit 50 -o ru.json    the first 50 of them
    prepare.py -l ru --format ts -o ru.ts     the whole language as a file for Qt Linguist

The batch (JSON) gives for every message what a translator needs: the context
(the window or class the text belongs to), the note of the developer, where
the text is in the code, whether it has plural forms, a draft or a suggestion
if there is one, and translations of neighbouring messages for the choice of
words. The translator fills in "translation" and gives the file to apply.py.
instructions.md says how to translate.
"""

import argparse
import json
import sys
from pathlib import Path

import tslib

SUFFIXES = {".cpp", ".h", ".mm", ".ui"}


class Code:
    """Finds the files of the code that a text is in."""

    def __init__(self, project):
        self.project = project
        self.files = None

    def load(self):
        self.files = []
        for directory in self.project.code_dirs:
            for path in sorted((self.project.root / directory).rglob("*")):
                if path.suffix in SUFFIXES and path.is_file() and self.project.locale_dir not in path.parents:
                    self.files.append((str(path.relative_to(self.project.root)), path.read_text(encoding="utf8", errors="replace")))

    def where(self, source):
        if self.files is None:
            self.load()
        # A text can be split over several string literals: look for its longest plain piece.
        piece = max(source.replace('"', "\n").replace("\\", "\n").split("\n"), key=len)
        if len(piece) < 8 and piece != source:
            return []
        escaped = piece.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        found = [name for name, text in self.files
                 if (escaped if name.endswith(".ui") else piece) in text and "bitcoinstrings" not in name]
        return found[:3]


def memory(directory, language):
    """Entries of the same language in another tree, for instance in a checkout of the upstream project."""
    for path in sorted(Path(directory).glob(f"*_{language}.ts")):
        return tslib.load_catalog(path)[0]
    sys.exit(f"error: no catalog *_{language}.ts in {directory}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-l", "--language", required=True)
    parser.add_argument("-o", "--output", required=True, help="file to write")
    parser.add_argument("--format", choices=("json", "ts"), default="json")
    parser.add_argument("--limit", type=int, help="at most this many messages")
    parser.add_argument("--context", action="append", help="only messages of this context (may be repeated)")
    parser.add_argument("--sensitive", choices=("only", "skip"), help="only the sensitive messages, or all but them")
    parser.add_argument("--suspicious", action="store_true", help="also shipped translations that have a warning")
    parser.add_argument("--memory", help="directory with catalogs of another tree, to take suggestions from")
    parser.add_argument("--fill-drafts", action="store_true",
                        help="put each draft into \"translation\": for a reviewer who reads the drafts and corrects them")
    args = parser.parse_args()

    project = tslib.Project()
    language = args.language
    if language not in project.languages or language == project.source_language:
        sys.exit(f"error: {language} is not a language of languages.json")
    sources = tslib.load_source(project.source_path)
    path = project.catalog_path(language)
    entries = tslib.load_catalog(path)[0] if path.exists() else {}

    if args.format == "ts":
        tslib.write_full(args.output, language, sources, entries, project.plural_forms(language))
        print(f"{args.output}: {len(sources)} messages. Give the edited file to apply.py --ts.")
        return

    remembered = memory(args.memory, language) if args.memory else {}
    remembered_by_context = {}
    for key, entry in remembered.items():
        if entry.finished:
            remembered_by_context.setdefault(key[0], []).append((key, entry))
    code = Code(project)
    examples = {}
    for src in sources:
        entry = entries.get(src.key)
        if entry is not None and entry.finished and not src.numerus and len(examples.setdefault(src.context, [])) < 4:
            examples[src.context].append({"source": src.source, "translation": entry.forms[0]})
    # An inherited catalog can hold more plural forms than Qt has for the language.
    # lrelease ships the first ones, so these are the example.
    count = project.plural_forms(language)
    plural_example = next(({"source": src.source, "translation": entries[src.key].forms[:count]} for src in sources
                           if src.numerus and src.key in entries and entries[src.key].finished
                           and len(entries[src.key].forms) >= count), None)

    messages = []
    for src in sources:
        if args.context and src.context not in args.context:
            continue
        sensitive = project.is_sensitive(src)
        if args.sensitive and (args.sensitive == "only") != sensitive:
            continue
        entry = entries.get(src.key)
        item = {"id": src.id, "context": src.context, "source": src.source}
        if entry is not None and entry.finished:
            warnings = tslib.check(project, language, src, entry.forms)[1]
            if not (args.suspicious and warnings):
                continue
            item["shipped"] = entry.forms if src.numerus else entry.forms[0]
            item["warnings"] = [text for _, text in warnings]
        if src.comment:
            item["disambiguation"] = src.comment
        if src.extracomment:
            item["description"] = src.extracomment
        item["where"] = code.where(src.source)
        if src.numerus:
            item["plural_forms"] = project.plural_forms(language)
        if sensitive:
            item["sensitive"] = True
        if entry is not None and not entry.finished:
            item["draft"] = entry.forms if src.numerus else entry.forms[0]
        suggestion = remembered.get(src.key)
        if suggestion is None or not suggestion.finished:
            suggestion = None
            for key, other in remembered_by_context.get(src.context, ()):
                carried = tslib.carry(project, key[1], other.forms, src.source) if key[2] == src.comment else None
                if carried is not None:
                    suggestion = tslib.Entry(carried[0], True)
                    break
        if suggestion is not None:
            item["suggestion"] = suggestion.forms if src.numerus else suggestion.forms[0]
        item["translation"] = [None] * project.plural_forms(language) if src.numerus else None
        if args.fill_drafts and "draft" in item and (not src.numerus or len(entry.forms) == project.plural_forms(language)):
            item["translation"] = item["draft"]
        messages.append(item)
        if args.limit and len(messages) >= args.limit:
            break

    text = " ".join(item["source"] for item in messages).lower()
    glossary = []
    for term in project.terms:
        if any(part.strip().lower() in text for part in term["term"].split(",")):
            entry = {"term": term["term"], "policy": term["policy"], "note": term["note"]}
            if term.get("translations", {}).get(language):
                entry["translation"] = term["translations"][language]
            glossary.append(entry)
    batch = {
        "format": 1,
        "language": language,
        "language_name": project.languages[language]["name"],
        "plural_forms": project.plural_forms(language),
        "plural_forms_are_used_for": project.plural_examples(language),
        "instructions": "contrib/translations/instructions.md",
        "must_stay_as_written": project.preserve,
        "glossary": glossary,
        "examples_by_context": {context: items for context, items in examples.items()
                                if any(item["context"] == context for item in messages)},
        "plural_example": plural_example,
        "reviewed_by": "",
        "messages": messages,
    }
    with open(args.output, "w", encoding="utf8", newline="\n") as f:
        json.dump(batch, f, ensure_ascii=False, indent=2)
        f.write("\n")
    count = sum(1 for item in messages if item.get("sensitive"))
    print(f"{args.output}: {len(messages)} messages for {project.languages[language]['name']}, {count} of them sensitive")


if __name__ == "__main__":
    main()
