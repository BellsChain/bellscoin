#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check the translation catalogs. Works offline and changes nothing.

Exit code 1 if there is an error. Checked for every catalog: that it is
well-formed, registered in the build, in line with the English source, and for
every shipped translation the placeholders, plural forms, HTML tags, names
that must stay, and names of the upstream project. Drafts are not shipped and
not checked.

    validate.py                 every catalog
    validate.py -l ru -l de     these languages
    validate.py --warnings      also what a translator should look at
    validate.py --demote        turn shipped translations with an error into drafts
    validate.py --lrelease P    also compile every catalog with Qt's lrelease at path P
"""

import argparse
import collections
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import tslib


def registration(project, languages):
    """Every catalog must be listed for the build and for the resources of the program, and nothing else."""
    errors = []
    prefix = re.escape(project.prefix)
    files = {f"{project.prefix}{language}.ts" for language in languages} | {project.source_path.name}
    listed = set(re.findall(rf"^\s*({prefix}[^\s)]+\.ts)\s*$", project.cmake_list.read_text(encoding="utf8"), re.MULTILINE))
    for name in sorted(files - listed):
        errors.append(f"{name} is not listed in {project.cmake_list.name}")
    for name in sorted(listed - files):
        errors.append(f"{project.cmake_list.name} lists {name}, which does not exist")
    # The program asks the resources for a language by its alias.
    pairs = re.findall(rf"<file alias=\"([^\"]*)\">locale/({prefix}[^<]+)\.qm</file>", project.resource_file.read_text(encoding="utf8"))
    aliases = collections.Counter(alias for alias, _ in pairs)
    for alias, count in sorted(aliases.items()):
        if count > 1:
            errors.append(f"{project.resource_file.name} has the alias \"{alias}\" {count} times")
    for alias, name in pairs:
        if name != project.prefix + alias:
            errors.append(f"{project.resource_file.name}: the alias \"{alias}\" stands for {name}.qm: it must be the language of the file")
    for name, count in sorted(collections.Counter(name for _, name in pairs).items()):
        if count > 1:
            errors.append(f"{project.resource_file.name} lists {name}.qm {count} times")
    resources = {name + ".ts" for _, name in pairs}
    for name in sorted(files - resources):
        errors.append(f"{name} is not listed in {project.resource_file.name}")
    for name in sorted(resources - files):
        errors.append(f"{project.resource_file.name} lists {name}, which does not exist")
    for language in languages:
        if language not in project.languages:
            errors.append(f"{project.prefix}{language}.ts: the language is not in languages.json")
    for language in sorted(set(project.languages) - set(languages) - {project.source_language}):
        errors.append(f"languages.json has {language}, which has no catalog")
    if project.source_language not in project.languages:
        errors.append(f"languages.json does not have the source language {project.source_language}")
    return errors


def short(src):
    text = src.source.replace("\n", "\\n")
    return f"{src.context}: {text[:70]}{'…' if len(text) > 70 else ''}"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-l", "--language", action="append", help="check only this language (may be repeated)")
    parser.add_argument("--warnings", action="store_true", help="print the warnings as well")
    parser.add_argument("--demote", action="store_true", help="make shipped translations that have an error drafts, and write the catalogs")
    parser.add_argument("--lrelease", help="path of Qt's lrelease: compile every catalog with it")
    args = parser.parse_args()

    project = tslib.Project()
    # Existing exact translations predate the reviewer rule. This frozen
    # inventory grants no exemption to edits, drafts or other languages.
    legacy = set((tslib.HERE / "legacy-sensitive.txt").read_text(encoding="utf8").split())
    reviews = tslib.load_json(tslib.HERE / "reviews.json")
    errors = []
    warnings = []
    by_code = collections.Counter()

    try:
        sources = tslib.load_source(project.source_path)
        english, _ = tslib.load_catalog(project.source_path)
    except tslib.Problem as e:
        sys.exit(f"error: {e}")
    if sources != tslib.sort_sources(sources):
        errors.append(f"{project.source_path.name}: not sorted: run update-source.py")
    for path, widget, key, problem in tslib.form_shortcut_problems(project.root, project.code_dirs):
        reason = ("is a text for translators: give it notr=\"true\"" if problem == "translatable" else
                  "is lost when Qt sets the text of the widget: set the key in the code, after setupUi()")
        errors.append(f"{path.relative_to(project.root)}: the shortcut {key} of {widget} {reason}")
    # The English file is a catalog as well: its entries are shipped, and its
    # plural forms are what a user of the English program reads.
    for src in sources:
        if tslib.KEY_SEQUENCE.fullmatch(src.source):
            # A translated key ("Strg+W") works only where Qt's own translation of the language is
            # loaded, which the program does not ship everywhere, and a typing error disables the key.
            errors.append(f"{project.source_path.name}: a keyboard shortcut as a text for translators: {short(src)}: "
                          "give the key in the code (Qt::CTRL | Qt::Key_W), or notr=\"true\" in a form")
        entry = english.get(src.key)
        if entry is None:
            if src.numerus:
                errors.append(f"{project.source_path.name}: no English plural forms for {short(src)}")
            continue
        if not entry.finished:
            # lrelease leaves it out: the reader would see the text of the code, "%n block(s)".
            errors.append(f"{project.source_path.name}: the English entry is marked as unfinished: {short(src)}: run update-source.py")
        for code, text in tslib.check(project, project.source_language, src, entry.forms)[0]:
            by_code[code] += 1
            errors.append(f"{project.source_path.name}: [{code}] {short(src)}: {text}")
    if tslib.read_language(project.source_path) != project.source_language:
        errors.append(f"{project.source_path.name}: declares the language '{tslib.read_language(project.source_path)}'")
    by_key = {src.key: src for src in sources}

    present = project.catalog_languages()
    errors.extend(registration(project, present))
    languages = args.language or present
    for language in languages:
        if language not in present:
            sys.exit(f"error: no catalog for language {language}")
        if language == project.source_language:
            sys.exit(f"error: {language} is the source language; it is checked in every run")

    for language in languages:
        if language not in project.languages:
            continue
        path = project.catalog_path(language)
        name = path.name
        try:
            entries, duplicates = tslib.load_catalog(path)
            declared = tslib.read_language(path)
        except tslib.Problem as e:
            errors.append(str(e))
            continue
        if declared != language:
            errors.append(f"{name}: declares the language '{declared}'")
        for key in duplicates:
            errors.append(f"{name}: message twice: {key[0]}: {key[1][:70]!r}")
        stale = [key for key in entries if key not in by_key]
        if stale:
            errors.append(f"{name}: {len(stale)} entries for strings that are not in the English source: run update-source.py")
        demoted = 0
        shipped = 0
        for key, entry in entries.items():
            src = by_key.get(key)
            if src is None or not entry.finished:
                continue
            shipped += 1
            found, hints = tslib.check(project, language, src, entry.forms)
            if project.is_sensitive(src):
                digest = tslib.fingerprint(language, src.key, entry)
                review = reviews.get(tslib.review_key(language, src), {})
                if digest[:32] not in legacy and not (isinstance(review, dict) and tslib.reviewer(review.get("reviewer"))
                                                     and review.get("sha256") == digest):
                    found.append(("review", f"{src.id}: no review for this text, submit a draft or use apply.py --reviewed-by"))
            for code, text in found:
                by_code[code] += 1
                errors.append(f"{name}: [{code}] {short(src)}: {text}")
            for code, text in hints:
                warnings.append(f"{name}: [{code}] {short(src)}: {text}")
            if found and args.demote:
                entry.finished = False
                demoted += 1
        if args.demote and demoted:
            tslib.write_catalog(path, language, sources, entries)
            print(f"{name}: {demoted} translations are now drafts")
        elif not stale and not duplicates:
            with tempfile.TemporaryDirectory() as scratch:
                canonical = Path(scratch) / name
                tslib.write_catalog(canonical, language, sources, entries)
                if canonical.read_bytes() != path.read_bytes():
                    errors.append(f"{name}: not in the form that the tools write: run update-source.py")
        minimum = project.languages[language].get("min_coverage")
        if minimum is not None and 100 * shipped < minimum * len(sources):
            errors.append(f"{name}: {100 * shipped / len(sources):.1f}% translated, languages.json asks for {minimum}%")

    if args.lrelease:
        with tempfile.TemporaryDirectory() as scratch:
            for language in languages + [project.source_language]:
                path = project.catalog_path(language)
                run = subprocess.run([args.lrelease, "-silent", "-nounfinished", str(path), "-qm", str(Path(scratch) / "out.qm")],
                                     capture_output=True, text=True)
                if run.returncode != 0:
                    errors.append(f"{path.name}: lrelease failed: {(run.stderr or run.stdout).strip()[:200]}")

    if args.demote:
        return
    if args.warnings:
        for line in warnings:
            print("warning:", line)
    for line in errors:
        print("error:", line)
    summary = ", ".join(f"{count} {code}" for code, count in sorted(by_code.items()))
    print(f"{len(languages)} catalogs, {len(sources)} messages: {len(errors)} errors{' (' + summary + ')' if summary else ''}, "
          f"{len(warnings)} warnings{'' if args.warnings or not warnings else ' (shown with --warnings)'}")
    if errors:
        sys.exit(1)


if __name__ == "__main__":
    main()
