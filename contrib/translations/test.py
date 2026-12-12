#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Tests of the translation tools. Run by test/lint/lint-translations.py."""

import tempfile
import unittest
from pathlib import Path

import tslib

PROJECT = {
    "locale_dir": "locale",
    "catalog_prefix": "app_",
    "source_language": "en",
    "cmake_list": "locale/ts_files.cmake",
    "resource_file": "locale.qrc",
    "code_dirs": ["src"],
    "printf_contexts": ["core"],
    "renames": [["\\bBITCOINS?\\b", "BELLS"], ["\\b([Bb])itcoins?\\b(?! Core)", "\\1ells"]],
    "sensitive": {"contexts": ["Passphrase"], "patterns": ["encrypt", "quantum"]},
}
LANGUAGES = {
    "de": {"name": "German", "plural_forms": 2},
    "ru": {"name": "Russian", "plural_forms": 3, "inherited_plural_forms": 4},
}
GLOSSARY = {"preserve": ["Bells", "BEL", "bells:"], "upstream_names": ["bitcoin", "биткоин"], "terms": []}


def source(context, text, numerus=False, comment="", note=""):
    return tslib.Source(context, text, comment, note, numerus)


class Base(unittest.TestCase):
    def setUp(self):
        self.project = tslib.Project(root="/nonexistent", project=PROJECT, languages=LANGUAGES, glossary=GLOSSARY)

    def errors(self, src, *forms, language="de"):
        return [code for code, _ in tslib.check(self.project, language, src, list(forms))[0]]

    def warnings(self, src, *forms, language="de"):
        return [code for code, _ in tslib.check(self.project, language, src, list(forms))[1]]


class Checks(Base):
    def test_qt_arguments(self):
        src = source("Gui", "Copy %1 of %2")
        self.assertEqual(self.errors(src, "%2 von %1 kopieren"), [])  # the order is free
        self.assertEqual(self.errors(src, "%L1 von %2"), [])
        self.assertEqual(self.errors(src, "%1 kopieren"), ["placeholder"])
        self.assertEqual(self.errors(src, "%1 von %2 und %3"), ["placeholder"])
        self.assertEqual(self.errors(source("Gui", "Done"), "Zu 100 % fertig"), [])  # a lone % is text in the GUI

    def test_format_strings(self):
        src = source("core", "Error: %s at %d (100%%)")
        self.assertEqual(self.errors(src, "Fehler: %s bei %d (100%%)"), [])
        self.assertEqual(self.errors(src, "Fehler: %d bei %s (100%%)"), ["placeholder"])  # the order is not free
        self.assertEqual(self.errors(src, "Fehler: %s bei %d (100%)"), ["placeholder"])
        self.assertEqual(self.errors(source("core", "Done"), "Zu 100 % fertig"), ["placeholder"])
        # A text of the GUI with conversions only is a format string as well.
        self.assertEqual(self.errors(source("Gui", "Value %s"), "Wert"), ["placeholder"])

    def test_plural_forms(self):
        src = source("Gui", "%n block(s)", numerus=True)
        self.assertEqual(self.errors(src, "%n Block", "%n Blöcke"), [])
        self.assertEqual(self.errors(src, "Ein Block", "%n Blöcke"), [])  # a form may leave %n out
        self.assertEqual(self.errors(src, "%n Blöcke"), ["plural"])
        self.assertEqual(self.errors(src, "%n блок", "%n блока", "%n блоков", language="ru"), [])
        self.assertEqual(self.errors(src, "%n блок", "%n блока", "%n блоков", "%n блока", language="ru"), [])  # inherited
        self.assertEqual(self.errors(src, "%n блок", "%n блока", language="ru"), ["plural"])
        self.assertEqual(self.errors(src, "%n Block", ""), ["empty"])
        self.assertEqual(self.errors(source("Gui", "Blocks"), "%n Blöcke"), ["placeholder"])
        self.assertEqual(self.errors(source("Gui", "Blocks"), "a", "b"), ["plural"])

    def test_markup(self):
        src = source("Gui", "Wallet is <b>encrypted</b>.<br/>See <a href=\"https://example.org\">help</a>")
        good = "Wallet ist <b>verschlüsselt</b>.<br/>Siehe <a href=\"https://example.org\">Hilfe</a>"
        self.assertEqual(self.errors(src, good), [])
        self.assertEqual(self.warnings(src, good), [])
        self.assertEqual(self.errors(src, good.replace("</b>", "")), ["markup"])
        self.assertEqual(self.errors(src, good + "<i>x</i>"), ["markup"])
        self.assertEqual(self.errors(src, good.replace("example.org", "example.com")), ["markup"])
        plain = "Wallet ist verschlüsselt. Siehe Hilfe"
        self.assertEqual(self.errors(src, plain), [])
        self.assertEqual(self.warnings(src, plain), ["markup"])
        # A placeholder in angle brackets is not HTML.
        self.assertEqual(self.errors(source("core", "Use -proxy=<ip>"), "Nutze -proxy=<adresse>"), [])

    def test_names(self):
        self.assertEqual(self.errors(source("Gui", "Send to a Bells address"), "An eine Bells-Adresse senden"), [])
        self.assertEqual(self.errors(source("Gui", "Send to a Bells address"), "An eine Adresse senden"), ["preserve"])
        self.assertEqual(self.errors(source("Gui", "Open a bells: URI"), "Eine Bells-URI öffnen"), ["preserve"])
        self.assertEqual(self.errors(source("Gui", "Amount in BEL"), "Betrag in BEL"), [])
        self.assertEqual(self.errors(source("Gui", "A LABEL"), "Ein Etikett"), [])  # BEL inside a word is not the unit
        self.assertEqual(self.errors(source("Gui", "Send coins"), "Bitcoins senden"), ["upstream-name"])
        self.assertEqual(self.errors(source("Gui", "Send coins"), "Отправить биткоины", language="ru"), ["upstream-name"])
        # Where the English text names the upstream project, the translation may.
        self.assertEqual(self.errors(source("Gui", "Compatible with Bitcoin Core"), "Kompatibel mit Bitcoin Core"), [])

    def test_text(self):
        self.assertEqual(self.errors(source("Gui", "Send"), "  "), ["empty"])
        self.assertEqual(self.errors(source("Gui", "Send"), "Sen\x07den"), ["control"])
        self.assertEqual(self.warnings(source("Gui", "Send all the coins"), "Send all the coins"), ["same"])
        self.assertEqual(self.warnings(source("Gui", "OK"), "OK"), [])
        self.assertEqual(self.warnings(source("Gui", "Send"), "x" * 60), ["long"])


class Files(Base):
    def test_round_trip(self):
        sources = [
            source("B", "Text with <b>tags</b> & \"quotes\"", note="For the 'translator'"),
            source("A", "%n item(s)", numerus=True),
            source("A", "Same", comment="verb"),
            source("A", "Same", comment="adjective"),
            source("A", "Not translated"),
        ]
        entries = {
            sources[0].key: tslib.Entry(["Text mit <b>Tags</b> & \"Zitaten\""], True),
            sources[1].key: tslib.Entry(["%n Ding", "%n Dinge"], True),
            sources[2].key: tslib.Entry(["Gleichen"], False),
            sources[3].key: tslib.Entry(["Gleich"], True),
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "app_de.ts"
            tslib.write_catalog(path, "de", sources, entries)
            loaded, duplicates = tslib.load_catalog(path)
            self.assertEqual(loaded, entries)
            self.assertEqual(duplicates, [])
            self.assertEqual(tslib.read_language(path), "de")
            self.assertNotIn("Not translated", path.read_text(encoding="utf8"))
            again = Path(directory) / "again.ts"
            tslib.write_catalog(again, "de", sources, loaded)
            self.assertEqual(again.read_bytes(), path.read_bytes())

            # The form of lupdate holds every message and reads back the same.
            full = Path(directory) / "full.ts"
            tslib.write_full(full, "de", sources, entries, 2)
            self.assertEqual(tslib.load_source(full), sources)
            self.assertEqual(tslib.load_catalog(full)[0], entries)
            self.assertIn("&quot;quotes&quot;", full.read_text(encoding="utf8"))

    def test_sort(self):
        sources = [source("B", "x"), source("A", "b"), source("A", "B"), source("A", "a", comment="2"), source("A", "a", comment="1")]
        self.assertEqual([src.key for src in tslib.sort_sources(sources)],
                         [("A", "B", ""), ("A", "a", "1"), ("A", "a", "2"), ("A", "b", ""), ("B", "x", "")])

    def test_gone_and_broken(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "app_en.ts"
            path.write_text('<TS version="2.1" language="en"><context><name>A</name>'
                            '<message><source>old</source><translation type="vanished">olds</translation></message>'
                            '<message><source>new</source><translation type="unfinished"></translation></message>'
                            '<message><source>twice</source><translation>1</translation></message>'
                            '<message><source>twice</source><translation>2</translation></message>'
                            '</context></TS>', encoding="utf8")
            with self.assertRaises(tslib.Problem):
                tslib.load_source(path)  # a message twice
            entries, duplicates = tslib.load_catalog(path)
            self.assertEqual(list(entries), [("A", "twice", "")])
            self.assertEqual(duplicates, [("A", "twice", "")])
            self.assertEqual(list(tslib.load_catalog(path, gone=True)[0]), [("A", "old", "")])
            path.write_text("<TS><context>", encoding="utf8")
            with self.assertRaises(tslib.Problem):
                tslib.load_catalog(path)


class Workflow(Base):
    def test_carry(self):
        carry = self.project.rename, tslib.carry
        self.assertEqual(carry[0]("Send bitcoins to a Bitcoin address"), ("Send bells to a Bells address", 2))
        self.assertEqual(tslib.carry(self.project, "A Bitcoin address", ["Eine Bitcoin-Adresse"], "A Bells address"),
                         (["Eine Bells-Adresse"], True))
        # The name in another script or inflected: a translator has to look.
        self.assertEqual(tslib.carry(self.project, "A Bitcoin address", ["Биткоин-адрес"], "A Bells address"),
                         (["Биткоин-адрес"], False))
        self.assertEqual(tslib.carry(self.project, "A Bitcoin address", ["Adres Bitcoina"], "A Bells address"),
                         (["Adres Bitcoina"], False))
        self.assertEqual(tslib.carry(self.project, "A Bitcoin address", ["Adresse"], "A Bells address"), (["Adresse"], False))
        # Not the same text after the renames, or no rename at all.
        self.assertIsNone(tslib.carry(self.project, "A Bitcoin address", ["x"], "The Bells address"))
        self.assertIsNone(tslib.carry(self.project, "An address", ["x"], "An address"))
        upstream = "Bitcoin Core"  # the rules leave the name of the upstream project alone
        self.assertIsNone(tslib.carry(self.project, upstream, ["x"], "Bells Core"))

    def test_sync(self):
        sources = [source("A", "A Bells address"), source("A", "Kept"), source("A", "New"), source("B", "Your bells")]
        old = {
            ("A", "A Bitcoin address", ""): tslib.Entry(["Eine Bitcoin-Adresse"], True),
            ("A", "Kept", ""): tslib.Entry(["Behalten"], True),
            ("A", "Removed from the code", ""): tslib.Entry(["Entfernt"], True),
            ("B", "Your bitcoins", ""): tslib.Entry(["Deine Münzen"], True),
            ("C", "A Bitcoin address", ""): tslib.Entry(["Andere"], True),  # another context: not carried
        }
        entries, counts = tslib.sync(self.project, "de", sources, old)
        self.assertEqual(entries, {
            sources[0].key: tslib.Entry(["Eine Bells-Adresse"], True),
            sources[1].key: tslib.Entry(["Behalten"], True),
            sources[3].key: tslib.Entry(["Deine Münzen"], False),
        })
        self.assertEqual(dict(counts), {"carried": 1, "carried as draft": 1, "dropped": 2})
        # Running it on its own result changes nothing.
        self.assertEqual(tslib.sync(self.project, "de", sources, entries)[0], entries)

        # Two messages with the same text are told apart by their comment.
        sources = [source("A", "Bells", comment="the coin"), source("A", "Bells", comment="the network")]
        old = {("A", "Bitcoin", "the network"): tslib.Entry(["Bitcoin-Netz"], True)}
        entries, _ = tslib.sync(self.project, "de", sources, old)
        self.assertEqual(entries, {sources[1].key: tslib.Entry(["Bells-Netz"], True)})

    def test_merge(self):
        plain = source("Gui", "Copy %1")
        sensitive = source("Gui", "Encrypt the wallet")
        asked = source("Passphrase", "Repeat")
        sources = [plain, sensitive, asked]
        entries = {asked.key: tslib.Entry(["Wiederholen"], True)}

        def merge(items, reviewed_by=""):
            result, report = tslib.merge(self.project, "de", sources, entries, items, reviewed_by)
            return result, {outcome: len(found) for outcome, found in report.items()}

        self.assertTrue(self.project.is_sensitive(sensitive) and self.project.is_sensitive(asked))
        self.assertFalse(self.project.is_sensitive(plain))

        result, report = merge([(plain.id, plain.source, ["%1 kopieren"])])
        self.assertEqual(report, {"accepted": 1})
        self.assertEqual(result[plain.key], tslib.Entry(["%1 kopieren"], True))

        # An error keeps a translation out, whoever reviewed it.
        result, report = merge([(plain.id, plain.source, ["Kopieren"])], reviewed_by="A. Person")
        self.assertEqual(report, {"rejected": 1})
        self.assertNotIn(plain.key, result)

        # A batch that was made for another English source.
        self.assertEqual(merge([(plain.id, "Copy %2", ["%1 kopieren"])])[1], {"rejected": 1})
        self.assertEqual(merge([("0123456789ab", plain.source, ["%1 kopieren"])])[1], {"rejected": 1})

        # Sensitive and not reviewed: a draft, and a shipped translation is not replaced.
        result, report = merge([(sensitive.id, sensitive.source, ["Wallet verschlüsseln"]), (asked.id, asked.source, ["Nochmal"])])
        self.assertEqual(report, {"draft": 1, "kept": 1})
        self.assertEqual(result[sensitive.key], tslib.Entry(["Wallet verschlüsseln"], False))
        self.assertEqual(result[asked.key], tslib.Entry(["Wiederholen"], True))

        result, report = merge([(sensitive.id, sensitive.source, ["Wallet verschlüsseln"]), (asked.id, asked.source, ["Nochmal"])],
                               reviewed_by="A. Person")
        self.assertEqual(report, {"accepted": 2})
        self.assertEqual(result[sensitive.key], tslib.Entry(["Wallet verschlüsseln"], True))
        self.assertEqual(result[asked.key], tslib.Entry(["Nochmal"], True))


if __name__ == "__main__":
    unittest.main()
