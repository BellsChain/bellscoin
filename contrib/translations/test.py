#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Tests of the translation tools. Run by test/lint/lint-translations.py."""

import hashlib
import json
import shutil
import subprocess
import sys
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
    "sensitive": {"contexts": ["Passphrase"], "patterns": ["encrypt", "quantum", "\\blos[est]"]},
}
LANGUAGES = {
    "en": {"name": "English", "plural_examples": [[1], [0, 2, 3, 100]], "scripts": ["LATIN"]},
    "de": {"name": "German", "plural_examples": [[1], [0, 2, 3, 100]], "scripts": ["LATIN"]},
    "ru": {"name": "Russian", "plural_examples": [[1, 21, 31], [2, 3, 4, 22], [0, 5, 6, 11]], "inherited_plural_forms": {"count": 4, "qt_forms": [0, 1, 2]},
           "scripts": ["CYRILLIC"]},
    "ar": {"name": "Arabic", "plural_examples": [[0], [1], [2], [3, 4, 5], [11, 12, 13], [100, 101, 102]], "scripts": ["ARABIC"]},
    "km": {"name": "Khmer", "plural_examples": [[1], [0, 2, 3, 100]], "scripts": ["KHMER"]},
    "cs": {"name": "Czech", "plural_examples": [[1], [2, 3, 4], [0, 5, 6, 100]], "inherited_plural_forms": {"count": 4, "qt_forms": [0, 1, 3]},
           "scripts": ["LATIN"]},
    "fr": {"name": "French", "plural_examples": [[0, 1], [2, 3, 4, 100]], "inherited_plural_forms": {"count": 3, "qt_forms": [0, 2]},
           "scripts": ["LATIN"]},
    "tr": {"name": "Turkish", "plural_examples": [[0, 1, 2, 100]], "inherited_plural_forms": {"count": 2, "qt_forms": [1]},
           "scripts": ["LATIN"]},
}
GLOSSARY = {"preserve": ["Bells", "BEL", "bells:"], "upstream_names": ["bitcoin", "биткоин"], "terms": [],
            "latin_names": ["Bech32m", "Bech32", "SegWit", "Taproot"]}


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
        # Conversions with a position may change their order, and nothing else.
        src = source("core", "%1$s=%2$s is given twice")
        self.assertEqual(self.errors(src, "%1$s=%2$s doppelt"), [])
        self.assertEqual(self.errors(src, "doppelt: %2$s für %1$s"), [])
        self.assertEqual(self.errors(src, "%1=%2$s doppelt"), ["placeholder"])
        self.assertEqual(self.errors(src, "%1$s=%2$d doppelt"), ["placeholder"])
        self.assertEqual(self.errors(src, "%1$s=%1$s doppelt"), ["placeholder"])
        # A width is not an argument of Qt.
        self.assertEqual(self.errors(source("core", "Block %02d"), "Block %02d"), [])
        self.assertEqual(self.errors(source("core", "Block %02d"), "Block %2d"), ["placeholder"])
        # In a text of the GUI, %1 is an argument also before a letter.
        self.assertEqual(self.errors(source("Gui", "%1s ago"), "vor %1s"), [])
        self.assertEqual(self.errors(source("Gui", "%1s ago"), "vor s"), ["placeholder"])
        self.assertEqual(self.errors(source("Gui", "%1s ago"), "vor %1 Sek."), [])

    def test_digits(self):
        for context, argument in (("Gui", "%1"), ("core", "%02d"), ("core", "%1$s"), ("core", "%s")):
            src = source(context, "Version " + argument)
            self.assertEqual(self.errors(src, "Version 1" + argument), ["placeholder-digit"])
        self.assertEqual(self.errors(source("core", "%d"), "%d2"), ["placeholder-digit"])
        self.assertEqual(self.errors(source("core", "v2%s"), "v2%s"), [])
        self.assertEqual(self.errors(source("Gui", "%1%2"), "%1%2"), [])
        self.assertEqual(self.errors(source("Gui", "%n day(s)", numerus=True), "1%n Tag", "%n Tage"), ["placeholder-digit"])

    def test_scripts_of_variants(self):
        project = tslib.Project()
        for lang in ("sr@latin", "sr@ijekavianlatin", "kk@latin", "uz@Latn"):
            self.assertTrue(project.wrong_script(lang, "Копирај"))
            self.assertFalse(project.wrong_script(lang, "PSBT"))
        self.assertTrue(project.wrong_script("uz@Cyrl", "Lotin yozuvidagi matn"))

    def test_payment_review(self):
        project = tslib.Project()
        # Real payment summaries, create/review prompts, fee bump and signing warnings.
        ids = {"19e442ef7c1e", "2f778e7e4b2a", "c272549eb730", "900dbfe2a888",
               "ae424a446c99", "164cd5ee3e3a", "d3f1d0e28e28", "28e811db3023",
               "7a93e589ad5a", "d59f555f75e5", "28dd57200c20", "069f0698b1f5"}
        sensitive = {src.id for src in tslib.load_source(project.source_path) if project.is_sensitive(src)}
        self.assertFalse(ids - sensitive)

    def test_frozen_inventory(self):
        # Never refresh this list to accommodate a change. Record a named review.
        inventory = (tslib.HERE / "legacy-sensitive.txt").read_text(encoding="utf8")
        self.assertEqual(hashlib.sha256(inventory.encode()).hexdigest(),
                         "128cb61dc3aa7b681e3059bbd3db5c1cb489f3d0caf849ad4887caeffe6f1b73")

    def test_plural_forms(self):
        src = source("Gui", "%n block(s)", numerus=True)
        self.assertEqual(self.errors(src, "%n Block", "%n Blöcke"), [])
        self.assertEqual(self.errors(src, "Ein Block", "%n Blöcke"), [])  # a form may leave %n out
        self.assertEqual(self.errors(src, "%n Blöcke"), ["plural"])
        self.assertEqual(self.errors(src, "%n блок", "%n блока", "%n блоков", language="ru"), [])
        # The number of Qt and no other, also not the one of the inherited catalogs.
        self.assertEqual(self.errors(src, "%n блок", "%n блока", "%n блоков", "%n блока", language="ru"), ["plural"])
        self.assertEqual(self.errors(src, "%n bloc", "%n blocs", "%n autres blocs", language="fr"), ["plural"])
        self.assertEqual(self.errors(src, "%n bloc", "%n blocs", language="fr"), [])
        self.assertEqual(self.errors(src, "%n блок", "%n блока", language="ru"), ["plural"])
        self.assertEqual(self.errors(src, "%n Block", ""), ["empty"])
        self.assertEqual(self.errors(source("Gui", "Blocks"), "%n Blöcke"), ["placeholder"])
        self.assertEqual(self.errors(source("Gui", "Blocks"), "a", "b"), ["plural"])
        # Fewer forms than Qt has: Qt would show the English text for the others.
        self.assertEqual(self.errors(src, "%n ថ្ងៃ", language="km"), ["plural"])

    def test_number_in_plural_forms(self):
        src = source("Gui", "%n day(s)", numerus=True)
        # Only a form that Qt uses for one number may spell the number out.
        self.assertEqual(self.errors(src, "Ein Tag", "%n Tage"), [])
        self.assertEqual(self.errors(src, "Ein Tag", "Tage"), ["placeholder"])
        self.assertEqual(self.errors(src, "%n Tag", "viele Tage"), ["placeholder"])
        # The first form of Russian is used for 1, 21, 31, ...
        self.assertEqual(self.errors(src, "Один день", "%n дня", "%n дней", language="ru"), ["placeholder"])
        self.assertEqual(self.errors(src, "%n день", "%n дня", "%n дней", language="ru"), [])
        # %Ln is the number as the locale writes it.
        self.assertEqual(self.errors(src, "%Ln Tag", "%Ln Tage"), [])
        arabic = ["لا أيام", "يوم واحد", "يومان", "%n أيام", "%n يوماً", "%n يوم"]
        self.assertEqual(self.errors(src, *arabic, language="ar"), [])
        # A percent sign of another script, or a space after it: Qt shows it as it is.
        for wrong in ("\u066an يوم", "\uff05n يوم", "% n يوم"):  # Arabic and fullwidth percent signs
            found = tslib.check(self.project, "ar", src, arabic[:5] + [wrong])[0]
            self.assertEqual([code for code, _ in found], ["placeholder"])
            self.assertIn("percent sign of another script", found[0][1])
        self.assertEqual(self.errors(source("Gui", "Copy %1"), "نسخ \u066a1 من العناصر", language="ar"), ["placeholder"])
        # Also in a form that may leave the number out: the reader would see the sign and the letter.
        self.assertEqual(self.errors(src, "\uff05n Tag", "%n Tage"), ["placeholder"])
        self.assertEqual(self.errors(src, "% n Tag", "%n Tage"), ["placeholder"])
        # A percent sign in a text without that argument is a percent sign.
        self.assertEqual(self.errors(source("Gui", "Done: %1"), "Fertig: %1 von 100 % n. Chr."), [])

    def test_inherited_plural_forms(self):
        # The forms of the service that the catalogs came from, and which of them Qt has.
        fit = self.project.fit_plural
        self.assertEqual(fit("ru", ["one", "few", "many", "other"]), ["one", "few", "many"])
        self.assertEqual(fit("cs", ["one", "few", "many", "other"]), ["one", "few", "other"])
        self.assertEqual(fit("fr", ["one", "many", "other"]), ["one", "other"])
        self.assertEqual(fit("tr", ["one", "other"]), ["other"])
        self.assertEqual(fit("cs", ["one", "few", "other"]), ["one", "few", "other"])  # as Qt has it: stays
        self.assertEqual(fit("de", ["one", "other"]), ["one", "other"])
        src = source("A", "%n block(s)", numerus=True)
        entries, counts = tslib.sync(self.project, "cs", [src], {src.key: tslib.Entry(["%n blok", "%n bloky", "%n bloku", "%n bloků"], True)})
        self.assertEqual(entries, {src.key: tslib.Entry(["%n blok", "%n bloky", "%n bloků"], True)})
        self.assertEqual(counts["plural forms fitted to Qt"], 1)
        self.assertEqual(tslib.sync(self.project, "cs", [src], entries)[0], entries)

    def test_script(self):
        src = source("Gui", "Send coins to the address")
        self.assertEqual(self.errors(src, "Отправить монеты на адрес", language="ru"), [])
        self.assertEqual(self.errors(src, "Envoyer des pièces à l'adresse", language="ru"), ["script"])
        self.assertEqual(self.errors(src, "Send coins to the address", language="ru"), ["script"])
        self.assertEqual(self.errors(src, "Отправить монеты на адрес", language="de"), ["script"])
        # Names of options and programs stay in Latin letters; a short text is not judged.
        self.assertEqual(self.errors(source("core", "Cannot set -peerblockfilters without -blockfilterindex."),
                                     "Нельзя задать -peerblockfilters без -blockfilterindex.", language="ru"), [])
        self.assertEqual(self.errors(source("Gui", "IP/Netmask"), "IP/Netmask", language="ru"), [])
        self.assertEqual(self.errors(source("Gui", "Date"), "Dato", language="ru"), [])  # too short to judge
        # Names that the glossary lists as Latin in every language do not count.
        self.assertEqual(self.errors(source("Gui", "Bech32m (Taproot)"), "Bech32m (Taproot)", language="ru"), [])
        self.assertEqual(self.errors(source("Gui", "Bech32 (SegWit)"), "Bech32 (SegWit)", language="ru"), [])
        self.assertEqual(self.errors(source("Gui", "Bech32m (Taproot)"), "Bech32m (Taproot) address format", language="ru"), ["script"])

    def test_key_sequence(self):
        for text in ("Ctrl+W", "Alt+A", "Ctrl+Shift+F6", "Ctrl++", "Ctrl+_"):
            self.assertTrue(tslib.KEY_SEQUENCE.fullmatch(text), text)
        for text in ("Press Ctrl+W to close", "Alt", "Onion", "+"):
            self.assertFalse(tslib.KEY_SEQUENCE.fullmatch(text), text)

    def test_form_shortcuts(self):
        form = ('<ui version="4.0"><widget class="QDialog" name="D">'
                '<widget class="QPushButton" name="hide"><property name="shortcut"><string>Esc</string></property></widget>'
                '<widget class="QPushButton" name="clear"><property name="shortcut">\n <string notr="true">Ctrl+L</string>\n</property></widget>'
                "<widget class='QPushButton' name='paste'><property name='shortcut'><string  notr='false' >Alt+P</string></property></widget>"
                '<widget class="QPushButton" name="none"><property name="shortcut"><string/></property>'
                '<property name="text"><string>Esc</string></property></widget>'
                '<widget class="QPushButton" name="close"><property name="text"><string>Hide</string></property>'
                '<property name="shortcut"><string notr="true">Esc</string></property></widget>'
                '<widget class="QToolButton" name="book"><property name="text"><string/></property>'
                '<property name="shortcut"><string notr="true">Alt+A</string></property></widget>'
                '<action name="act"><property name="shortcut"><string>Ctrl+Q</string></property></action>'
                '<action name="safe"><property name="text"><string>Exit</string></property>'
                '<property name="shortcut"><string notr="true">Ctrl+Q</string></property></action>'
                '</widget></ui>')
        with tempfile.TemporaryDirectory() as directory:
            forms = Path(directory) / "src" / "forms"
            forms.mkdir(parents=True)
            (forms / "a.ui").write_text(form, encoding="utf-8")
            self.assertEqual(tslib.form_shortcut_problems(directory, ["src"]),
                             [(forms / "a.ui", "hide", "Esc", "translatable"), (forms / "a.ui", "paste", "Alt+P", "translatable"),
                              (forms / "a.ui", "close", "Esc", "text"), (forms / "a.ui", "act", "Ctrl+Q", "translatable")])

    def test_sensitive(self):
        self.assertTrue(self.project.is_sensitive(source("Gui", "You will lose your coins")))
        self.assertTrue(self.project.is_sensitive(source("Gui", "&Encrypt Wallet…")))
        self.assertTrue(self.project.is_sensitive(source("Passphrase", "OK")))
        # The mark of a keyboard shortcut does not make a word.
        self.assertFalse(self.project.is_sensitive(source("Gui", "C&lose")))
        self.assertFalse(self.project.is_sensitive(source("Gui", "Copy address")))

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

        # A rule changed the text and nobody read the result: not shipped for a sensitive message.
        sensitive = [source("A", "Encrypt your bells")]
        old_sensitive = {("A", "Encrypt your bitcoins", ""): tslib.Entry(["Verschlüssele deine Bitcoins"], True)}
        self.assertEqual(tslib.sync(self.project, "de", sensitive, old_sensitive)[0],
                         {sensitive[0].key: tslib.Entry(["Verschlüssele deine Bells"], False)})
        # In the English file the text is the one of the code.
        self.assertEqual(tslib.sync(self.project, "en", sensitive, {("A", "Encrypt your bitcoins", ""): tslib.Entry(["Encrypt your bitcoins"], True)})[0],
                         {sensitive[0].key: tslib.Entry(["Encrypt your bells"], True)})
        # A line of a carried translation does not end in a space.
        lines = [source("A", "Your Bells\naddress")]
        self.assertEqual(tslib.sync(self.project, "de", lines, {("A", "Your Bitcoin\naddress", ""): tslib.Entry(["Deine Bitcoin \nAdresse"], True)})[0],
                         {lines[0].key: tslib.Entry(["Deine Bells\nAdresse"], True)})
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
        # Spaces are not the name of a reviewer, and neither is a value that is not a text.
        for no_name in ("   ", True, 1, ["A. Person"], "123", None):
            self.assertEqual(merge([(sensitive.id, sensitive.source, ["Wallet verschlüsseln"])], reviewed_by=no_name)[1], {"draft": 1})
        self.assertEqual(tslib.reviewer("  A.  Person "), "A. Person")

        result, report = merge([(sensitive.id, sensitive.source, ["Wallet verschlüsseln"]), (asked.id, asked.source, ["Nochmal"])],
                               reviewed_by="A. Person")
        self.assertEqual(report, {"accepted": 2})
        self.assertEqual(result[sensitive.key], tslib.Entry(["Wallet verschlüsseln"], True))
        self.assertEqual(result[asked.key], tslib.Entry(["Nochmal"], True))


class CommandTests(unittest.TestCase):
    """Run the actual commands on a tiny, isolated two-language project."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.tools = self.root / "contrib" / "translations"
        self.tools.mkdir(parents=True)
        for name in ("tslib", "prepare", "apply", "import-catalogs", "validate"):
            shutil.copyfile(tslib.HERE / f"{name}.py", self.tools / f"{name}.py")
        languages = {code: LANGUAGES[code] for code in ("en", "de")}
        for name, data in (("project", PROJECT), ("glossary", GLOSSARY), ("reviews", {}), ("languages", {"languages": languages})):
            (self.tools / f"{name}.json").write_text(json.dumps(data), encoding="utf8")
        (self.tools / "legacy-sensitive.txt").write_text("", encoding="utf8")
        self.project = tslib.Project(self.root, PROJECT, LANGUAGES, GLOSSARY)
        self.project.locale_dir.mkdir()
        self.project.cmake_list.write_text("app_en.ts\napp_de.ts\n", encoding="utf8")
        self.project.resource_file.write_text(''.join(f'<file alias="{lang}">locale/app_{lang}.qm</file>' for lang in ("en", "de")),
                                              encoding="utf8")
        self.sources = [source("Gui", "Copy"), source("Gui", "Encrypt"), source("Gui", "Open")]
        self.path = self.project.catalog_path("de")
        self.batch = self.root / "de.json"
        self.full = self.root / "de.ts"
        tslib.write_full(self.project.source_path, "en", self.sources, {}, 2)
        self.entries = {self.sources[0].key: tslib.Entry(["Kopieren"], True),
                        self.sources[1].key: tslib.Entry(["Verschlüsseln"], False)}
        tslib.write_catalog(self.path, "de", self.sources, self.entries)

    def command(self, *args, error=None):
        run = subprocess.run([sys.executable, "-B", self.tools / (args[0] + ".py"), *args[1:]], cwd=self.root,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf8")
        self.assertEqual(run.returncode, 1 if error else 0, run.stdout)
        if error:
            self.assertIn(error, run.stdout)

    def test_import(self):
        upstream = self.root / self.path.name
        offers = {src.key: tslib.Entry(["Angebot"], True) for src in self.sources}
        tslib.write_catalog(upstream, "de", self.sources, offers)
        for _ in range(2):
            self.command("import-catalogs", self.root, "-l", "de", "--reviewed-by", "Reviewer")
            self.assertEqual(tslib.read_unique(self.path), {**self.entries, self.sources[2].key: tslib.Entry(["Angebot"], True)})
        tslib.write_catalog(upstream, "de", self.sources * 2, offers)
        self.command("import-catalogs", self.root, error="duplicate message")

    def test_linguist(self):
        self.command("prepare", "-l", "de", "--format", "ts", "-o", self.full)
        exported = self.full.read_text(encoding="utf8")
        self.entries[self.sources[0].key].forms = ["Neu"]
        tslib.write_catalog(self.path, "de", self.sources, self.entries)
        before = self.path.read_bytes()
        self.command("apply", "--ts", self.full)
        self.assertEqual(self.path.read_bytes(), before)
        self.full.write_text(exported.replace("Kopieren", "Alt"), encoding="utf8")
        self.command("apply", "--ts", self.full, "--skip-invalid", error="changed since export")
        self.assertEqual(self.path.read_bytes(), before)
        tslib.write_full(self.full, "de", self.sources * 2, self.entries, 2, export=True)
        self.command("apply", "--ts", self.full, error="duplicate message")
        self.full.write_text(exported.replace(' type="unfinished"', ''), encoding="utf8")
        self.command("apply", "--ts", self.full)
        self.assertEqual(self.path.read_bytes(), before)
        self.command("apply", "--ts", self.full, "--reviewed-by", "Reviewer")
        self.assertTrue(tslib.read_unique(self.path)[self.sources[1].key].finished)
        self.command("validate")

    def test_batch_conflict(self):
        self.command("prepare", "-l", "de", "-o", self.batch)
        batch = tslib.load_json(self.batch)
        messages = batch["messages"]
        for item in messages:
            item["translation"] = "Text"
        batch["messages"] = messages * 2
        self.batch.write_text(json.dumps(batch), encoding="utf8")
        self.command("apply", self.batch, "--skip-invalid", error="duplicate message ID")
        self.assertEqual(tslib.read_unique(self.path), self.entries)
        batch["messages"] = messages
        self.batch.write_text(json.dumps(batch), encoding="utf8")
        self.entries[self.sources[2].key] = tslib.Entry(["Neu"], True)
        tslib.write_catalog(self.path, "de", self.sources, self.entries)
        self.command("apply", self.batch, error="changed since export")
        self.assertEqual(tslib.read_unique(self.path), self.entries)

    def test_review(self):
        draft = self.path.read_text(encoding="utf8")
        self.path.write_text(draft.replace(' type="unfinished"', ''), encoding="utf8")
        self.command("validate", error="no review")
        self.path.write_text(draft, encoding="utf8")
        self.command("prepare", "-l", "de", "--fill-drafts", "-o", self.batch)
        batch = tslib.load_json(self.batch)
        batch["reviewed_by"] = "Ignored"
        self.batch.write_text(json.dumps(batch), encoding="utf8")
        self.command("apply", self.batch)
        self.assertEqual(tslib.read_unique(self.path), self.entries)
        self.command("apply", self.batch, "--reviewed-by", "Reviewer", "--dry-run")
        self.assertEqual(tslib.load_json(self.tools / "reviews.json"), {})
        self.command("apply", self.batch, "--reviewed-by", "Reviewer")
        self.command("validate")
        self.path.write_text(self.path.read_text(encoding="utf8").replace("Verschlüsseln", "Anders"), encoding="utf8")
        self.command("validate", error="no review")


if __name__ == "__main__":
    unittest.main()
