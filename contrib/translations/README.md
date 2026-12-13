Translation tools
=================

Tools for the translation catalogs in `src/qt/locale/`. They need Python and
nothing else: no service, no account, no network.
[doc/translation_process.md](/doc/translation_process.md) describes the work
they are used for.

| File | Purpose |
|---|---|
| `update-source.py` | Sorts the English source file and fits every catalog to it. Run by the build target `translate` after it has extracted the texts of the code. |
| `import-catalogs.py` | Takes translations from the catalogs of another tree, such as the upstream project. |
| `prepare.py` | Writes the texts of a language that need a translator: a batch file (JSON), or a file for Qt Linguist. |
| `apply.py` | Puts translations into a catalog. The only way in besides editing the file. |
| `validate.py` | Checks every catalog. Run by `test/lint/lint-translations.py`. |
| `coverage.py` | Reports how much each language covers. |
| `runtime-data.py` | Writes what the GUI test `src/qt/test/translationtests.cpp` compares the compiled catalogs with. Run by the build. |
| `plural-examples.py` | Asks Qt which plural form it uses for which number: the `plural_examples` of `languages.json`. |
| `test.py` | Tests of the tools. Run by the same lint script. |
| `tslib.py` | Shared code: reading and writing TS files, and the checks. |
| `project.json` | Where the files are, the renames of the English text, and which texts are sensitive. |
| `languages.json` | The languages, the plural forms that Qt has for each, and the scripts each is written in. |
| `glossary.json` | Names that stay as written, names of the upstream project, and terms that are translated the same way everywhere. |
| `legacy-sensitive.txt` | Frozen fingerprints of previously shipped sensitive translations. Never refresh this file to pass lint. |
| `reviews.json` | Named reviews of new sensitive text, keyed by language and message ID. |
| `instructions.md` | How to translate. For people and for AI assistants. |

Principles
----------

- **A person or an assistant proposes translations; the tools decide what
  enters a catalog.** `apply.py` and `import-catalogs.py` run the checks of
  `validate.py` on every translation and refuse one that fails. Both refuse
  a file that declares another language than the catalog it is meant for.
- **Drafts are not shipped.** An entry marked as unfinished stays in the
  catalog for a translator or reviewer; the build leaves it out
  (`lrelease -nounfinished`). The base language or English is shown.
- **Sensitive texts need a reviewer.** A new translation of a text about
  wallet encryption, backups, irreversible actions, payments that are being
  confirmed or post-quantum keys is a draft until a person who knows the
  language has read it (`--reviewed-by` of `apply.py` and
  `import-catalogs.py`). This holds for every way in: also for a translation
  that comes from another tree, and for one that `update-source.py` carried
  over to a renamed text by rule.
- **The catalogs stay Qt TS files** in the form in which they were inherited,
  so that Qt Linguist works on them and differences stay small.

Returning work
--------------

Prepare a fresh export before editing. Format 2 JSON contains a `base` field
per message. Linguist exports put it in `<extra-bells-base>`. Each fingerprint
covers the language, message key and previous translation including its draft
status. Unchanged finished messages in a returned file are ignored. If another
editor changed the same target, re-export and reconcile both edits. Duplicate
messages and conflicts stop the batch even with `--skip-invalid`. Old exports
without fingerprints must be copied into a fresh export.

The CLI records an explicit review as the reviewer's name and the SHA-256
fingerprint of the accepted entry. Commit that file with the catalog. Lint
checks the same fingerprint even on hand-edited TS files. A review of one
text cannot approve different forms or another language. The frozen inventory
contains sorted 128-bit SHA-256 prefixes of unchanged, finished sensitive
entries retained from before the five-language update (fde99944f1). It does
not attest to their historical review. The inventory checksum is pinned in
`test.py`. Never add new translations to it. Review changes to the rules,
tests and reviewer records in the pull request.

What the checks cannot do
-------------------------

They find a translation that breaks the program or names the wrong coin. They
do not find one that is well-formed and wrong, and they do not find a text of
another language that is written in the same script. That is what the review
of the pull request and the rule for sensitive texts are for.

Plural forms
------------

Qt picks the plural form of a text with `%n` by rules of its own for each
language. `languages.json` has them as examples (`plural_examples`): for each
form, in the order of Qt, numbers that Qt uses it for. They come from Qt
itself (`plural-examples.py`, Qt 6.8.4). The GUI test uses them in every
build: for each shipped text with plural forms it asks Qt for these numbers
and compares, so a rule that is wrong here for a language shows there as soon
as the language has such a text with forms that differ.

The checks use them for two things. A translation must have as many forms as
Qt has for the language: with fewer, Qt shows the English text for the
others. And a form may leave out `%n` only if Qt uses it for one number
("One day"); a form for 21, 31 and 41 without the number is a wrong text.

Every entry of a catalog has the number of forms that Qt has for the
language, and no other number is accepted. The service that the inherited
catalogs came from had plural rules of its own (those of CLDR): for 27
languages more forms than Qt, and not always in the same meaning. For these,
`languages.json` says which of the inherited forms are the forms of Qt
(`inherited_plural_forms`: the `count` of the service and `qt_forms`, the
places of Qt's forms among them), and `update-source.py` and
`import-catalogs.py` rewrite such an entry when they meet it. Examples:
Czech has "one, few, many, other" there and Qt has "1; 2 to 4; the rest", so
the forms 1, 2 and 4 are taken, since "many" is for fractions; French has
"one, many, other", and the forms 1 and 3 are taken. A language that Qt has
one form for takes the form for the most numbers ("other").

The test in the program
-----------------------

`validate.py` reads the catalogs. `src/qt/test/translationtests.cpp` runs in
the GUI tests and loads the compiled catalogs as the program does: for every
shipped text with plural forms and every example number it compares what Qt
shows with the form that the rules above expect, and it checks that the
number is shown. It checks every other finished message and the exclusion of
drafts. A separate test exercises the application translator stack, including
a language switch, missing plurals, regional fallback and an unsupported locale.
