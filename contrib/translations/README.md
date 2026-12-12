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
| `instructions.md` | How to translate. For people and for AI assistants. |

Principles
----------

- **A person or an assistant proposes translations; the tools decide what
  enters a catalog.** `apply.py` and `import-catalogs.py` run the checks of
  `validate.py` on every translation and refuse one that fails. Both refuse
  a file that declares another language than the catalog it is meant for.
- **Drafts are not shipped.** An entry marked as unfinished stays in the
  catalog for a translator or reviewer; the build leaves it out
  (`lrelease -nounfinished`) and the English text is shown.
- **Sensitive texts need a reviewer.** A new translation of a text about
  wallet encryption, backups, irreversible actions, payments that are being
  confirmed or post-quantum keys is a draft until a person who knows the
  language has read it (`--reviewed-by` of `apply.py` and
  `import-catalogs.py`). This holds for every way in: also for a translation
  that comes from another tree, and for one that `update-source.py` carried
  over to a renamed text by rule.
- **The catalogs stay Qt TS files** in the form in which they were inherited,
  so that Qt Linguist works on them and differences stay small.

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

The catalogs of 27 languages have more forms than Qt in their inherited
entries (`inherited_plural_forms`), because the service they came from had
other rules. `lrelease` ships the first forms of such an entry, as it always
did, and the entries are as they were in the upstream project. Whether the
first forms are the right ones in each of these languages has not been
checked: the rules of the service are not those of Qt. New translations must
have the number of Qt.

The test in the program
-----------------------

`validate.py` reads the catalogs. `src/qt/test/translationtests.cpp` runs in
the GUI tests and loads the compiled catalogs as the program does: for every
shipped text with plural forms and every example number it compares what Qt
shows with the form that the rules above expect, and it checks that the
number is shown, that a share of the other texts comes back as written, and
that no draft is in the program.
