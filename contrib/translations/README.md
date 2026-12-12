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
| `test.py` | Tests of the tools. Run by the same lint script. |
| `tslib.py` | Shared code: reading and writing TS files, and the checks. |
| `project.json` | Where the files are, the renames of the English text, and which texts are sensitive. |
| `languages.json` | The languages, and the number of plural forms that Qt has for each. |
| `glossary.json` | Names that stay as written, names of the upstream project, and terms that are translated the same way everywhere. |
| `instructions.md` | How to translate. For people and for AI assistants. |

Principles
----------

- **A person or an assistant proposes translations; the tools decide what
  enters a catalog.** `apply.py` runs the checks of `validate.py` on every
  translation and refuses one that fails.
- **Drafts are not shipped.** An entry marked as unfinished stays in the
  catalog for a translator or reviewer; the build leaves it out
  (`lrelease -nounfinished`) and the English text is shown.
- **Sensitive texts need a reviewer.** A new translation of a text about
  wallet encryption, backups, irreversible actions or post-quantum keys is a
  draft until a person who knows the language has read it
  (`apply.py --reviewed-by`).
- **The catalogs stay Qt TS files** in the form in which they were inherited,
  so that Qt Linguist works on them and differences stay small.

What the checks cannot do
-------------------------

They find a translation that breaks the program or names the wrong coin. They
do not find one that is well-formed and wrong. That is what the review of the
pull request and the rule for sensitive texts are for.

Plural forms
------------

`languages.json` has the number of plural forms of Qt 6.8 for each language.
33 inherited catalogs use another number (`inherited_plural_forms`), because
the service they came from had other rules. `lrelease` cuts or fills these
when it compiles a catalog, as it always did. New translations must have the
number of Qt.
