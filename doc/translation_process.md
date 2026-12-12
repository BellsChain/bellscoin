Translations
============

Bells Core is translated in its own repository. There is no translation
service: the catalogs in `src/qt/locale/` are changed by pull requests like
any other file, and the tools in [`contrib/translations`](/contrib/translations)
decide what may enter them. A release build needs no network access for
translations.

The catalogs were inherited from Bitcoin Core, whose translators made most of
the translations in them.

### The files

`src/qt/locale/bitcoin_en.ts` is the English source file. It lists every text
of the program that can be translated and is made from the code by the build
target `translate`. It also holds the English plural forms.

`src/qt/locale/bitcoin_xx.ts` or `bitcoin_xx_YY.ts` is the catalog of a
language. It holds two kinds of entries:

- a translation, which is shipped;
- a draft (`<translation type="unfinished">` with text), which is kept for a
  translator or reviewer and is **not** shipped.

A text without an entry, or with a draft only, is shown in English.

The catalogs are Qt TS files. Qt Linguist can be used on them at any time.

### Writing code with translations

See [Translation Strings Policy](translation_strings_policy.md).

```cpp
QToolBar *toolbar = addToolBar(tr("Tabs toolbar"));
```

A pull request that changes texts in the code does not have to touch
`src/qt/locale/`. The files are brought in line before a release.

A keyboard shortcut is not a text for translators. Give the key in the code
(`QKeySequence(Qt::CTRL | Qt::Key_W)`), or with `notr="true"` in a form; Qt
shows it in the words of the language. `contrib/translations/validate.py`
refuses a text that is nothing but a key.

### Helping to translate

Send a pull request that changes the catalog of your language. There are three
ways to make the change; all end with the same checks.

1. **With Qt Linguist.** Write a file with every text of the language, edit
   it, and put the result into the catalog:

   ```sh
   contrib/translations/prepare.py -l de --format ts -o de.ts
   linguist de.ts
   contrib/translations/apply.py --ts de.ts
   ```

   The file says which language it is for; it does not go into the catalog
   of another one.

2. **With a batch file**, by hand or with an AI assistant.
   [`contrib/translations/instructions.md`](/contrib/translations/instructions.md)
   says how to translate; the batch holds what is needed for each text.

   ```sh
   contrib/translations/prepare.py -l de -o de.json
   # fill in "translation" for the messages of de.json
   contrib/translations/apply.py de.json
   ```

3. **By editing the catalog** in a text editor, for a small correction.

Then:

```sh
contrib/translations/validate.py -l de
```

`apply.py` and `validate.py` refuse a translation whose placeholders (`%1`,
`%n`, `%s`), plural forms or HTML tags do not fit the English text, that is
not written in the script of the language, that drops the name Bells, the
unit BEL or the URI scheme `bells:`, or that names the upstream project where
the English text does not. The lint job of the CI runs `validate.py` for
every catalog, and the GUI tests load the compiled catalogs and compare what
Qt shows with what these checks expect.

### Sensitive texts

Texts about wallet encryption, passphrases, backups and recovery, the
confirmation of a payment, fees that are too high, addresses that are not
valid, irreversible actions and post-quantum keys are marked as sensitive
([`contrib/translations/project.json`](/contrib/translations/project.json)
says which). A wrong translation of one of them can cost a user coins, and the
correct English text is better than that.

A new translation of a sensitive text is shipped only after a person who knows
the language has read it:

```sh
contrib/translations/apply.py de.json --reviewed-by "Name"
```

Without that it is kept as a draft. A reviewer can also mark a draft as done
in Qt Linguist. Name the reviewer in the pull request.

The rule holds for every way into a catalog. A translation that
`import-catalogs.py` takes from another tree, and one that the `translate`
target carries over to a text that was renamed, is a draft as well if the
text is sensitive. To read the drafts of a language and release them:

```sh
contrib/translations/prepare.py -l de --sensitive only --fill-drafts -o de.json
# read every "translation" in de.json, correct what is wrong
contrib/translations/apply.py de.json --reviewed-by "Name"
```

### Before a release

1. Bring the English source file and all catalogs in line with the code. The
   build must be configured with the GUI.

   ```sh
   cmake --build build --target translate
   ```

   This extracts the texts, sorts the source file, carries translations over
   to texts that only got a new name, and removes translations of texts that
   left the code. If it reports a text with `%n` that has no English plural
   forms, add them to `bitcoin_en.ts` (Qt Linguist: singular and plural, mark
   as done) and run it again.

2. After a merge of a new upstream release, take the translations that its
   translators have added:

   ```sh
   contrib/translations/import-catalogs.py /path/to/upstream/src/qt/locale
   ```

   Translations of sensitive texts come in as drafts, unless a reviewer is
   named for a language (`-l de --reviewed-by "Name"`).

3. See where the languages stand, and translate what the release needs:

   ```sh
   contrib/translations/coverage.py
   ```

4. Check, and commit `src/qt/bitcoinstrings.cpp` and `src/qt/locale/`:

   ```sh
   contrib/translations/validate.py
   ```

### Adding a language

Add the language to `contrib/translations/languages.json`: its name, the
scripts it is written in, and its plural forms as Qt has them, which this
prints:

```sh
contrib/translations/plural-examples.py --toolchain depends/x86_64-pc-linux-gnu/toolchain.cmake xx
```

Add its file name to `src/qt/locale/ts_files.cmake` and an entry to
`src/qt/bells_locale.qrc`, with the language as the alias:

```xml
<file alias="xx">locale/bitcoin_xx.qm</file>
```

Then make the catalog with `prepare.py` and `apply.py`. `validate.py` reports
a catalog that is not listed in all three places.
