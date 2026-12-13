How to translate Bells Core
===========================

For translators and for AI assistants that fill in a batch of `prepare.py`.

The program is a wallet and a node. People move money with it. A translation
that reads well and says something else than the English text is worse than no
translation. Missing translations fall back to the base language or English.

The batch
---------

`prepare.py -l <language> -o batch.json` writes the batch. For each message:

| Field | Meaning |
|---|---|
| `base` | Fingerprint of the translation at export. Keep it unchanged. |
| `source` | The English text. |
| `context` | The window or class the text belongs to (`SendCoinsDialog`, `OptionsDialog`). `bitcoin-core` are messages of the node and the wallet: errors and warnings, also written to the log. |
| `description` | Note of the developer about the text. Read it. |
| `disambiguation` | Tells apart two messages with the same English text. |
| `where` | Files of the code that have the text. Look there if it is unclear whether the text is a button, a label, a tooltip, a column title or an error. |
| `plural_forms` | Present for a text with `%n`. `translation` is then a list with this many texts. |
| `draft` | An earlier translation that is not shipped. Often it only names the upstream project; correct it rather than start again. |
| `suggestion` | A translation of the same text from another tree. |
| `shipped`, `warnings` | The shipped translation and what looks wrong with it. |
| `sensitive` | The text is about wallet encryption, backups, an irreversible action or post-quantum keys. |
| `translation` | Fill this in. Leave `null` if you are not sure. |

`examples_by_context` has translations of neighbouring texts: use their words.
`glossary` has the terms of the batch and how to treat them.

Change nothing but `translation`. Then `apply.py batch.json` checks every
translation and says what it refused.

Rules that are checked
----------------------

- **Placeholders stay.** `%1`, `%2` (also written `%L1`) may change their
  order. `%s`, `%d`, `%u` and other printf conversions must stay in the order
  of the English text, and a percent sign in such a text is written `%%`.
  Do not attach extra digits to arguments. For example, `1%d` prints 12 for 2.
- **Plural forms.** Give exactly `plural_forms` texts, in the order of Qt.
  `plural_forms_are_used_for` lists, for each form, numbers that Qt uses it
  for, and `plural_example` shows a translated text of the language. `%n` is
  the number. Only a form that is used for one number may spell it out ("One
  block"); every other form must have `%n`. Write `%n` with the ASCII percent
  sign and no space: `٪n`, `％n` and `% n` are shown as they are.
- **HTML stays.** `<b>`, `<br/>`, `<a href="...">` are kept, closed as in the
  source, and a link keeps its target.
- **Names stay as written:** `Bells`, `BEL`, `bells:` (`must_stay_as_written`).
  Not transliterated, not inflected, not translated.
- **No name of the upstream project** (Bitcoin, BTC, in any script) unless the
  English text has it.

Rules that are not checked
--------------------------

- Say what the English text says. Do not add advice, soften a warning or leave
  out a condition.
- Keep technical names: names of signature schemes (`Falcon-512`,
  `ML-DSA-65`, `ECDSA`), `PSBT`, `Tor`, `I2P`, options such as `-proxy`,
  file names, and anything in quotation marks that the user has to type.
- Use one word for one thing. `passphrase` is not `password` if the language
  can tell them apart; the warnings about losing it refer to each other.
- Keep the keyboard accelerator `&` if the language uses them (`&File`).
  Languages that do not write in Latin letters usually put it in brackets
  after the text: `ファイル(&F)`.
- Keep spaces and line breaks at the start and the end of a text. Texts are
  sometimes joined.
- Keep the ellipsis `…` and the final punctuation of the source.
- A translation should not be much longer than the English text: it has to
  fit a button or a column.
- Use the form of address that software in the language uses, and the same
  one everywhere.

Sensitive texts
---------------

An AI assistant may translate them, and should take particular care with
them. They are shipped only when a person who knows the language has read
them and is named (a name, not spaces):

    apply.py batch.json --reviewed-by "Name"

Without that they remain drafts. The base language or English is shown. The name
is given on the command line by the person who runs the tool: nothing in a
batch stands for it, and an assistant never passes `--reviewed-by` itself.

If you are not sure
-------------------

Leave `translation` as `null` to leave the catalog unchanged.
