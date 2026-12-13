# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Shared code of the translation tools.

Reads and writes Qt translation files (TS), and holds the checks that decide
whether a translation may enter a catalog. Standard library only.

A catalog of a language holds two kinds of entries and nothing else:

  finished    a translation that is shipped
  draft       <translation type="unfinished"> with text: kept for a
              translator or reviewer, never shipped (lrelease -nounfinished)

A missing entry falls back to the base language, then English.
"""

import collections
import hashlib
import json
import re
import unicodedata
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

HTML_TAGS = (
    "a|b|big|body|br|center|code|div|em|font|h[1-6]|head|hr|html|i|img|li|ol|p|pre|qt|small|span|strong|style|sub|sup|"
    "table|td|th|tr|tt|u|ul"
)
HTML_TAG = re.compile(r"<(/?)(" + HTML_TAGS + r")(?:\s[^<>]*)?/?>", re.IGNORECASE)
HREF = re.compile(r"""href\s*=\s*["']([^"']*)["']""", re.IGNORECASE)
_CONVERSION = r"[-+#0]*\d*(?:\.\d+)?(?:hh|h|ll|l|z|j|t)?[sdiuxXfgGeEcp]"
# A text of the GUI: %1 is an argument of Qt, also when a letter follows it.
PERCENT_QT = re.compile(r"%(?:(?P<literal>%)|(?P<printf>\d+\$" + _CONVERSION + r")|L?(?P<qt>\d{1,2}|n)|(?P<printf2>" + _CONVERSION + r"))")
# A format string: %02d is a conversion with a width, %1$s one with a position.
PERCENT_PRINTF = re.compile(r"%(?:(?P<literal>%)|(?P<printf>(?:\d+\$)?" + _CONVERSION + r")|L?(?P<qt>\d{1,2}|n))")
# A percent sign of another script, or one that is split from its argument: Qt does not replace these.
NOT_A_PLACEHOLDER = re.compile(r"[\u066a\uff05\ufe6a]\s*L?(?P<a>\d{1,2}|n)|%\s+L?(?P<b>\d{1,2}\b|n\b)")
# A text that is nothing but a key sequence. Such a text must not be translatable: see validate.py.
KEY_SEQUENCE = re.compile(r"(?:(?:Ctrl|Alt|Shift|Meta)\+)+\S+")
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def load_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise Problem(f"{path}: duplicate JSON field {key!r}")
            result[key] = value
        return result

    with open(path, encoding="utf8") as f:
        return json.load(f, object_pairs_hook=unique)


@dataclass(frozen=True)
class Source:
    """A message of the English source file."""
    context: str
    source: str
    comment: str  # tells apart two messages with the same text in one context
    extracomment: str  # note of the developer for the translator
    numerus: bool

    @property
    def key(self):
        return (self.context, self.source, self.comment)

    @property
    def id(self):
        return hashlib.sha256("\0".join(self.key).encode("utf8")).hexdigest()[:12]


@dataclass
class Entry:
    forms: list  # one text, or one per plural form of a numerus message
    finished: bool


class Problem(Exception):
    """A file that the tools cannot work with."""


class Project:
    def __init__(self, root=ROOT, project=None, languages=None, glossary=None):
        cfg = project if project is not None else load_json(HERE / "project.json")
        self.root = Path(root)
        self.locale_dir = self.root / cfg["locale_dir"]
        self.prefix = cfg["catalog_prefix"]
        self.source_language = cfg["source_language"]
        self.cmake_list = self.root / cfg["cmake_list"]
        self.resource_file = self.root / cfg["resource_file"]
        self.printf_contexts = set(cfg["printf_contexts"])
        self.code_dirs = cfg["code_dirs"]
        self.renames = [(re.compile(pattern), replacement) for pattern, replacement in cfg["renames"]]
        self.sensitive_contexts = set(cfg["sensitive"]["contexts"])
        self.sensitive_by_context = {name: re.compile(pattern, re.IGNORECASE)
                                     for name, pattern in cfg["sensitive"].get("by_context", {}).items()}
        self.sensitive_pattern = re.compile("|".join(cfg["sensitive"]["patterns"]), re.IGNORECASE)
        self.languages = languages if languages is not None else load_json(HERE / "languages.json")["languages"]
        glossary = glossary if glossary is not None else load_json(HERE / "glossary.json")
        self.preserve = glossary["preserve"]
        self.terms = glossary["terms"]
        self.upstream_name = re.compile("|".join(glossary["upstream_names"]), re.IGNORECASE)
        names = sorted(glossary.get("latin_names", []), key=len, reverse=True)
        self.latin_name = re.compile(r"(?<![A-Za-z])(?:" + "|".join(re.escape(name) for name in names) + r")(?![a-z])") if names else None

    def catalog_path(self, language):
        return self.locale_dir / f"{self.prefix}{language}.ts"

    @property
    def source_path(self):
        return self.catalog_path(self.source_language)

    def catalog_languages(self):
        """Languages that have a catalog file, without the source language."""
        found = []
        for path in self.locale_dir.glob(f"{self.prefix}*.ts"):
            language = path.name[len(self.prefix):-3]
            if language != self.source_language:
                found.append(language)
        return sorted(found)

    def plural_examples(self, language):
        """For each plural form of Qt, in its order: numbers that Qt uses the form for."""
        return self.languages[language]["plural_examples"]

    def plural_forms(self, language):
        return len(self.plural_examples(language))

    def fit_plural(self, language, forms):
        """The forms of an inherited entry as Qt has them for the language.

        The service that the inherited catalogs came from had its own plural
        rules: for some languages more forms than Qt, in another meaning.
        languages.json says for these which of them are the forms of Qt
        ("qt_forms"), in the order of Qt. Other entries come back as they are.
        """
        inherited = self.languages[language].get("inherited_plural_forms")
        if inherited is None or len(forms) != inherited["count"] or len(forms) == self.plural_forms(language):
            return forms
        return [forms[index] for index in inherited["qt_forms"]]

    def wrong_script(self, language, text):
        """Whether a text of some length has no letter of a script that the language is written in.

        Finds a text that was left in English, and a file of another language,
        in a catalog of a language that is not written in the same script.
        Names of options and programs stay in Latin letters in every
        language, so a share of them says nothing, and a short text
        ("PSBT", "Ctrl+Q", "MiB") is usually not judged. Latin variants
        reject Cyrillic letters even in short labels. The names that the glossary
        lists as written in Latin letters everywhere ("latin_names") do not
        count: "Bech32m (Taproot)" is the same text in every language.
        """
        if self.latin_name is not None:
            text = self.latin_name.sub("", text)
        letters = [char for char in text if char.isalpha()]
        if language.endswith(("@latin", "@ijekavianlatin", "@Latn")):
            # Even a short label in Cyrillic is wrong for a Latin variant.
            if any(unicodedata.name(char, "").startswith("CYRILLIC ") for char in letters):
                return True
        if len(letters) < 10:
            return False
        scripts = set(self.languages[language]["scripts"])
        return not any(unicodedata.name(char, "").split(" ")[0] in scripts for char in letters)

    def is_sensitive(self, src):
        # Without the mark of a keyboard shortcut: "C&lose" is not about a loss.
        text = src.source.replace("&", "")
        local = self.sensitive_by_context.get(src.context)
        return src.context in self.sensitive_contexts or bool(self.sensitive_pattern.search(text) or (local and local.search(text)))

    def rename(self, text):
        """Apply the renames of the English text. Returns the text and the number of places changed."""
        count = 0
        for pattern, replacement in self.renames:
            text, n = pattern.subn(replacement, text)
            count += n
        return text, count

    def is_printf(self, src):
        if src.context in self.printf_contexts:
            return True
        kinds = {m.lastgroup for m in PERCENT_QT.finditer(src.source)}
        return bool(kinds & {"printf", "printf2"}) and "qt" not in kinds


# ---------------------------------------------------------------------------
# Reading

def _text(element, tag):
    child = element.find(tag)
    return "" if child is None else "".join(child.itertext())


def _messages(path):
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as e:
        raise Problem(f"{path.name}: not well-formed XML: {e}") from None
    if root.tag != "TS":
        raise Problem(f"{path.name}: the root element is <{root.tag}>, not <TS>")
    for context in root.findall("context"):
        name = _text(context, "name")
        for message in context.findall("message"):
            yield root, name, message


def read_language(path):
    try:
        return ET.parse(path).getroot().get("language", "")
    except ET.ParseError as e:
        raise Problem(f"{path.name}: not well-formed XML: {e}") from None


def form_shortcut_problems(root, code_dirs):
    """Shortcuts in forms that do not work: (file, widget, key, problem).

    "translatable": a form gives the shortcut of a widget as a text, and uic
    passes it to translators unless it has notr="true". A translation of it
    ("Keluar" for "Esc") is no key, and the shortcut is gone in that language.

    "text": the widget has a text as well. uic sets a shortcut with
    notr="true" before the texts, and Qt gives a button the key of its text
    (none for "Hide") whenever the text is set: the shortcut is gone in every
    language. Such a key is set in the code, after setupUi().
    """
    found = []
    for code_dir in code_dirs:
        for path in sorted((Path(root) / code_dir).rglob("*.ui")):
            for widget in ET.parse(path).getroot().iter():
                if widget.tag not in ("widget", "action"):
                    continue
                texts = {prop.get("name"): "".join(prop.find("string").itertext()).strip()
                         for prop in widget.findall("property") if prop.find("string") is not None}
                key = texts.get("shortcut")
                if not key:
                    continue
                string = next(prop for prop in widget.findall("property") if prop.get("name") == "shortcut").find("string")
                if string.get("notr") != "true":
                    found.append((path, widget.get("name", ""), key, "translatable"))
                elif widget.tag == "widget" and texts.get("text"):
                    found.append((path, widget.get("name", ""), key, "text"))
    return found


def load_source(path):
    """The messages of the English source file, in the order of the file."""
    sources = []
    seen = set()
    for _, name, message in _messages(path):
        if _kind(message) in GONE:
            continue
        src = Source(name, _text(message, "source"), _text(message, "comment"), _text(message, "extracomment"),
                     message.get("numerus") == "yes")
        if src.key in seen:
            raise Problem(f"{path.name}: message twice in context {name}: {src.source!r}")
        seen.add(src.key)
        sources.append(src)
    return sources


GONE = ("vanished", "obsolete")  # lupdate: the string is no longer in the code


def _kind(message):
    translation = message.find("translation")
    return None if translation is None else translation.get("type")


def load_catalog(path, gone=False, baselines=None):
    """The entries of a catalog by key, and the keys that occur more than once.

    Entries without text are left out. The keys are those of the file: they
    need not be keys of the current English source. With `gone`, the entries
    that lupdate kept for strings that left the code are returned instead.
    """
    entries = {}
    duplicates = []
    seen = set()
    for _, name, message in _messages(path):
        key = (name, _text(message, "source"), _text(message, "comment"))
        translation = message.find("translation")
        kind = _kind(message)
        if (kind in GONE) != gone:
            continue
        if key in seen:
            duplicates.append(key)
            continue
        seen.add(key)
        if baselines is not None:
            baselines[key] = _text(message, "extra-bells-base")
        if translation is None:
            continue
        if gone:
            kind = None
        if message.get("numerus") == "yes":
            forms = ["".join(form.itertext()) for form in translation.findall("numerusform")]
        else:
            forms = ["".join(translation.itertext())]
        if not any(form.strip() for form in forms):
            continue
        entries[key] = Entry(forms, kind is None)
    return entries, duplicates


def fingerprint(language, key, entry):
    """Include the target state so that approving a draft counts as an edit."""
    state = None if entry is None else [entry.finished, entry.forms]
    payload = json.dumps([language, key, state], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf8")).hexdigest()


def read_unique(path, baselines=None):
    entries, duplicates = load_catalog(path, baselines=baselines)
    if duplicates:
        raise Problem(f"{path.name}: duplicate message: {duplicates[0]}")
    return entries


# ---------------------------------------------------------------------------
# Writing

def _escape(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _escape_lupdate(text):
    return _escape(text).replace('"', "&quot;").replace("'", "&apos;")


def _render(language, sources, entries, escape, every_message, export=False):
    out = [f'<TS version="2.1" language="{language}">\n']
    by_context = collections.OrderedDict()
    for src in sources:
        by_context.setdefault(src.context, []).append(src)
    for context, messages in by_context.items():
        body = []
        for src in messages:
            entry = entries.get(src.key)
            if entry is None and not every_message:
                continue
            body.append('    <message numerus="yes">\n' if src.numerus else "    <message>\n")
            body.append(f"        <source>{escape(src.source)}</source>\n")
            if src.comment:
                body.append(f"        <comment>{escape(src.comment)}</comment>\n")
            if src.extracomment:
                body.append(f"        <extracomment>{escape(src.extracomment)}</extracomment>\n")
            attribute = "" if entry is not None and entry.finished else ' type="unfinished"'
            if src.numerus:
                forms = entry.forms if entry is not None else [""] * every_message
                if every_message:
                    body.append(f"        <translation{attribute}>\n")
                    body.extend(f"            <numerusform>{escape(form)}</numerusform>\n" for form in forms)
                    body.append("        </translation>\n")
                else:
                    # On one line, as in the catalogs that the project inherited.
                    joined = "".join(f"<numerusform>{escape(form)}</numerusform>" for form in forms)
                    body.append(f"        <translation{attribute}>{joined}</translation>\n")
            else:
                text = entry.forms[0] if entry is not None else ""
                body.append(f"        <translation{attribute}>{escape(text)}</translation>\n")
            if export:
                base = fingerprint(language, src.key, entry)
                body.append(f"        <extra-bells-base>{base}</extra-bells-base>\n")
            body.append("    </message>\n")
        if body:
            out.append(f"<context>\n    <name>{escape(context)}</name>\n")
            out.extend(body)
            out.append("</context>\n")
    out.append("</TS>")
    return "".join(out)


def _write(path, text):
    with open(path, "w", encoding="utf8", newline="\n") as f:
        f.write(text)


def write_catalog(path, language, sources, entries):
    """Write the catalog of a language: its entries, in the order of the English source."""
    _write(path, _render(language, sources, entries, _escape, 0))


def write_full(path, language, sources, entries, plural_forms, *, export=False):
    """Write a file with every message, as lupdate does: the form that Qt Linguist works with."""
    text = _render(language, sources, entries, _escape_lupdate, plural_forms, export)
    _write(path, '<?xml version="1.0" encoding="utf-8"?>\n<!DOCTYPE TS>\n' + text + "\n")


def sort_sources(sources):
    """Contexts by name, messages of a context by text: the order of lupdate -sort-messages."""
    return sorted(sources, key=lambda src: src.key)


# ---------------------------------------------------------------------------
# Checks

def _percent(text, printf_style):
    """Qt arguments (a set), printf conversions (in order), and whether a lone % occurs."""
    qt = set()
    printf = []
    covered = 0
    for match in (PERCENT_PRINTF if printf_style else PERCENT_QT).finditer(text):
        covered += 1
        if match.lastgroup == "qt":
            qt.add(match.group("qt"))
        else:
            printf.append(match.group(0))
    lone = text.count("%") - covered - sum(1 for item in printf if item == "%%")
    return qt, printf, lone > 0


def digit_affixes(text, printf_style):
    """Literal digits touching an argument, excluding widths and neighbouring placeholders."""
    found = collections.Counter()
    end = 0
    for match in (PERCENT_PRINTF if printf_style else PERCENT_QT).finditer(text):
        if match.group() != "%%":
            prefix = re.search(r"\d+\Z", text[end:match.start()])
            suffix = re.match(r"\d+", text[match.end():])
            if prefix:
                found[prefix.group(), match.group(), ""] += 1
            if suffix:
                found["", match.group(), suffix.group()] += 1
        end = match.end()
    return found


def _same_conversions(ours, theirs):
    """Conversions with a position (%1$s) may change their order, others may not."""
    if all("$" in item or item == "%%" for item in theirs):
        return sorted(ours) == sorted(theirs)
    return ours == theirs


def _tags(text):
    return collections.Counter((slash, name.lower()) for slash, name in HTML_TAG.findall(text))


def check(project, language, src, forms):
    """Check a translation of a message. Returns (errors, warnings) as lists of (code, text)."""
    errors = []
    warnings = []

    if src.numerus:
        if len(forms) != project.plural_forms(language):
            inherited = project.languages[language].get("inherited_plural_forms", {}).get("count")
            hint = ": an inherited entry, run update-source.py" if len(forms) == inherited else ""
            errors.append(("plural", f"{len(forms)} plural forms, Qt has {project.plural_forms(language)} for the language{hint}"))
    elif len(forms) != 1:
        errors.append(("plural", "plural forms for a message that has none"))

    printf_style = project.is_printf(src)
    src_qt, src_printf, _ = _percent(src.source, printf_style)
    examples = project.plural_examples(language)
    src_tags = _tags(src.source)
    src_digits = digit_affixes(src.source, printf_style)
    src_hrefs = sorted(HREF.findall(src.source))
    kept = [token for token in project.preserve
            if re.search(r"(?<![A-Za-z0-9])" + re.escape(token) + r"(?![A-Za-z0-9])", src.source)]
    upstream_in_source = bool(project.upstream_name.search(src.source))

    for index, form in enumerate(forms):
        if not form.strip():
            errors.append(("empty", "a translation without text"))
            continue
        if CONTROL.search(form):
            errors.append(("control", "a control character"))
        if project.wrong_script(language, form):
            errors.append(("script", f"unexpected script for the language (expected {', '.join(project.languages[language]['scripts']).lower()})"))
        qt, printf, lone = _percent(form, printf_style)
        # An argument of the source behind a percent sign that Qt does not read: the
        # reader sees it as it is. Also in a form that may leave the argument out.
        broken = [match.group(0) for match in NOT_A_PLACEHOLDER.finditer(form)
                  if (match.group("a") or match.group("b")) in src_qt]
        if broken:
            errors.append(("placeholder", f"'{broken[0]}' is text for Qt, not an argument: a percent sign of another script, or a space after %"))
        elif printf_style:
            if not _same_conversions(printf, src_printf) or qt != src_qt:
                errors.append(("placeholder", f"format {' '.join(printf) or '(none)'}, the source has {' '.join(src_printf) or '(none)'}"))
            elif lone:
                errors.append(("placeholder", "a single % in a text that is a format string: write %%"))
        else:
            # Qt puts the number in place of %n. A plural form that Qt uses for
            # one number only may spell the number out; every other form needs %n.
            needs_n = "n" in src_qt and index < len(examples) and (not src.numerus or len(examples[index]) != 1)
            expected = src_qt - {"n"}
            got = qt - {"n"}
            if got != expected or ("n" in qt and "n" not in src_qt):
                def show(items):
                    return " ".join("%" + item for item in sorted(items)) or "(none)"
                errors.append(("placeholder", f"arguments {show(qt)}, the source has {show(src_qt)}"))
            elif needs_n and "n" not in qt:
                numbers = ", ".join(str(n) for n in examples[index][:4]) if src.numerus else "every number"
                errors.append(("placeholder", f"plural form {index + 1} is used for {numbers}, … and has no %n"))
        added = digit_affixes(form, printf_style) - src_digits
        if added:
            errors.append(("placeholder-digit", f"extra digits next to an argument: {''.join(next(iter(added)))}"))
        tags = _tags(form)
        names = {name for _, name in tags}
        if any(tags[tag] > src_tags[tag] for tag in tags):
            errors.append(("markup", "an HTML tag that the source does not have, or has less often"))
        elif any(tags[("", name)] != tags[("/", name)] and src_tags[("", name)] == src_tags[("/", name)] for name in names):
            errors.append(("markup", "an HTML tag is opened and not closed, or closed and not opened"))
        elif tags and sorted(HREF.findall(form)) != src_hrefs:
            errors.append(("markup", "a link target differs from that of the source"))
        elif tags != src_tags:
            warnings.append(("markup", "HTML tags of the source are missing"))
        for token in kept:
            if token not in form:
                errors.append(("preserve", f"'{token}' of the source is missing"))
        if not upstream_in_source:
            found = project.upstream_name.search(form)
            if found:
                errors.append(("upstream-name", f"'{found.group(0)}': a name of the upstream project that the source does not have"))

        if len(form) > 3 * len(src.source) + 40:
            warnings.append(("long", f"{len(form)} characters for a source of {len(src.source)}"))
        if form == src.source and len(src.source.split()) >= 3:
            warnings.append(("same", "the same text as the source"))
        if src.source.endswith("\n") != form.endswith("\n") or src.source.startswith(" ") != form.startswith(" "):
            warnings.append(("whitespace", "space or line break at the start or end differs from the source"))

    def unique(items):
        return list(dict.fromkeys(items))
    return unique(errors), unique(warnings)


def carry(project, old_source, forms, new_source):
    """Carry a translation over to a message whose English text was renamed.

    Returns (forms, finished), or None if `new_source` is not `old_source`
    after the renames. The renames are made in the translation as well. It
    stays finished only if as many places changed in every form as in the
    source: otherwise the translation names the upstream project in a way the
    rules do not know (another script, an inflected form), and a translator
    has to look at it.
    """
    renamed, count = project.rename(old_source)
    if renamed != new_source or count == 0:
        return None
    result = []
    finished = True
    tidy = not re.search(r"[ \t]\n", new_source)
    for form in forms:
        text, n = project.rename(form)
        if tidy:
            text = re.sub(r"[ \t]+\n", "\n", text)  # a changed line should not end in a space
        result.append(text)
        if n != count or project.upstream_name.search(text):
            finished = False
    return result, finished


def sync(project, language, sources, old):
    """Fit the entries of a catalog to the English source.

    `old` holds entries by key, also for keys that are not in the source any
    more. An entry of a current message is kept. A message without one takes
    the entry of a message of its context that it was renamed from (see
    carry). The other entries are dropped. Returns the entries and counts.
    """
    current = {src.key for src in sources}
    orphans = collections.defaultdict(list)
    for key, entry in old.items():
        if key not in current:
            orphans[key[0]].append((key, entry))
    entries = {}
    counts = collections.Counter()
    used = set()
    for src in sources:
        if src.key in old:
            entry = old[src.key]
            fitted = project.fit_plural(language, entry.forms) if src.numerus else entry.forms
            if fitted != entry.forms:
                entry = Entry(fitted, entry.finished)
                counts["plural forms fitted to Qt"] += 1
            entries[src.key] = entry
            continue
        for key, entry in orphans.get(src.context, ()):
            if key[2] != src.comment or key in used:
                continue
            carried = carry(project, key[1], entry.forms, src.source)
            if carried is None:
                continue
            forms, finished = carried
            if src.numerus:
                forms = project.fit_plural(language, forms)
            finished = finished and entry.finished
            if finished and language != project.source_language:
                # A rule changed the text: nobody has read the result. That is
                # not enough for a sensitive message, and not for one with an error.
                if project.is_sensitive(src) or check(project, language, src, forms)[0]:
                    finished = False
            entries[src.key] = Entry(forms, finished)
            counts["carried" if finished else "carried as draft"] += 1
            used.add(key)
            break
    counts["dropped"] = sum(len(items) for items in orphans.values()) - len(used)
    return entries, counts


def reviewer(name):
    """The name of a reviewer as given on a command line, or "" if it is not a name."""
    if not isinstance(name, str) or not any(char.isalpha() for char in name):
        return ""
    return " ".join(name.split())


def merge(project, language, sources, entries, items, reviewed_by=""):
    """Put translations into the entries of a catalog. This is the only way in.

    `items` are (id, source text, forms). A translation with an error is
    rejected. A translation of a sensitive message is shipped only if a person
    who knows the language has read it (`reviewed_by`); without that it is
    kept as a draft, and it never takes the place of a shipped one. Returns
    the new entries and a report: lists of (message or id, reasons) by outcome.
    """
    by_id = {src.id: src for src in sources}
    result = dict(entries)
    report = collections.defaultdict(list)
    reviewed_by = reviewer(reviewed_by)
    for ident, source_text, forms in items:
        src = by_id.get(ident)
        if src is None or src.source != source_text:
            report["rejected"].append((ident, ["not a message of the current English source: prepare the batch again"]))
            continue
        errors, warnings = check(project, language, src, forms)
        if errors:
            report["rejected"].append((src, [text for _, text in errors]))
            continue
        existing = result.get(src.key)
        if project.is_sensitive(src) and not reviewed_by:
            if existing is not None and existing.finished:
                report["kept"].append((src, ["sensitive and not reviewed: the shipped translation stays"]))
                continue
            result[src.key] = Entry(list(forms), False)
            report["draft"].append((src, ["sensitive and not reviewed: kept as a draft"]))
            continue
        result[src.key] = Entry(list(forms), True)
        report["accepted"].append((src, [text for _, text in warnings]))
    return result, report


def review_key(language, src):
    return f"{language}/{src.id}"


def save_merge(project, language, sources, entries, report, reviewed_by):
    """Record only explicit CLI attestations, bound to the exact accepted forms."""
    name = reviewer(reviewed_by)
    if name:
        path = HERE / "reviews.json"
        reviews = load_json(path)
        for src, _ in report["accepted"]:
            if project.is_sensitive(src):
                reviews[review_key(language, src)] = {
                    "reviewer": name,
                    "sha256": fingerprint(language, src.key, entries[src.key]),
                }
        _write(path, json.dumps(reviews, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    write_catalog(project.catalog_path(language), language, sources, entries)


def load_all(project):
    """The English source, and for each language with a catalog its entries and duplicate keys."""
    sources = load_source(project.source_path)
    catalogs = {}
    for language in project.catalog_languages():
        catalogs[language] = load_catalog(project.catalog_path(language))
    return sources, catalogs
