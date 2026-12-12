#!/usr/bin/env python3
# Copyright (c) 2026 The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Ask Qt which plural form it uses for which number.

    plural-examples.py --toolchain depends/x86_64-pc-linux-gnu/toolchain.cmake
    plural-examples.py --toolchain FILE xx yy     these languages only

Prints, for each language, the "plural_examples" of languages.json: for every
plural form of Qt, in its order, numbers that Qt uses the form for. A form
with one number is used for that number only. Says which languages differ
from languages.json, and exits with 1 if one does.

Needed when a language is added and after a change of the Qt version. It
needs what a build of the GUI needs: CMake, a compiler and Qt (lrelease and
the Core library), found through the toolchain file of a depends build or
through --prefix. The numbers are not computed here: a program built against
Qt loads a compiled catalog of each language and asks Qt.
"""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import tslib

NUMBERS = list(range(201)) + [1000, 1001, 1002, 1005, 1000000, 1000001, 2000000]
MOST_FORMS = 8  # lrelease cuts the forms down to the number that Qt has for the language

CMAKE = """cmake_minimum_required(VERSION 3.22)
project(plural_examples LANGUAGES CXX)
find_package(Qt6 REQUIRED COMPONENTS Core)
add_executable(probe probe.cpp)
target_link_libraries(probe PRIVATE Qt6::Core)
"""

PROBE = """#include <QCoreApplication>
#include <QTranslator>
#include <iostream>
int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    for (int i = 2; i < argc; ++i) {
        QTranslator translator;
        if (!translator.load(QString::fromUtf8(argv[1]) + "/" + QString::fromUtf8(argv[i]) + ".qm")) return 1;
        std::cout << argv[i];
        for (int n : {%s}) std::cout << " " << translator.translate("P", "%%n", nullptr, n).toStdString();
        std::cout << "\\n";
    }
}
"""


def pick(numbers):
    return sorted(set(numbers[:4] + [n for n in numbers if n >= 100][:1] + [n for n in numbers if n >= 1000][:1]))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("language", nargs="*", help="languages (default: those of languages.json)")
    parser.add_argument("--toolchain", help="CMake toolchain file of a depends build")
    parser.add_argument("--prefix", help="installation prefix of Qt 6")
    parser.add_argument("--lrelease", help="path of lrelease (default: bin/lrelease next to the toolchain file or in the prefix)")
    args = parser.parse_args()
    if not args.toolchain and not args.prefix:
        parser.error("give --toolchain or --prefix")
    base = Path(args.toolchain).resolve().parent if args.toolchain else Path(args.prefix).resolve()
    lrelease = args.lrelease or str(base / "bin" / "lrelease")

    project = tslib.Project()
    languages = args.language or list(project.languages)
    different = []
    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        forms = "".join(f"<numerusform>{index}</numerusform>" for index in range(MOST_FORMS))
        for language in languages:
            (scratch / f"{language}.ts").write_text(
                f'<?xml version="1.0" encoding="utf-8"?>\n<!DOCTYPE TS>\n<TS version="2.1" language="{language}">\n'
                f'<context><name>P</name><message numerus="yes"><source>%n</source><translation>{forms}</translation></message>'
                "</context>\n</TS>\n", encoding="utf8")
            subprocess.run([lrelease, "-silent", str(scratch / f"{language}.ts"), "-qm", str(scratch / f"{language}.qm")],
                           check=True, capture_output=True)
        (scratch / "CMakeLists.txt").write_text(CMAKE, encoding="utf8")
        (scratch / "probe.cpp").write_text(PROBE % ", ".join(str(n) for n in NUMBERS), encoding="utf8")
        configure = ["cmake", "-S", str(scratch), "-B", str(scratch / "build"), "-DCMAKE_BUILD_TYPE=Release"]
        configure.append(f"-DCMAKE_TOOLCHAIN_FILE={Path(args.toolchain).resolve()}" if args.toolchain else f"-DCMAKE_PREFIX_PATH={base}")
        for command in (configure, ["cmake", "--build", str(scratch / "build")]):
            run = subprocess.run(command, capture_output=True, text=True)
            if run.returncode != 0:
                sys.exit(f"error: {' '.join(command)} failed:\n{run.stdout[-2000:]}{run.stderr[-2000:]}")
        output = subprocess.run([str(scratch / "build" / "probe"), str(scratch), *languages], check=True, capture_output=True, text=True).stdout

    for line in output.splitlines():
        language, *picked = line.split(" ")
        by_form = {}
        for n, form in zip(NUMBERS, picked):
            by_form.setdefault(int(form), []).append(n)
        if sorted(by_form) != list(range(len(by_form))):
            sys.exit(f"error: {language}: Qt does not use the forms {sorted(by_form)} in a row")
        examples = [pick(by_form[index]) for index in range(len(by_form))]
        print(f'"{language}": "plural_examples": {json.dumps(examples)}')
        if language not in project.languages or project.plural_examples(language) != examples:
            different.append(language)
    if different:
        print("Not as in languages.json:", ", ".join(different))
        sys.exit(1)
    print(f"{len(languages)} languages: as in languages.json")


if __name__ == "__main__":
    main()
