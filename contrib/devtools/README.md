Contents
========
This directory contains tools for developers working on this repository.

deterministic-fuzz-coverage
===========================

A tool to check for non-determinism in fuzz coverage. To get the help, run:

```
cargo run --manifest-path ./contrib/devtools/deterministic-fuzz-coverage/Cargo.toml -- --help
```

To execute the tool, compilation has to be done with the build options:

```
-DCMAKE_C_COMPILER='clang' -DCMAKE_CXX_COMPILER='clang++' -DBUILD_FOR_FUZZING=ON -DCMAKE_CXX_FLAGS='-fprofile-instr-generate -fcoverage-mapping'
```

Both llvm-profdata and llvm-cov must be installed. Also, the qa-assets
repository must have been cloned. Finally, a fuzz target has to be picked
before running the tool:

```
cargo run --manifest-path ./contrib/devtools/deterministic-fuzz-coverage/Cargo.toml -- $PWD/build_dir $PWD/qa-assets/fuzz_corpora fuzz_target_name
```

deterministic-unittest-coverage
===========================

A tool to check for non-determinism in unit-test coverage. To get the help, run:

```
cargo run --manifest-path ./contrib/devtools/deterministic-unittest-coverage/Cargo.toml -- --help
```

To execute the tool, compilation has to be done with the build options:

```
-DCMAKE_C_COMPILER='clang' -DCMAKE_CXX_COMPILER='clang++' -DCMAKE_CXX_FLAGS='-fprofile-instr-generate -fcoverage-mapping'
```

Both llvm-profdata and llvm-cov must be installed.

```
cargo run --manifest-path ./contrib/devtools/deterministic-unittest-coverage/Cargo.toml -- $PWD/build_dir <boost unittest filter>
```

clang-format-diff.py
===================

A script to format unified git diffs according to [.clang-format](../../src/.clang-format).

Requires `clang-format`, installed e.g. via `brew install clang-format` on macOS,
or `sudo apt install clang-format` on Debian/Ubuntu.

For instance, to format the last commit with 0 lines of context,
the script should be called from the git root folder as follows.

```
git diff -U0 HEAD~1.. | ./contrib/devtools/clang-format-diff.py -p1 -i -v
```

gen-manpages.py
===============

Generate the seven Bells Core manuals using [help2man](https://www.gnu.org/software/help2man/).
Run from the repository root. The defaults are `build/bin` for programs and
`doc/man` for output. Override the build root with `BUILDDIR`, the output
directory with `MANDIR` and the help2man executable with `HELP2MAN`.

The generator checks for a common version before producing pages. The daemon
and Qt use a temporary data directory with `-noconf -nosettings` for both
version and help. Qt runs in English and needs a working display. For local
development, `--skip-missing-binaries` permits a partial build. For a release
use `--expected-version` with the exact Git tag, including `v`. This requires
all seven binaries and excludes development suffixes.

### Stage and verify release documentation

Use one fresh full build, as in the [release process](/doc/release-process.md).
Set `VERSION` without the leading `v` and `BUILDDIR` to the absolute build
directory. This Linux example uses Xvfb, xcb and groff. On a working desktop
omit `QT_QPA_PLATFORM=xcb xvfb-run -a`. Record the tool versions and generation
date. Keep the date fixed across runs since help2man prints the month and year.

```bash
set -euo pipefail
: "${VERSION:?}" "${BUILDDIR:?}"
stage=$(mktemp -d)
echo "Review files in $stage"
(
    export TOPDIR="$PWD" BUILDDIR BELLSD="$BUILDDIR/bin/bellsd"
    export HOME="$stage/home" XDG_CONFIG_HOME="$stage/config" XDG_DATA_HOME="$stage/data"
    export LC_ALL=C.UTF-8 TZ=UTC
    mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME"
    for pass in first "second pass"; do
        out="$stage/$pass"
        MANDIR="$out/man" QT_QPA_PLATFORM=xcb xvfb-run -a \
            python3 contrib/devtools/gen-manpages.py --expected-version "v$VERSION"
        EXAMPLE_CONF_FILE="$out/bells.conf" bash contrib/devtools/gen-bells-conf.sh
        for name in bells bellsd bells-cli bells-qt bells-tx bells-util bells-wallet; do
            groff -man -Tutf8 "$out/man/$name.1" > /dev/null
        done
        grep -Fxq '#server=1' "$out/bells.conf"
    done
    diff -ru "$stage/first" "$stage/second pass"
)
```

Review rendering warnings and compare `$stage/first/man` with `doc/man`
and `$stage/first/bells.conf` with `share/examples/bells.conf`. Check the
option lists against the intended build features. Copy only reviewed changes.
CMake installs pages from the source tree. With `INSTALL_MAN=ON`, check them
after copying, using the same build and the default Unix install layout.
Install into a disposable prefix so any additional tools stay there too.

```bash
set -eu
prefix="${stage:?}/install"
cmake --install "${BUILDDIR:?}" --prefix "$prefix"
for name in bells bellsd bells-cli bells-qt bells-tx bells-util bells-wallet; do
    test -x "$prefix/bin/$name"
    cmp "$stage/first/man/$name.1" "$prefix/share/man/man1/$name.1"
done
```

Check the installed versions again with the same isolated environment and
`BUILDDIR="$prefix"`, writing to a fresh `MANDIR`. Remove the temporary
directory when the review is complete.

headerssync-params.py
=====================

A script to generate optimal parameters for the headerssync module (stored in src/kernel/chainparams.cpp). It takes no command-line
options, as all its configuration is set at the top of the file. It runs many times faster inside PyPy. Invocation:

```bash
pypy3 contrib/devtools/headerssync-params.py
```

gen-bells-conf.sh
=================

Generate `share/examples/bells.conf` from `bellsd --help`. The script runs
both version and help with a temporary data directory, `-noconf` and
`-nosettings`. It checks the generated example for `#server=1` before writing.
Set `BUILDDIR` to the build root or `BELLSD` to the daemon executable.
`EXAMPLE_CONF_FILE` overrides the destination, including `SHARE_EXAMPLES_DIR`.

```bash
BELLSD="$PWD/build/bin/bellsd" EXAMPLE_CONF_FILE="$PWD/build/bells.conf" \
    bash contrib/devtools/gen-bells-conf.sh
```

Use the [two-pass check](#stage-and-verify-release-documentation) for releases.
Run `python3 contrib/devtools/test_release_docs.py` to test both generators
with temporary binaries and help2man.

circular-dependencies.py
========================

Run this script from the root of the source tree (`src/`) to find circular dependencies in the source code.
This looks only at which files include other files, treating the `.cpp` and `.h` file as one unit.

Example usage:

    cd .../src
    ../contrib/devtools/circular-dependencies.py {*,*/*,*/*/*}.{h,cpp}
