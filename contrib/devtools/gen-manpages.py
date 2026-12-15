#!/usr/bin/env python3
# Copyright (c) 2022-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

BINARIES = ('bells', 'bellsd', 'bells-cli', 'bells-tx', 'bells-wallet', 'bells-util', 'bells-qt')


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Bells Core manual pages from a single build.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('-s', '--skip-missing-binaries', action='store_true',
                      help='skip executables absent from a partial development build')
    mode.add_argument('--expected-version', metavar='VERSION',
                      help='require all seven binaries at this exact release version, e.g. v4.0.0rc1')
    args = parser.parse_args()
    if args.expected_version is not None and not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+(?:rc[1-9][0-9]*)?', args.expected_version):
        parser.error('expected a version such as v4.0.0 or v4.0.0rc1')

    topdir = os.getenv('TOPDIR') or subprocess.check_output(
        [os.getenv('GIT', 'git'), 'rev-parse', '--show-toplevel'], text=True).rstrip()
    bindir = Path(os.getenv('BUILDDIR', os.path.join(topdir, 'build'))).absolute() / 'bin'
    mandir = Path(os.getenv('MANDIR', os.path.join(topdir, 'doc/man'))).absolute()
    help2man = os.getenv('HELP2MAN', 'help2man')
    if os.path.dirname(help2man):
        help2man = os.path.abspath(help2man)

    with tempfile.TemporaryDirectory(prefix='bells-manpages-') as datadir:
        env = dict(os.environ, XDG_CONFIG_HOME=datadir, XDG_DATA_HOME=datadir, LC_ALL='C.UTF-8')
        programs: dict[str, list[str]] = {}
        version = args.expected_version
        copyright_text = ''
        for name in BINARIES:
            binary = bindir / name
            if not binary.is_file() or not os.access(binary, os.X_OK):
                if args.skip_missing_binaries:
                    print(f'{binary} missing or not executable. Skipping...', file=sys.stderr)
                    continue
                sys.exit(f'{binary} missing or not executable')

            options = []
            if name in ('bellsd', 'bells-qt'):
                options = [f'-datadir={datadir}', '-noconf', '-nosettings']
            if name == 'bells-qt':
                options.append('--lang=en')
            output = subprocess.check_output([binary, *options, '--version'], env=env, text=True)
            first_line, _, copyright_block = output.partition('\n')
            # bellsd prints the executable name after its version.
            match = re.search(r'\bv[0-9]\S+', first_line)
            if not match or not copyright_block.startswith('Copyright (C)'):
                sys.exit(f'Unexpected --version output from {binary}: {first_line!r}')
            if version is None:
                version = match.group()
            if match.group() != version:
                sys.exit(f'{binary} reports {match.group()}, expected {version}')
            if not copyright_text:
                copyright_text = copyright_block.strip()
            programs[name] = options

        if not programs:
            sys.exit(f'No binaries found in {bindir}')
        if version.endswith('-dirty'):
            print('WARNING: Do not commit manual pages generated from dirty binaries.', file=sys.stderr)

        footer = Path(datadir) / 'footer.h2m'
        references = ', '.join(f'{name}(1)' for name in BINARIES)
        footer.write_text(f'[COPYRIGHT]\n{copyright_text}\n[SEE ALSO]\n{references}\n', encoding='utf8')

        # Finish the entire set before replacing any existing page.
        mandir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=mandir) as staging:
            for name, options in programs.items():
                page = Path(staging) / f'{name}.1'
                print(f'Generating {mandir / page.name}…')
                # help2man can accept partial stdout from a failed program.
                # Check the exit status directly for release builds.
                if args.expected_version:
                    subprocess.run([bindir / name, *options, '--help'], env=env, stdout=subprocess.DEVNULL, check=True)
                # help2man runs a shell command. Use the fixed relative name
                # so the build path never needs to be interpreted by a shell.
                subprocess.run([
                    help2man, '-N', '--version-string=' + version, f'--include={footer}',
                    '-o', page, '--help-option=' + shlex.join([*options, '--help']), f'./{name}',
                ], cwd=bindir, env=env, check=True)
                content = page.read_text(encoding='utf8')
                if f'"{name} {version}"' not in content or '.SH OPTIONS' not in content:
                    sys.exit(f'Incomplete or incorrectly versioned manual page for {name}')
            for name in programs:
                page = Path(staging) / f'{name}.1'
                page.replace(mandir / page.name)


if __name__ == '__main__':
    main()
