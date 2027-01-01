#!/usr/bin/env python3
"""One-edit mutants of the driver's guards: every active mutant must make the host tests fail.

  SE05X_GENERATED=<build dir>/se05x_generated tools/mutants/mutants.py [--jobs N] [--only ID] [--list]
      [--catalogue FILE ... | --all]
  tools/mutants/mutants.py --selftest

SE05X_GENERATED names the directory with the generated se05x_version.h (the build tree's se05x_generated).

Each mutant is one textual edit (file, old text, new text, occurrence) applied to a copy of inc/, src/ and tests/ in a
scratch directory; the copy is compiled with the host test flags, twice (irreversible operations off and on), and run.
The unedited tree is built and run first; when it fails the run stops (exit 2), since a failing test would
count as a kill. A mutant is KILLED when a test fails or a static_assert fires; it SURVIVES when every test passes, which is a finding:
a guard that no test checks. An edit whose text is not in the file is BROKEN (the catalogue drifted from the code),
and an edit that does not compile for another reason is BROKEN too. The run exits 1 when a mutant survives or breaks.

The mutants are in the data files next to this script, one per area (format in the header of hrot.txt). core.txt holds
one mutant per guard of a safety rule and is what runs by default; `--catalogue FILE` runs another file, `--all` every
one. An entry with a "= reason" line is equivalent: the edit cannot change what a caller sees, so it is listed and not
run. CI runs the same files with the real CMake build (.github/workflows/ci-mutation.yml).

Policy (docs/testing.md, "Mutation"): every comparison, counter, constant and status-word mapping that guards a
safety rule (S-01 to S-17) has a mutant; a survivor is fixed by a test, never by deleting the mutant.
"""
from __future__ import annotations

import concurrent.futures
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parent.parent.parent

# The test build's library hardening, so an out-of-range access traps (a kill) instead of passing unseen.
FLAGS = ['-std=c++20', '-fno-exceptions', '-fno-rtti', '-w', '-O0', '-D_GLIBCXX_ASSERTIONS=1',
         '-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST']
SKIP_TESTS = ('test_kconfig.cpp', 'test_version.cpp')
TIMEOUT_S = 600  # a mutant that hangs the tests is killed: every wait of the library is bounded


def load_catalogue(path: Path) -> tuple[list, dict[str, str]]:
    """The mutants of a data file (format in its header), and its equivalent ones with their reasons."""
    items: list = []
    equivalent: dict[str, str] = {}
    cur = None
    for line in path.read_text().splitlines():
        if not line.strip() or line.startswith('#'):
            continue
        if line[0] in '-+' and cur is not None and (len(line) == 1 or line[1] == ' '):
            cur[2 if line[0] == '-' else 3].append(line[2:])
        elif line.startswith('= ') and cur is not None:
            equivalent[cur[0]] = line[2:]
        else:
            mid, rel, what = (x.strip() for x in line.split('|', 2))
            cur = [mid, rel, [], [], what]
            items.append(cur)
    return [(m, rel, '\n'.join(o), '\n'.join(n), 1, w) for m, rel, o, n, w in items], equivalent


def apply_edit(text: str, old: str, new: str, nth: int) -> str | None:
    """`text` with the `nth` occurrence of `old` replaced, or None when there are fewer occurrences."""
    if text.count(old) < nth:
        return None
    parts = text.split(old)
    return old.join(parts[:nth]) + new + old.join(parts[nth:])


def run_one(item, work_root: str, cxx: str):
    mid, rel, old, new, nth, what = item
    work = Path(tempfile.mkdtemp(prefix='mut-' + mid + '-', dir=work_root))
    for d in ('inc', 'src', 'tests'):
        shutil.copytree(ROOT / d, work / d,
                        ignore=shutil.ignore_patterns('compile_fail', 'fuzz', 'install_consumer'))
    if rel is not None:
        path = work / rel
        edited = apply_edit(path.read_text(), old, new, nth)
        if edited is None:
            shutil.rmtree(work, ignore_errors=True)
            return mid, 'BROKEN', 'pattern not found: ' + old[:60]
        path.write_text(edited)
    tests = sorted(str(p) for p in (work / 'tests').glob('test_*.cpp') if p.name not in SKIP_TESTS)
    generated = os.environ.get('SE05X_GENERATED', str(ROOT / 'build' / 'se05x_generated'))
    verdict = ('SURVIVED', what)
    for irreversible in ('0', '1'):
        exe = work / f'tests_{irreversible}'
        build = subprocess.run([cxx, *FLAGS, f'-DSE05X_ENABLE_IRREVERSIBLE={irreversible}', '-I' + str(work / 'inc'),
                                '-I' + str(work / 'tests'), '-I' + generated, *tests, '-o', str(exe)],
                               capture_output=True, text=True)
        if build.returncode != 0:
            if 'static assert' in build.stderr or 'static_assert' in build.stderr:
                verdict = ('KILLED', 'a static_assert failed')
            else:
                lines = build.stderr.strip().splitlines() or ['?']
                verdict = ('BROKEN', 'build failed: ' + lines[-1][:80])
            break
        try:
            failed = subprocess.run([str(exe)], capture_output=True, text=True, timeout=TIMEOUT_S).returncode != 0
        except subprocess.TimeoutExpired:
            failed = True
        if failed:
            verdict = ('KILLED', 'a test failed')
            break
    shutil.rmtree(work, ignore_errors=True)
    return mid, verdict[0], verdict[1]


def catalogues() -> list[Path]:
    return sorted(HERE.glob('*.txt'))


def selftest() -> int:
    """The catalogues are well formed and every active pattern is in its file exactly as written."""
    bad = 0
    mutants = [m for f in catalogues() for m in load_catalogue(f)[0]]
    ids = [m[0] for m in mutants]
    if len(ids) != len(set(ids)):
        print('duplicate mutant id')
        bad += 1
    for mid, rel, old, new, nth, _ in mutants:
        if old == new:
            print(f'{mid}: the edit changes nothing')
            bad += 1
        text = (ROOT / rel).read_text()
        if apply_edit(text, old, new, nth) is None:
            print(f'{mid}: {old!r} not in {rel} (occurrence {nth})')
            bad += 1
    print(f'selftest: {len(mutants)} mutants in {len(catalogues())} catalogues, {bad} problem(s)')
    return 1 if bad else 0


def main() -> int:
    args = sys.argv[1:]
    if '--selftest' in args:
        return selftest()
    jobs = int(args[args.index('--jobs') + 1]) if '--jobs' in args else 4
    only = args[args.index('--only') + 1] if '--only' in args else None
    cxx = os.environ.get('CXX', 'c++')
    pool_items: list = []
    equivalent: dict[str, str] = {}
    files = catalogues() if '--all' in args else [Path(a) for i, a in enumerate(args) if args[i - 1] == '--catalogue']
    for f in files or [HERE / 'core.txt']:
        loaded, eq = load_catalogue(f)
        pool_items += loaded
        equivalent.update(eq)
    if '--list' in args:
        for m in pool_items:
            print(f'{m[0]:24} {m[1]:28} {m[5]}')
        return 0
    for mid, reason in equivalent.items():
        print(f'{mid:20} EQUIVALENT {reason}')
    items = [m for m in pool_items if only in (None, m[0]) and m[0] not in equivalent]
    with tempfile.TemporaryDirectory(prefix='se05x-mutants-') as work_root:
        # The unedited tree must build and pass, or a failing test would count as a kill.
        _, base, note = run_one(('baseline', None, '', '', 1, 'the unedited tree'), work_root, cxx)
        if base != 'SURVIVED':
            print(f'baseline {base}: {note}; fix the tests before reading any verdict')
            return 2
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
            results = list(pool.map(lambda m: run_one(m, work_root, cxx), items))
    bad = 0
    for mid, verdict, note in results:
        print(f'{mid:20} {verdict:9} {note}')
        bad += verdict != 'KILLED'
    print(f'{len(results)} mutants, {len(results) - bad} killed, {bad} not killed; '
          f'{len(equivalent)} equivalent not run')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
