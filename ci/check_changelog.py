#!/usr/bin/env python3
"""
CI changelog compliance check for the Anti-DDoS repository.

Three checks:

1. **Order** (always runs): version headers (``## [x.y.z]``) must appear
   newest-first (strictly descending semver), and an ``## [Unreleased]``
   section must exist — the project's draft-first workflow targets it.

2. **Dates** (always runs): every ``## [x.y.z]`` release header must carry a
   date suffix (``- YYYY`` or ``- YYYY-MM-DD``, e.g. ``## [2.1.1] - 2026-08-06``);
   undated or malformed headers fail the build. ``[Unreleased]`` is exempt.

3. **Diff** (runs when ``CHANGELOG_BASE_SHA`` is set): if any user-visible
   file changed since that base commit, the ``[Unreleased]`` section of
   ``CHANGELOG.md`` must have changed too, so merged work never ships
   unlogged (AGENTS.md "do not let finished work ship unlogged").

Exit codes: 0 = pass, 1 = compliance failure, 2 = environment/usage error.

Usage in CI (see .github/workflows/ci.yml):
    CHANGELOG_BASE_SHA=<sha> python ci/check_changelog.py

Local usage:
    python ci/check_changelog.py                 # order + date checks
    python ci/check_changelog.py --base <sha>    # order + date + diff check
"""

import os
import re
import subprocess
import sys

CHANGELOG = 'CHANGELOG.md'

# Headers that need a changelog entry when changed (relative to repo root).
# Everything else is either the changelog itself, CI/infra, or runtime state.
EXEMPT_PREFIXES = (
    '.freebuff/',
    '__pycache__/',
    '.pytest_cache/',
    '.mypy_cache/',
    '.git/',
    # CI infra: changing the workflow or this script is not user-visible.
    '.github/',
    'ci/',
    # Internal agent plans, not user-facing features.
    'plans/',
)
EXEMPT_EXACT = {
    'CHANGELOG.md',
    '.gitignore',
    '.flake8',
    'mypy.ini',
    'blocked_ips.txt',
    'excluded_ips.txt',
    'coverage.xml',
    '.coverage',
}
EXEMPT_SUFFIXES = ('.log', '.db', '.db-wal', '.db-shm')
EXEMPT_TMP_PREFIX = '.tmp_'

VERSION_RE = re.compile(r'^## \[(\d+)\.(\d+)\.(\d+)\]')
UNRELEASED_RE = re.compile(r'^## \[Unreleased\]')
ANY_HEADER_RE = re.compile(r'^## \[')

# A release header must carry a date: '- YYYY' or '- YYYY-MM-DD'.
# End-anchored so partial dates ('- 2026-08') or unpadded dates
# ('- 2026-8-6') cannot slip through as year-only via backtracking.
DATE_RE = re.compile(
    r'^## \[\d+\.\d+\.\d+\] - (\d{4})(?:-(\d{2})-(\d{2}))?$')


def is_exempt(path):
    """Return True if a changed path never requires a changelog entry."""
    p = path.replace('\\', '/')
    if any(p.startswith(prefix) for prefix in EXEMPT_PREFIXES):
        return True
    if p in EXEMPT_EXACT:
        return True
    if p.endswith(EXEMPT_SUFFIXES):
        return True
    if os.path.basename(p).startswith(EXEMPT_TMP_PREFIX):
        return True
    return False


def check_order(text):
    """Verify version headers are newest-first and [Unreleased] exists."""
    errors = []
    versions = []  # (major, minor, patch)
    seen_unreleased = False
    for line in text.splitlines():
        m = VERSION_RE.match(line)
        if m:
            versions.append(tuple(int(x) for x in m.groups()))
            continue
        if UNRELEASED_RE.match(line):
            seen_unreleased = True

    if not seen_unreleased:
        errors.append('[Unreleased] section is missing (the draft-first '
                      'workflow targets it).')

    for i in range(1, len(versions)):
        if versions[i] >= versions[i - 1]:
            cur = '.'.join(map(str, versions[i - 1]))
            nxt = '.'.join(map(str, versions[i]))
            errors.append(
                f'Version headers are not newest-first: {nxt} appears after '
                f'{cur}. Move newer releases above older ones.')
    return errors


def check_dates(text):
    """Verify every release header carries a date suffix.

    Accepts ``- YYYY`` or ``- YYYY-MM-DD`` (the v1.2 baseline is year-only).
    Rejects undated headers and malformed dates (e.g. month 13).
    ``[Unreleased]`` headers are exempt.
    """
    errors = []
    for line in text.splitlines():
        if not VERSION_RE.match(line):
            continue
        m = DATE_RE.match(line)
        if m is None:
            errors.append(f'Release header is not dated (expected a suffix '
                          f'"- YYYY" or "- YYYY-MM-DD"): {line}')
            continue
        month = int(m.group(2)) if m.group(2) else None
        day = int(m.group(3)) if m.group(3) else None
        if month is not None and (month < 1 or month > 12):
            errors.append(f'Release header has an invalid month: {line}')
        if day is not None and (day < 1 or day > 31):
            errors.append(f'Release header has an invalid day: {line}')
    return errors


def unreleased_section(text):
    """Return the [Unreleased] section body, or None if missing."""
    lines = text.splitlines()
    start = next(
        (i for i, line in enumerate(lines) if UNRELEASED_RE.match(line)), None)
    if start is None:
        return None
    body = []
    for line in lines[start + 1:]:
        if ANY_HEADER_RE.match(line):
            break
        body.append(line)
    return '\n'.join(body).strip()


def git(args, cwd=None):
    """Run a git command, returning (returncode, stdout).

    stdout is returned raw (no ``strip()``) because porcelain status lines
    begin with an index column that may be a literal space; stripping would
    shift path offsets. Callers use ``splitlines()`` which handles the
    trailing newline.
    """
    proc = subprocess.run(['git'] + args, capture_output=True, text=True,
                          cwd=cwd)
    return proc.returncode, proc.stdout


def changed_files_since(base_sha):
    """Return non-exempt changed files between base_sha and the current tree.

    Includes committed changes since ``base_sha`` plus any staged/unstaged
    working-tree changes, so local runs against a dirty tree behave the
    same as CI (where the tree is clean).
    """
    changed = set()
    rc, out = git(['diff', '--name-only', f'{base_sha}...HEAD'])
    if rc != 0:
        rc, out = git(['diff', '--name-only', f'{base_sha}..HEAD'])
    if rc != 0:
        raise RuntimeError(f'git diff against {base_sha} failed')
    changed.update(out.splitlines())
    # Working tree: staged + unstaged + untracked files (covers dirty
    # local runs; ``git diff`` alone cannot see untracked files).
    rc, out = git(['status', '--porcelain', '--untracked-files=all'])
    if rc == 0:
        for line in out.splitlines():
            if len(line) <= 3:
                continue
            path = line[3:]  # porcelain format: 'XY path'
            if ' -> ' in path:  # rename: 'R  old -> new'
                path = path.split(' -> ', 1)[1]
            changed.add(path)
    return [f for f in changed if f and not is_exempt(f)]


def check_diff(base_sha):
    """Verify [Unreleased] changed whenever user-visible files changed."""
    changed = changed_files_since(base_sha)
    if not changed:
        return []  # nothing user-visible -> nothing to log

    rc, base_text = git(['show', f'{base_sha}:{CHANGELOG}'])
    base_section = unreleased_section(base_text) if rc == 0 else ''
    if base_section is None:
        base_section = ''  # base had no [Unreleased]; treat as empty

    with open(CHANGELOG, encoding='utf-8') as fh:
        head_section = unreleased_section(fh.read())

    if head_section is None:
        return ['[Unreleased] section is missing in CHANGELOG.md.']
    if base_section == head_section:
        files = ', '.join(changed)
        return [
            f'{len(changed)} user-visible file(s) changed but [Unreleased] '
            f'was not updated: {files}. '
            'Add a CHANGELOG.md [Unreleased] entry (see AGENTS.md).'
        ]
    return []


def parse_base_arg(argv):
    """Return (base_sha, error). base_sha may be None to skip the diff check."""
    if '--base' in argv:
        i = argv.index('--base')
        if i + 1 >= len(argv):
            return None, '--base requires a SHA argument'
        return argv[i + 1], None
    env = os.environ.get('CHANGELOG_BASE_SHA', '').strip()
    zeros = '0' * 40
    if not env or env == zeros:
        return None, None
    return env, None


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    base_sha, arg_err = parse_base_arg(argv)
    if arg_err:
        print(f'ERROR: {arg_err}', file=sys.stderr)
        return 2

    try:
        with open(CHANGELOG, encoding='utf-8') as fh:
            text = fh.read()
    except FileNotFoundError:
        print(f'ERROR: {CHANGELOG} not found', file=sys.stderr)
        return 2

    errors = check_order(text) + check_dates(text)
    if base_sha:
        try:
            errors += check_diff(base_sha)
        except RuntimeError as exc:
            print(f'ERROR: {exc}', file=sys.stderr)
            return 2
    else:
        print('INFO: no base SHA — static checks only (diff check skipped).')

    if errors:
        print('CHANGELOG compliance FAILED:')
        for e in errors:
            print(f'  - {e}')
        return 1

    print('CHANGELOG compliance OK (order newest-first, all releases dated, '
          f'{"diff [" + base_sha[:8] + "]" if base_sha else "static checks"}).')
    return 0


if __name__ == '__main__':
    sys.exit(main())
