#!/usr/bin/env python3
"""
CI version-badge sync for the Anti-DDoS repository.

Reads the newest release version from the top of ``CHANGELOG.md`` (the first
``## [x.y.z]`` header; ``[Unreleased]`` is never a release) and makes the
README badge row match it. The ``Version-x.y.z`` and ``Changelog-vx.y.z``
shields.io badges embed the version in their URL labels, so they drift from
the changelog whenever a release is cut but the README is not updated.

Modes (see .github/workflows/ci.yml):
    python ci/sync_version.py                  # edit README badges in place
    python ci/sync_version.py --check          # verify badges match; exit 1 on drift
    python ci/sync_version.py --print-version  # print the top version, no edits

Exit codes:
    0 = ok (in sync, or successfully synced / printed)
    1 = drift detected (``--check``), or badges missing (edit mode)
    2 = usage/environment error (bad args, missing files, no release header)
"""

import re
import sys

CHANGELOG = 'CHANGELOG.md'
README = 'README.md'

# The badge URL labels embed the version: .../badge/Version-2.1.1-blue?...
VERSION_BADGE_RE = re.compile(r'badge/Version-(\d+\.\d+\.\d+)-')
CHANGELOG_BADGE_RE = re.compile(r'badge/Changelog-v(\d+\.\d+\.\d+)-')

CHANGELOG_HEADER_RE = re.compile(r'^## \[(\d+\.\d+\.\d+)\]')


def read_preserving(path):
    """Read a file keeping its exact line endings (CRLF stays CRLF)."""
    with open(path, encoding='utf-8', newline='') as fh:
        return fh.read()


def write_preserving(path, text):
    """Write a file without normalizing its line endings."""
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        fh.write(text)


def top_version(changelog_text):
    """Return the newest release version from CHANGELOG, or None."""
    for line in changelog_text.splitlines():
        m = CHANGELOG_HEADER_RE.match(line)
        if m:
            return m.group(1)
    return None


def badge_versions(readme_text):
    """Return (version_badge, changelog_badge) versions found in README."""
    vm = VERSION_BADGE_RE.search(readme_text)
    cm = CHANGELOG_BADGE_RE.search(readme_text)
    return (vm.group(1) if vm else None,
            cm.group(1) if cm else None)


def sync_readme(readme_text, version):
    """Return (new_text, changed) with both badges rewritten to version."""
    new_text = VERSION_BADGE_RE.sub(
        lambda m: f'badge/Version-{version}-', readme_text)
    new_text = CHANGELOG_BADGE_RE.sub(
        lambda m: f'badge/Changelog-v{version}-', new_text)
    return new_text, new_text != readme_text


def drift_report(readme_text, version):
    """Return a list of human-readable drift descriptions."""
    badge_v, changelog_badge_v = badge_versions(readme_text)
    drift = []
    if badge_v is None:
        drift.append('Version badge not found in README')
    elif badge_v != version:
        drift.append(
            f'Version badge says {badge_v}, changelog says {version}')
    if changelog_badge_v is None:
        drift.append('Changelog badge not found in README')
    elif changelog_badge_v != version:
        drift.append(
            f'Changelog badge says {changelog_badge_v}, changelog says '
            f'{version}')
    return drift


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]

    mode = 'edit'
    if '--check' in argv:
        mode = 'check'
    if '--print-version' in argv:
        mode = 'print'

    try:
        changelog = read_preserving(CHANGELOG)
        readme = read_preserving(README)
    except FileNotFoundError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2

    version = top_version(changelog)
    if version is None:
        print('ERROR: no ## [x.y.z] release header found in '
              f'{CHANGELOG}.', file=sys.stderr)
        return 2

    if mode == 'print':
        print(version)
        return 0
    if mode == 'check':
        return run_check(readme, version)
    return run_edit(readme, version)


def run_check(readme, version):
    """Verify README badges match the changelog version (exit 1 on drift)."""
    drift = drift_report(readme, version)
    if drift:
        print('README version badges DRIFT from the changelog:')
        for item in drift:
            print(f'  - {item}')
        return 1
    print('README version badges match the changelog (v'
          f'{version}).')
    return 0


def run_edit(readme, version):
    """Rewrite README badges to the changelog version (idempotent).

    Missing badges are an error, not a success: ``sync_readme`` would
    no-op and there would be nothing to keep in sync.
    """
    missing = [d for d in drift_report(readme, version)
               if 'not found' in d]
    if missing:
        print('ERROR: README badges cannot be synced:')
        for item in missing:
            print(f'  - {item}')
        return 1
    new_readme, changed = sync_readme(readme, version)
    if changed:
        write_preserving(README, new_readme)
        print(f'README version badges synced to v{version}.')
        return 0
    print(f'README version badges already match (v{version}); no change.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
