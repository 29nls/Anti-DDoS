#!/usr/bin/env python3
"""
Config Loader Module for Anti-DDoS System v2.1

Loads external configuration from an optional config file, merges it over
the application defaults, and validates every value. GUI-free and usable
with only the Python standard library (PyYAML is optional).

File resolution (first existing file that parses successfully wins, in
priority order):
    1. config.yaml  -- only if PyYAML is installed
    2. config.yml   -- only if PyYAML is installed
    3. config.json  -- stdlib json, always available

Per-environment profiles: pass ``profile='name'`` to load config.<name>.yaml
/.yml/.json instead of the base names. The application typically loads the
base config first and the profile on top (profile wins). Profile names are
restricted to letters, digits, '_' and '-' so a hostile --profile argument
can never escape the config directory.

Validation is lenient by design: a bad value, unknown key, or unparsable
file NEVER raises. The offending entry falls back to the default and a
human-readable warning is returned so the application can log it. This
keeps a broken config file from crashing a Windows desktop app at startup.
If the preferred file is unreadable, the next candidate is still tried
(e.g. a broken config.yaml does not block a valid config.json).

Note: path values (LOG_FILE, DB_PATH) are validated as strings only;
writability/validity of the target location is not checked here.

Usage:
    from config_loader import load_config

    overrides, warnings = load_config(DEFAULTS, SCRIPT_DIR)
    DEFAULTS.update(overrides)          # merge over defaults
    for w in warnings:
        logger.warning(f'Config: {w}')
"""

import copy
import json
import os
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

# =============================================================================
# Schema
# =============================================================================
# key -> (human-readable description, validator callable).
# Validators must return True for acceptable values. Booleans are checked
# explicitly because `bool` is a subclass of `int` in Python.


def _is_positive_number(value: Any) -> bool:
    """True for int/float > 0 (excluding bool)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0


def _is_positive_int(value: Any) -> bool:
    """True for int > 0 (excluding bool)."""
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _is_non_negative_int(value: Any) -> bool:
    """True for int >= 0 (excluding bool)."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_bool(value: Any) -> bool:
    """True for real booleans only (rejects 0/1)."""
    return isinstance(value, bool)


def _is_nonempty_string(value: Any) -> bool:
    """True for non-empty strings (after stripping)."""
    return isinstance(value, str) and len(value.strip()) > 0


def _is_string_list(value: Any) -> bool:
    """True for a list of non-empty strings (the list itself may be empty)."""
    return isinstance(value, list) and all(
        isinstance(item, str) and len(item.strip()) > 0 for item in value
    )


#: Allowed characters in a profile name (blocks path traversal via --profile)
_PROFILE_NAME_RE = re.compile(r'^[A-Za-z0-9_-]+$')


def is_valid_profile_name(name: str) -> bool:
    """True for a safe profile name (letters, digits, '_' or '-')."""
    return bool(_PROFILE_NAME_RE.fullmatch(name))


def _is_profile_name(value: Any) -> bool:
    """True for a safe profile name or an empty string (explicitly no profile)."""
    return isinstance(value, str) and (
        value.strip() == '' or is_valid_profile_name(value.strip())
    )


SCHEMA: Dict[str, Tuple[str, Callable[[Any], bool]]] = {
    # Rate limiting
    'RATE_LIMIT_INTERVAL': ('positive number', _is_positive_number),
    'RATE_LIMIT_BURST': ('positive integer', _is_positive_int),
    # Threshold-based auto-blocking
    'AUTO_BLOCK_THRESHOLD': ('positive integer', _is_positive_int),
    'AUTO_BLOCK_ENABLED': ('boolean', _is_bool),
    # Logging
    'LOG_FILE': ('non-empty string', _is_nonempty_string),
    'LOG_MAX_SIZE': ('positive integer', _is_positive_int),
    'LOG_BACKUP_COUNT': ('non-negative integer', _is_non_negative_int),
    # Persistent attack history (SQLite)
    'DB_PATH': ('non-empty string', _is_nonempty_string),
    # Active detection rule set (attack type names; order is re-canonicalized
    # by the application, unknown names are ignored with a warning)
    'RULES': ('list of rule names (strings)', _is_string_list),
    # Per-environment profile name (empty = no profile). Overridden by the
    # --profile command-line flag when both are present.
    'CONFIG_PROFILE': ('profile name (letters, digits, _ or -)', _is_profile_name),
}


def _yaml_available() -> bool:
    """Check if PyYAML is installed (optional dependency)."""
    try:
        import yaml  # noqa: F401  (only needed at runtime when parsing .yaml)
        return True
    except ImportError:
        return False


def _candidate_names(profile: Optional[str] = None) -> Tuple[str, ...]:
    """Return config file names in priority order for this environment.

    With a profile, the profile-specific variants (config.<profile>.yaml,
    .yml, .json) are returned instead of the base names.
    """
    stem = f'config.{profile}' if profile else 'config'
    if _yaml_available():
        return (f'{stem}.yaml', f'{stem}.yml', f'{stem}.json')
    return (f'{stem}.json', f'{stem}.yaml', f'{stem}.yml')


def profile_file_exists(search_dir: str, profile: str) -> bool:
    """Return True if a config file exists for the given profile name.

    Lets callers distinguish "profile file exists but is empty" from
    "no profile file found at all". An invalid profile name always returns
    False (it is never allowed to touch the filesystem).
    """
    if not is_valid_profile_name(profile):
        return False
    search_path = Path(search_dir)
    return any((search_path / name).is_file() for name in _candidate_names(profile))


def discover_profiles(search_dir: str) -> List[str]:
    """Return the profile names with config files present in ``search_dir``.

    Scans for ``config.<name>.json`` / ``.yaml`` / ``.yml`` files (the base
    ``config.*`` files themselves are never profiles) and returns the names
    sorted and deduplicated. Two filters keep the result usable:

    - ``is_valid_profile_name`` — names containing ``/``, ``\\``, ``..`` or
      other path-hostile characters can never appear, so a weird file on
      disk can never turn into a suggested profile.
    - the reserved name ``example`` — ``config.example.*`` are the shipped
      documentation templates, not loadable per-environment profiles, so
      they are never suggested.

    Used by the Settings dialog to populate the profile dropdown. A missing
    or unreadable directory simply yields no profiles (never raises).
    """
    search_path = Path(search_dir)
    profiles: Set[str] = set()
    try:
        entries = search_path.iterdir()
    except OSError:
        return []
    prefix = 'config.'
    for entry in entries:
        if not entry.is_file():
            continue
        stem = entry.stem  # e.g. 'config.aggressive' for 'config.aggressive.json'
        if not stem.startswith(prefix):
            continue
        name = stem[len(prefix):]
        if name and name != 'example' and is_valid_profile_name(name):
            profiles.add(name)
    return sorted(profiles)


def _read_file(filepath: Path) -> Any:
    """Parse a config file (JSON or YAML based on extension)."""
    if filepath.suffix.lower() in ('.yaml', '.yml'):
        import yaml
        with open(filepath, 'r', encoding='utf-8') as f:
            return yaml.safe_load(f)
    with open(filepath, 'r', encoding='utf-8') as f:
        return json.load(f)


def load_config(
    defaults: Dict[str, Any],
    search_dir: str,
    profile: Optional[str] = None,
) -> Tuple[Dict[str, Any], List[str]]:
    """
    Load external config overrides, validated against the schema.

    Args:
        defaults: The application's default configuration dict. Used only
            for warning messages ("using default X"); it is NOT mutated.
        search_dir: Directory to look for config.yaml/config.json in.
        profile: Optional per-environment profile name; loads
            config.<profile>.yaml/.yml/.json instead of the base names.
            The name is validated (letters, digits, '_', '-') so hostile
            values are rejected with a warning instead of touching the
            filesystem.

    Returns:
        Tuple of (overrides, warnings):
        - overrides: dict of validated values from the config file.
          Missing keys are simply absent, so the caller's defaults apply.
        - warnings: list of human-readable messages for anything skipped
          (unknown keys, invalid values, unparsable files). Empty when the
          file loaded cleanly or no config file exists.
    """
    warnings: List[str] = []
    overrides: Dict[str, Any] = {}
    search_path = Path(search_dir)

    if profile is not None and not is_valid_profile_name(profile):
        warnings.append(
            f'invalid profile name {profile!r} ignored '
            '(allowed: letters, digits, _ and -)'
        )
        return overrides, warnings

    for name in _candidate_names(profile):
        filepath = search_path / name
        if not filepath.is_file():
            continue

        # A YAML file cannot be read without PyYAML — point the user at the
        # JSON fallback instead of silently ignoring their config file.
        if filepath.suffix.lower() in ('.yaml', '.yml') and not _yaml_available():
            warnings.append(
                f'{name} found but PyYAML is not installed — use config.json instead'
            )
            continue

        try:
            raw = _read_file(filepath)
        except Exception as e:
            warnings.append(
                f'{name} could not be read/parsed ({e}); trying next candidate'
            )
            continue

        if not isinstance(raw, dict):
            warnings.append(
                f'{name}: top level must be an object; trying next candidate'
            )
            continue

        for key, value in raw.items():
            if key not in SCHEMA:
                warnings.append(f'{name}: unknown key {key!r} ignored')
                continue

            description, validator = SCHEMA[key]
            if not validator(value):
                default = defaults.get(key, '<no default>')
                warnings.append(
                    f'{name}: {key} value {value!r} is invalid '
                    f'(must be {description}); using default {default!r}'
                )
                continue

            overrides[key] = value

        break  # first existing, successfully-parsed, dict file wins

    return overrides, warnings


def resolve_config(
    defaults: Dict[str, Any],
    search_dir: str,
    profile: Optional[str] = None,
) -> Tuple[Dict[str, Any], List[str]]:
    """
    Resolve the effective configuration: defaults + base config file +
    optional profile file (profile wins over base wins over defaults).

    This is the canonical merge the application performs at startup, exposed
    as a single call so a live 'Reload Config' can re-resolve the same way.
    The defaults dict is NOT mutated (the returned values are deep-copied,
    so mutating them cannot corrupt the caller's defaults).

    Args:
        defaults: Pristine default configuration (the application's CONFIG
            before any file is applied).
        search_dir: Directory to look for config files in.
        profile: Optional profile name (already validated by the caller, or
            None for no profile).

    Returns:
        Tuple of (merged, warnings):
        - merged: dict of effective values after all merges. Keys absent
          from every source keep their defaults, so removing a key from a
          config file reverts it to the default on the next resolve.
        - warnings: accumulated human-readable warnings (base file + profile
          file). A requested profile with no matching file produces a
          warning and no profile overrides.
    """
    merged = copy.deepcopy(defaults)
    warnings: List[str] = []

    overrides, base_warnings = load_config(defaults, search_dir)
    merged.update(overrides)
    warnings += base_warnings

    if profile:
        p_overrides, p_warnings = load_config(defaults, search_dir, profile=profile)
        if not p_overrides and not p_warnings and not profile_file_exists(search_dir, profile):
            p_warnings.append(f'no config.{profile} file found — using base configuration')
        merged.update(p_overrides)
        warnings += [f'profile {profile}: {w}' for w in p_warnings]

    return merged, warnings


# =============================================================================
# GUI Form Helpers (write a validated config.json without hand-editing)
# =============================================================================
#: How to coerce a raw form value for each editable key
#: ('float'/'int'/'bool'/'str'/'list'). RULES arrives as a real list of
#: strings (from the GUI checkboxes) and passes through untouched;
#: CONFIG_PROFILE is a plain string like the other text fields.
_FORM_TYPES: Dict[str, str] = {
    'RATE_LIMIT_INTERVAL': 'float',
    'RATE_LIMIT_BURST': 'int',
    'AUTO_BLOCK_THRESHOLD': 'int',
    'AUTO_BLOCK_ENABLED': 'bool',
    'LOG_FILE': 'str',
    'LOG_MAX_SIZE': 'int',
    'LOG_BACKUP_COUNT': 'int',
    'DB_PATH': 'str',
    'RULES': 'list',
    'CONFIG_PROFILE': 'str',
}


def _coerce_bool(raw: Any, key: str) -> bool:
    """Parse a raw form string as a boolean (true/false/1/0/yes/no/on/off)."""
    lowered = str(raw).strip().lower()
    if lowered in ('true', '1', 'yes', 'on'):
        return True
    if lowered in ('false', '0', 'no', 'off'):
        return False
    raise ValueError(f'{key} must be true or false')


def _coerce_from_form(raw: Any, key: str) -> Any:
    """Parse a raw form value into the typed value for ``key``.

    Raises ValueError with a human-readable message on unparsable input.
    """
    kind = _FORM_TYPES.get(key, 'str')
    if kind == 'float':
        try:
            return float(raw)
        except (TypeError, ValueError):
            raise ValueError(f'{key} must be a number') from None
    if kind == 'int':
        try:
            return int(raw)
        except (TypeError, ValueError):
            raise ValueError(f'{key} must be a whole number') from None
    if kind == 'bool':
        return _coerce_bool(raw, key)
    if kind == 'list':
        # The GUI always sends a real list (checked rule names); anything
        # else (e.g. a stray string from a hand-edited form) is rejected.
        if isinstance(raw, list):
            return raw
        raise ValueError(f'{key} must be a list')
    return str(raw).strip()


def parse_and_validate(values: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, str]]:
    """
    Convert raw GUI form values into typed, schema-validated config values.

    This is the only path a settings dialog needs: strings (or booleans for
    checkboxes) in, validated typed values out. Values that fail to parse or
    violate the schema are reported per key; they are simply absent from the
    returned dict.

    Args:
        values: mapping of schema key -> raw string (or bool for checkboxes).
            Keys not in the schema are ignored (e.g. a bogus form field).

    Returns:
        (typed, errors): typed holds values that passed validation;
        errors maps key -> human-readable message for rejected entries.
    """
    typed: Dict[str, Any] = {}
    errors: Dict[str, str] = {}

    for key, raw in values.items():
        if key not in SCHEMA:
            continue
        description, validator = SCHEMA[key]

        if isinstance(raw, bool):
            value: Any = raw
        else:
            try:
                value = _coerce_from_form(raw, key)
            except ValueError as e:
                errors[key] = str(e)
                continue

        if not validator(value):
            errors[key] = f'{key} must be {description}'
            continue
        typed[key] = value

    return typed, errors


def update_config_file(overrides: Dict[str, Any], path: str) -> None:
    """
    Merge validated values into a config file, preserving unrelated keys.

    Reads the existing config file (if any), applies ``overrides``, and
    writes the result back atomically (temp file + rename) so a crash
    mid-write can never leave a truncated config. Keys already present in
    the file that are not in ``overrides`` (e.g. RULES, CONFIG_PROFILE) are
    preserved; a corrupt/unparsable existing file is replaced by the
    validated content.

    Args:
        overrides: validated typed values to write (see parse_and_validate).
        path: target config file path (e.g. config.json).
    """
    config: Dict[str, Any] = {}
    config_path = Path(path)
    if config_path.is_file():
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                parsed = json.load(f)
            if isinstance(parsed, dict):
                config.update(parsed)
        except (OSError, ValueError):
            pass  # corrupt file: replaced by the validated content below

    config.update(overrides)

    tmp_path = config_path.with_suffix(config_path.suffix + '.tmp')
    try:
        with open(tmp_path, 'w', encoding='utf-8') as f:
            json.dump(config, f, indent=2)
            f.write('\n')
        os.replace(tmp_path, config_path)
    finally:
        # Best-effort cleanup: after a successful replace the tmp file is
        # already gone; on failure (locked file, permissions) remove the
        # orphan so the config directory stays tidy.
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass


# =============================================================================
# Standalone Test
# =============================================================================
if __name__ == '__main__':
    import tempfile

    sample_defaults: Dict[str, Any] = {
        'RATE_LIMIT_INTERVAL': 1.0,
        'RATE_LIMIT_BURST': 1,
        'AUTO_BLOCK_THRESHOLD': 100,
        'AUTO_BLOCK_ENABLED': True,
        'LOG_FILE': 'antiddos.log',
        'LOG_MAX_SIZE': 5 * 1024 * 1024,
        'LOG_BACKUP_COUNT': 3,
        'DB_PATH': 'attacks.db',
    }

    with tempfile.TemporaryDirectory() as tmp:
        ov, wr = load_config(sample_defaults, tmp)
        assert ov == {} and wr == []
        print('✓ No config file -> defaults, no warnings')

        cfg = dict(sample_defaults)
        cfg['AUTO_BLOCK_THRESHOLD'] = 250
        cfg['AUTO_BLOCK_ENABLED'] = False
        Path(tmp, 'config.json').write_text(
            json.dumps(cfg), encoding='utf-8'
        )
        ov, wr = load_config(sample_defaults, tmp)
        assert ov['AUTO_BLOCK_THRESHOLD'] == 250
        assert ov['AUTO_BLOCK_ENABLED'] is False
        assert wr == []
        print('✓ Valid config.json overrides applied')

        Path(tmp, 'config.json').write_text(
            json.dumps({'AUTO_BLOCK_THRESHOLD': -5, 'BOGUS_KEY': 1}),
            encoding='utf-8',
        )
        ov, wr = load_config(sample_defaults, tmp)
        assert 'AUTO_BLOCK_THRESHOLD' not in ov
        assert len(wr) == 2
        print('✓ Invalid value + unknown key warned, defaults kept')

    print('\nAll standalone tests passed!')
