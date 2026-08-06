#!/usr/bin/env python3
"""
Config Loader Module for Anti-DDoS System v2.0

Loads external configuration from an optional config file, merges it over
the application defaults, and validates every value. GUI-free and usable
with only the Python standard library (PyYAML is optional).

File resolution (first existing file that parses successfully wins, in
priority order):
    1. config.yaml  -- only if PyYAML is installed
    2. config.yml   -- only if PyYAML is installed
    3. config.json  -- stdlib json, always available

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

import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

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
}


def _yaml_available() -> bool:
    """Check if PyYAML is installed (optional dependency)."""
    try:
        import yaml  # noqa: F401  (only needed at runtime when parsing .yaml)
        return True
    except ImportError:
        return False


def _candidate_names() -> Tuple[str, ...]:
    """Return config file names in priority order for this environment."""
    if _yaml_available():
        return ('config.yaml', 'config.yml', 'config.json')
    return ('config.json', 'config.yaml', 'config.yml')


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
) -> Tuple[Dict[str, Any], List[str]]:
    """
    Load external config overrides, validated against the schema.

    Args:
        defaults: The application's default configuration dict. Used only
            for warning messages ("using default X"); it is NOT mutated.
        search_dir: Directory to look for config.yaml/config.json in.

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

    for name in _candidate_names():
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
