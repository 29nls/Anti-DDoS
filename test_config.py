#!/usr/bin/env python3
"""
Pytest test suite for config_loader.py.

Covers:
1. Defaults used when no config file exists
2. External file overrides defaults
3. Invalid values rejected (fall back to default + warning)
4. Missing keys fall back to defaults
5. Unknown keys ignored with warning
6. Malformed / non-object files fail gracefully
7. YAML preferred over JSON when PyYAML is available
8. Defaults dict is not mutated by the loader
9. Per-environment profiles (config.<name>.* files, profile-name safety)
10. resolve_config canonical merge
11. Settings-dialog helpers (parse_and_validate / update_config_file),
    including the RULES list and CONFIG_PROFILE form values
12. discover_profiles (profile dropdown suggestions)
13. Schema completeness guard
14. Shipped example files validate with zero warnings
"""

import json
import os
import shutil
from pathlib import Path
from typing import Any, Dict

import pytest

from config_loader import (
    load_config,
    profile_file_exists,
    discover_profiles,
    resolve_config,
    parse_and_validate,
    update_config_file,
    SCHEMA,
)

DEFAULTS: Dict[str, Any] = {
    'RATE_LIMIT_INTERVAL': 1.0,
    'RATE_LIMIT_BURST': 1,
    'AUTO_BLOCK_THRESHOLD': 100,
    'AUTO_BLOCK_ENABLED': True,
    'LOG_FILE': 'antiddos.log',
    'LOG_MAX_SIZE': 5 * 1024 * 1024,
    'LOG_BACKUP_COUNT': 3,
    'DB_PATH': 'attacks.db',
    'RULES': ['SYN Flood', 'Slowloris', 'HTTP Flood', 'DNS Amplification', 'NTP Amplification', 'UDP Flood', 'ICMP Flood'],
    'CONFIG_PROFILE': '',
    'SCRIPT_DIR': os.getcwd(),
}


def write_json(tmp_path, data: Dict[str, Any], name: str = 'config.json'):
    """Write a JSON config file into tmp_path and return its path."""
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding='utf-8')
    return path


# =============================================================================
# 1. Defaults When No File
# =============================================================================

class TestDefaultsWhenNoFile:
    """No config file -> empty overrides, no warnings."""

    def test_empty_directory(self, tmp_path):
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides == {}
        assert warnings == []

    def test_unrelated_files_ignored(self, tmp_path):
        (tmp_path / 'foo.json').write_text('{}', encoding='utf-8')
        (tmp_path / 'settings.txt').write_text('x=1', encoding='utf-8')
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides == {}
        assert warnings == []


# =============================================================================
# 2. File Overrides Defaults
# =============================================================================

class TestJsonOverrides:
    """A valid config.json overrides defaults."""

    def test_full_override(self, tmp_path):
        expected = {
            'RATE_LIMIT_INTERVAL': 0.5,
            'RATE_LIMIT_BURST': 3,
            'AUTO_BLOCK_THRESHOLD': 250,
            'AUTO_BLOCK_ENABLED': False,
            'LOG_FILE': 'custom.log',
            'LOG_MAX_SIZE': 1024,
            'LOG_BACKUP_COUNT': 5,
            'DB_PATH': 'history.db',
        }
        write_json(tmp_path, expected)
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides == expected
        assert warnings == []

    def test_partial_file_missing_keys_fall_back(self, tmp_path):
        """Keys absent from the file must not appear in overrides."""
        write_json(tmp_path, {'AUTO_BLOCK_THRESHOLD': 42, 'LOG_FILE': 'x.log'})
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides == {'AUTO_BLOCK_THRESHOLD': 42, 'LOG_FILE': 'x.log'}
        assert 'RATE_LIMIT_INTERVAL' not in overrides
        assert warnings == []

    def test_defaults_not_mutated(self, tmp_path):
        """load_config must never modify the caller's defaults dict."""
        defaults = dict(DEFAULTS)
        write_json(tmp_path, {'AUTO_BLOCK_THRESHOLD': 999})
        load_config(defaults, str(tmp_path))
        assert defaults == DEFAULTS


# =============================================================================
# 3. Validation: Invalid Values Rejected
# =============================================================================

class TestValidation:
    """Invalid values are rejected with a warning; default is kept."""

    @pytest.mark.parametrize('key,value', [
        ('AUTO_BLOCK_THRESHOLD', -5),
        ('AUTO_BLOCK_THRESHOLD', 0),
        ('AUTO_BLOCK_THRESHOLD', 'abc'),
        ('RATE_LIMIT_INTERVAL', 0),
        ('RATE_LIMIT_INTERVAL', -1.0),
        ('RATE_LIMIT_INTERVAL', 'fast'),
        ('RATE_LIMIT_BURST', 0),
        ('RATE_LIMIT_BURST', -2),
        ('RATE_LIMIT_BURST', 2.5),
        ('AUTO_BLOCK_ENABLED', 1),
        ('AUTO_BLOCK_ENABLED', 0),
        ('AUTO_BLOCK_ENABLED', 'true'),
        ('LOG_FILE', ''),
        ('LOG_FILE', 123),
        ('LOG_MAX_SIZE', 0),
        ('LOG_MAX_SIZE', -100),
        ('LOG_BACKUP_COUNT', -1),
        ('LOG_BACKUP_COUNT', 'three'),
        ('DB_PATH', 123),
        ('DB_PATH', ''),
        ('RULES', 'SYN Flood'),
        ('RULES', ['SYN Flood', 42]),
        ('RULES', ['SYN Flood', '']),
        ('RULES', ['  ']),
        ('CONFIG_PROFILE', '../evil'),
        ('CONFIG_PROFILE', 'with space'),
        ('CONFIG_PROFILE', 123),
        ('CONFIG_PROFILE', 'a/b'),
    ])
    def test_invalid_value_rejected(self, tmp_path, key, value):
        write_json(tmp_path, {key: value})
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert key not in overrides
        assert len(warnings) == 1
        assert key in warnings[0]

    def test_invalid_value_uses_default_message(self, tmp_path):
        """Warning should name the fallback default."""
        write_json(tmp_path, {'AUTO_BLOCK_THRESHOLD': -1})
        _, warnings = load_config(DEFAULTS, str(tmp_path))
        assert 'using default 100' in warnings[0]

    def test_valid_value_not_warned(self, tmp_path):
        write_json(tmp_path, {'RATE_LIMIT_INTERVAL': 0.25})
        _, warnings = load_config(DEFAULTS, str(tmp_path))
        assert warnings == []

    def test_rules_list_override_applies(self, tmp_path):
        """A valid RULES list should override the default enabled set."""
        write_json(tmp_path, {'RULES': ['SYN Flood', 'UDP Flood']})
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides['RULES'] == ['SYN Flood', 'UDP Flood']
        assert warnings == []

    def test_rules_empty_list_allowed(self, tmp_path):
        """An empty RULES list (all detection off) is a legitimate choice."""
        write_json(tmp_path, {'RULES': []})
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides['RULES'] == []
        assert warnings == []

    def test_rules_unknown_name_still_valid_format(self, tmp_path):
        """Unknown rule NAMES pass schema validation; the app ignores them."""
        write_json(tmp_path, {'RULES': ['Fancy New Rule']})
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides['RULES'] == ['Fancy New Rule']
        assert warnings == []


# =============================================================================
# 4. Unknown Keys
# =============================================================================

class TestUnknownKeys:
    """Unknown keys are ignored with a warning, not an error."""

    def test_unknown_key_ignored(self, tmp_path):
        write_json(tmp_path, {'NOT_A_REAL_SETTING': 1, 'AUTO_BLOCK_THRESHOLD': 50})
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides == {'AUTO_BLOCK_THRESHOLD': 50}
        assert len(warnings) == 1
        assert 'NOT_A_REAL_SETTING' in warnings[0]

    def test_script_dir_not_overrideable(self, tmp_path):
        """SCRIPT_DIR is not in the schema and must never be overridden."""
        write_json(tmp_path, {'SCRIPT_DIR': '/tmp/evil'})
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert 'SCRIPT_DIR' not in overrides
        assert 'SCRIPT_DIR' in warnings[0]


# =============================================================================
# 5. Graceful Failure on Bad Files
# =============================================================================

class TestGracefulFailure:
    """Malformed files never raise — they warn and fall back to defaults."""

    def test_malformed_json(self, tmp_path):
        (tmp_path / 'config.json').write_text('{ not json !!', encoding='utf-8')
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides == {}
        assert len(warnings) == 1
        assert 'config.json' in warnings[0]

    def test_non_object_top_level_list(self, tmp_path):
        write_json(tmp_path, [1, 2, 3])
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides == {}
        assert len(warnings) == 1

    def test_null_top_level(self, tmp_path):
        (tmp_path / 'config.json').write_text('null', encoding='utf-8')
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides == {}
        assert len(warnings) == 1

    def test_empty_file(self, tmp_path):
        (tmp_path / 'config.json').write_text('', encoding='utf-8')
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides == {}
        assert len(warnings) == 1

    def test_malformed_yaml_falls_back_to_json(self, tmp_path):
        """A broken preferred file must not block a valid fallback."""
        yaml = pytest.importorskip('yaml')
        (tmp_path / 'config.yaml').write_text('{ broken :: yaml', encoding='utf-8')
        write_json(tmp_path, {'AUTO_BLOCK_THRESHOLD': 777})

        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        # JSON fallback applied despite the malformed YAML
        assert overrides == {'AUTO_BLOCK_THRESHOLD': 777}
        assert any('config.yaml' in w for w in warnings)


# =============================================================================
# 6. YAML Support (skipped when PyYAML is not installed)
# =============================================================================

class TestYaml:
    """YAML is preferred over JSON when PyYAML is available."""

    def test_yaml_preferred_over_json(self, tmp_path):
        yaml = pytest.importorskip('yaml')
        write_json(tmp_path, {'AUTO_BLOCK_THRESHOLD': 1000})
        (tmp_path / 'config.yaml').write_text(
            yaml.safe_dump({'AUTO_BLOCK_THRESHOLD': 321}),
            encoding='utf-8',
        )
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides == {'AUTO_BLOCK_THRESHOLD': 321}
        assert warnings == []

    def test_yaml_parses_valid_values(self, tmp_path):
        yaml = pytest.importorskip('yaml')
        (tmp_path / 'config.yaml').write_text(
            yaml.safe_dump({
                'RATE_LIMIT_INTERVAL': 0.2,
                'AUTO_BLOCK_ENABLED': False,
            }),
            encoding='utf-8',
        )
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides['RATE_LIMIT_INTERVAL'] == 0.2
        assert overrides['AUTO_BLOCK_ENABLED'] is False
        assert warnings == []

    def test_yaml_invalid_value_rejected(self, tmp_path):
        yaml = pytest.importorskip('yaml')
        (tmp_path / 'config.yaml').write_text(
            yaml.safe_dump({'LOG_BACKUP_COUNT': -3}),
            encoding='utf-8',
        )
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert 'LOG_BACKUP_COUNT' not in overrides
        assert len(warnings) == 1


# =============================================================================
# 7. Per-Environment Profiles
# =============================================================================

class TestProfile:
    """Per-environment profile loading (config.<profile>.* over base config)."""

    def test_profile_file_overrides(self, tmp_path):
        """A config.<profile>.json should load when profile is requested."""
        write_json(tmp_path, {'AUTO_BLOCK_THRESHOLD': 50}, name='config.aggressive.json')
        overrides, warnings = load_config(DEFAULTS, str(tmp_path), profile='aggressive')
        assert overrides == {'AUTO_BLOCK_THRESHOLD': 50}
        assert warnings == []

    def test_profile_file_not_loaded_without_profile_arg(self, tmp_path):
        """A config.aggressive.json must NEVER be read by the base load."""
        write_json(tmp_path, {'AUTO_BLOCK_THRESHOLD': 50}, name='config.aggressive.json')
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides == {}
        assert warnings == []

    def test_profile_wins_over_base_when_merged(self, tmp_path):
        """The app merges base then profile, so the profile wins conflicts."""
        write_json(tmp_path, {'AUTO_BLOCK_THRESHOLD': 100})
        write_json(tmp_path, {'AUTO_BLOCK_THRESHOLD': 50}, name='config.aggressive.json')
        base, _ = load_config(DEFAULTS, str(tmp_path))
        prof, _ = load_config(DEFAULTS, str(tmp_path), profile='aggressive')
        merged = dict(DEFAULTS)
        merged.update(base)
        merged.update(prof)
        assert merged['AUTO_BLOCK_THRESHOLD'] == 50

    def test_invalid_profile_name_rejected(self, tmp_path):
        """A hostile profile name (path traversal) must never touch the FS."""
        overrides, warnings = load_config(DEFAULTS, str(tmp_path), profile='../evil')
        assert overrides == {}
        assert len(warnings) == 1
        assert 'profile' in warnings[0]

    def test_invalid_profile_name_with_dotdot_file_ignored(self, tmp_path):
        """Even if a file matching the raw name exists, it must not load."""
        (tmp_path / 'config...json').write_text(
            json.dumps({'AUTO_BLOCK_THRESHOLD': 1}), encoding='utf-8'
        )
        overrides, warnings = load_config(DEFAULTS, str(tmp_path), profile='..')
        assert overrides == {}
        assert len(warnings) == 1

    def test_profile_yaml_variant(self, tmp_path):
        """Profile YAML is preferred over JSON when PyYAML is installed."""
        yaml = pytest.importorskip('yaml')
        (tmp_path / 'config.aggressive.yaml').write_text(
            yaml.safe_dump({'AUTO_BLOCK_THRESHOLD': 42}), encoding='utf-8'
        )
        overrides, warnings = load_config(DEFAULTS, str(tmp_path), profile='aggressive')
        assert overrides['AUTO_BLOCK_THRESHOLD'] == 42
        assert warnings == []

    def test_config_profile_key_validation(self, tmp_path):
        """The CONFIG_PROFILE key accepts safe names and rejects bad ones."""
        write_json(tmp_path, {'CONFIG_PROFILE': 'conservative'})
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides['CONFIG_PROFILE'] == 'conservative'
        assert warnings == []

    def test_profile_file_exists(self, tmp_path):
        """profile_file_exists distinguishes present vs. missing profile files."""
        write_json(tmp_path, {}, name='config.aggressive.json')
        assert profile_file_exists(str(tmp_path), 'aggressive') is True
        assert profile_file_exists(str(tmp_path), 'conservative') is False
        assert profile_file_exists(str(tmp_path), '../evil') is False


# =============================================================================
# 8. resolve_config (canonical merge for live reload)
# =============================================================================

class TestResolveConfig:
    """resolve_config: defaults + base file + profile in one merge."""

    def test_no_files_returns_defaults(self, tmp_path):
        merged, warnings = resolve_config(DEFAULTS, str(tmp_path))
        assert merged == DEFAULTS
        assert warnings == []

    def test_base_overrides_defaults(self, tmp_path):
        write_json(tmp_path, {'AUTO_BLOCK_THRESHOLD': 250})
        merged, warnings = resolve_config(DEFAULTS, str(tmp_path))
        assert merged['AUTO_BLOCK_THRESHOLD'] == 250
        # Keys absent from the file keep their defaults
        assert merged['RATE_LIMIT_INTERVAL'] == DEFAULTS['RATE_LIMIT_INTERVAL']
        assert warnings == []

    def test_profile_overrides_base(self, tmp_path):
        """Profile wins over base wins over defaults."""
        write_json(tmp_path, {'AUTO_BLOCK_THRESHOLD': 100})
        write_json(tmp_path, {'AUTO_BLOCK_THRESHOLD': 50}, name='config.aggressive.json')
        merged, _ = resolve_config(DEFAULTS, str(tmp_path), profile='aggressive')
        assert merged['AUTO_BLOCK_THRESHOLD'] == 50

    def test_missing_profile_warns_and_keeps_base(self, tmp_path):
        merged, warnings = resolve_config(DEFAULTS, str(tmp_path), profile='aggressive')
        assert merged == DEFAULTS
        assert len(warnings) == 1
        assert 'aggressive' in warnings[0]

    def test_removed_key_reverts_to_default(self, tmp_path):
        """A key deleted from the file reverts to its default on re-resolve."""
        write_json(tmp_path, {'AUTO_BLOCK_THRESHOLD': 250})
        merged1, _ = resolve_config(DEFAULTS, str(tmp_path))
        assert merged1['AUTO_BLOCK_THRESHOLD'] == 250

        write_json(tmp_path, {})  # file no longer sets the key
        merged2, _ = resolve_config(DEFAULTS, str(tmp_path))
        assert merged2['AUTO_BLOCK_THRESHOLD'] == DEFAULTS['AUTO_BLOCK_THRESHOLD']

    def test_defaults_not_mutated(self, tmp_path):
        """resolve_config must never mutate the caller's defaults (incl. RULES)."""
        defaults = dict(DEFAULTS)
        write_json(tmp_path, {'AUTO_BLOCK_THRESHOLD': 250, 'RULES': ['SYN Flood']})
        merged, _ = resolve_config(defaults, str(tmp_path))
        assert defaults == DEFAULTS
        # Mutating the returned RULES list must not corrupt the defaults
        merged['RULES'].append('Bogus')
        assert defaults['RULES'] == DEFAULTS['RULES']

    def test_invalid_value_warns_and_keeps_default(self, tmp_path):
        write_json(tmp_path, {'AUTO_BLOCK_THRESHOLD': -5})
        merged, warnings = resolve_config(DEFAULTS, str(tmp_path))
        assert merged['AUTO_BLOCK_THRESHOLD'] == DEFAULTS['AUTO_BLOCK_THRESHOLD']
        assert len(warnings) == 1


# =============================================================================
# 9. Settings Dialog Helpers (parse_and_validate / update_config_file)
# =============================================================================

class TestParseAndValidate:
    """Raw form strings -> typed, validated config values."""

    def test_valid_form_parses_typed_values(self):
        raw = {
            'RATE_LIMIT_INTERVAL': '0.5',
            'RATE_LIMIT_BURST': '3',
            'AUTO_BLOCK_THRESHOLD': '250',
            'AUTO_BLOCK_ENABLED': 'true',
            'LOG_FILE': 'custom.log',
            'LOG_MAX_SIZE': '5242880',
            'LOG_BACKUP_COUNT': '2',
            'DB_PATH': 'history.db',
        }
        typed, errors = parse_and_validate(raw)
        assert errors == {}
        assert typed['RATE_LIMIT_INTERVAL'] == 0.5
        assert typed['RATE_LIMIT_BURST'] == 3
        assert typed['AUTO_BLOCK_THRESHOLD'] == 250
        assert typed['AUTO_BLOCK_ENABLED'] is True
        assert typed['LOG_MAX_SIZE'] == 5242880

    def test_checkbox_bool_passthrough(self):
        typed, errors = parse_and_validate({'AUTO_BLOCK_ENABLED': True})
        assert typed['AUTO_BLOCK_ENABLED'] is True
        assert errors == {}
        typed, _ = parse_and_validate({'AUTO_BLOCK_ENABLED': False})
        assert typed['AUTO_BLOCK_ENABLED'] is False

    def test_bool_string_forms(self):
        for s, expected in [('false', False), ('off', False), ('0', False), ('yes', True), ('on', True), ('1', True)]:
            typed, errors = parse_and_validate({'AUTO_BLOCK_ENABLED': s})
            assert errors == {}
            assert typed['AUTO_BLOCK_ENABLED'] is expected

    def test_non_numeric_rejected(self):
        _, errors = parse_and_validate({'AUTO_BLOCK_THRESHOLD': 'abc'})
        assert 'AUTO_BLOCK_THRESHOLD' in errors
        _, errors = parse_and_validate({'RATE_LIMIT_INTERVAL': 'fast'})
        assert 'RATE_LIMIT_INTERVAL' in errors

    def test_out_of_range_rejected_by_schema(self):
        _, errors = parse_and_validate({'AUTO_BLOCK_THRESHOLD': '-5'})
        assert 'AUTO_BLOCK_THRESHOLD' in errors
        _, errors = parse_and_validate({'LOG_MAX_SIZE': '0'})
        assert 'LOG_MAX_SIZE' in errors

    def test_blank_string_rejected(self):
        _, errors = parse_and_validate({'LOG_FILE': '   '})
        assert 'LOG_FILE' in errors

    def test_unknown_key_ignored(self):
        typed, errors = parse_and_validate({'BOGUS_FIELD': '1'})
        assert errors == {}
        assert 'BOGUS_FIELD' not in typed

    def test_rules_list_passes_through(self):
        """A RULES list from the GUI checkboxes passes through untouched."""
        typed, errors = parse_and_validate({'RULES': ['SYN Flood', 'UDP Flood']})
        assert errors == {}
        assert typed['RULES'] == ['SYN Flood', 'UDP Flood']

    def test_rules_scalar_rejected(self):
        """A RULES value that is not a list (e.g. a stray string) is rejected."""
        _, errors = parse_and_validate({'RULES': 'SYN Flood'})
        assert 'RULES' in errors

    def test_rules_empty_list_valid(self):
        """Empty RULES (all detection off) is a legitimate GUI choice."""
        typed, errors = parse_and_validate({'RULES': []})
        assert errors == {}
        assert typed['RULES'] == []

    def test_profile_form_value(self):
        typed, errors = parse_and_validate({'CONFIG_PROFILE': 'forensic'})
        assert errors == {}
        assert typed['CONFIG_PROFILE'] == 'forensic'

    def test_profile_empty_string_valid(self):
        """Empty profile field = explicitly no profile (not an error)."""
        typed, errors = parse_and_validate({'CONFIG_PROFILE': ''})
        assert errors == {}
        assert typed['CONFIG_PROFILE'] == ''

    def test_profile_invalid_name_rejected(self):
        _, errors = parse_and_validate({'CONFIG_PROFILE': '../evil'})
        assert 'CONFIG_PROFILE' in errors

    def test_full_dialog_form_validates(self):
        """The complete two-tab form (both tabs) validates in one call."""
        raw = {
            'RATE_LIMIT_INTERVAL': '1.0',
            'RATE_LIMIT_BURST': '1',
            'AUTO_BLOCK_THRESHOLD': '100',
            'AUTO_BLOCK_ENABLED': 'true',
            'LOG_FILE': 'antiddos.log',
            'LOG_MAX_SIZE': '5',
            'LOG_BACKUP_COUNT': '3',
            'DB_PATH': 'attacks.db',
            'RULES': ['SYN Flood', 'ICMP Flood'],
            'CONFIG_PROFILE': 'home',
        }
        typed, errors = parse_and_validate(raw)
        assert errors == {}
        assert typed['RULES'] == ['SYN Flood', 'ICMP Flood']
        assert typed['CONFIG_PROFILE'] == 'home'

    def test_dialog_save_survives_restart(self, tmp_path):
        """End-to-end: a dialog save picks RULES + CONFIG_PROFILE up on
        the app's startup merge (the 'restart picks them up' guarantee).

        Mirrors the real startup sequence: write the validated form values
        to config.json, discover the profile the way the app does, then
        resolve_config with that profile — the saved rule set and the
        profile's overrides must both be effective.
        """
        write_json(tmp_path, {'AUTO_BLOCK_THRESHOLD': 50}, name='config.forensic.json')
        path = str(tmp_path / 'config.json')
        form = {
            'RATE_LIMIT_INTERVAL': '0.5',
            'RATE_LIMIT_BURST': '2',
            'AUTO_BLOCK_THRESHOLD': '100',
            'AUTO_BLOCK_ENABLED': 'true',
            'LOG_FILE': 'antiddos.log',
            'LOG_MAX_SIZE': '5',
            'LOG_BACKUP_COUNT': '3',
            'DB_PATH': 'attacks.db',
            'RULES': ['SYN Flood', 'ICMP Flood'],
            'CONFIG_PROFILE': 'forensic',
        }
        typed, errors = parse_and_validate(form)
        assert errors == {}
        update_config_file(typed, path)

        # -- restart: the app re-reads the base file, discovers the profile --
        discovery, _ = load_config(DEFAULTS, str(tmp_path))
        profile = discovery.get('CONFIG_PROFILE') or None
        assert profile == 'forensic'
        merged, warnings = resolve_config(DEFAULTS, str(tmp_path), profile=profile)
        assert warnings == []

        # Saved rule set is effective (canonical order preserved by the app)
        assert merged['RULES'] == ['SYN Flood', 'ICMP Flood']
        assert merged['CONFIG_PROFILE'] == 'forensic'
        # Profile file overrides the base file for matching keys
        assert merged['AUTO_BLOCK_THRESHOLD'] == 50
        # Keys not touched by either file keep their defaults
        assert merged['RATE_LIMIT_INTERVAL'] == 0.5


class TestUpdateConfigFile:
    """Merge validated values into config.json, preserving other keys."""

    def test_writes_valid_json_loadable_by_loader(self, tmp_path):
        path = str(tmp_path / 'config.json')
        update_config_file({'AUTO_BLOCK_THRESHOLD': 250}, path)
        overrides, warnings = load_config(DEFAULTS, str(tmp_path))
        assert overrides == {'AUTO_BLOCK_THRESHOLD': 250}
        assert warnings == []

    def test_preserves_unrelated_keys(self, tmp_path):
        path = tmp_path / 'config.json'
        path.write_text(json.dumps({'RULES': ['SYN Flood'], 'CONFIG_PROFILE': 'x'}), encoding='utf-8')
        update_config_file({'AUTO_BLOCK_THRESHOLD': 333}, str(path))
        merged = json.loads(path.read_text(encoding='utf-8'))
        assert merged['AUTO_BLOCK_THRESHOLD'] == 333
        assert merged['RULES'] == ['SYN Flood']
        assert merged['CONFIG_PROFILE'] == 'x'

    def test_creates_file_when_missing(self, tmp_path):
        path = str(tmp_path / 'config.json')
        update_config_file({'DB_PATH': 'h.db'}, path)
        assert json.loads(Path(path).read_text(encoding='utf-8')) == {'DB_PATH': 'h.db'}

    def test_corrupt_existing_file_replaced(self, tmp_path):
        path = tmp_path / 'config.json'
        path.write_text('{ not json !!', encoding='utf-8')
        update_config_file({'AUTO_BLOCK_THRESHOLD': 111}, str(path))
        assert json.loads(path.read_text(encoding='utf-8')) == {'AUTO_BLOCK_THRESHOLD': 111}

    def test_written_file_round_trips_through_resolve(self, tmp_path):
        path = str(tmp_path / 'config.json')
        update_config_file({'AUTO_BLOCK_THRESHOLD': 250, 'RATE_LIMIT_INTERVAL': 0.25}, path)
        merged, _ = resolve_config(DEFAULTS, str(tmp_path))
        assert merged['AUTO_BLOCK_THRESHOLD'] == 250
        assert merged['RATE_LIMIT_INTERVAL'] == 0.25


# =============================================================================
# 10. Schema Completeness Guard
# =============================================================================

# =============================================================================
# 9b. discover_profiles (Settings dialog profile dropdown)
# =============================================================================

class TestDiscoverProfiles:
    """discover_profiles: which per-environment profile files exist nearby."""

    def test_empty_directory(self, tmp_path):
        assert discover_profiles(str(tmp_path)) == []

    def test_finds_profile_files_sorted_unique(self, tmp_path):
        write_json(tmp_path, {}, name='config.home.json')
        write_json(tmp_path, {}, name='config.forensic.json')
        write_json(tmp_path, {}, name='config.server.yaml')
        # Duplicate name in a second format collapses to one entry
        write_json(tmp_path, {}, name='config.home.yaml')
        assert discover_profiles(str(tmp_path)) == ['forensic', 'home', 'server']

    def test_base_config_is_not_a_profile(self, tmp_path):
        write_json(tmp_path, {})  # config.json
        (tmp_path / 'config.yaml').write_text('{}', encoding='utf-8')
        assert discover_profiles(str(tmp_path)) == []

    def test_example_files_excluded(self, tmp_path):
        """config.example.* are documentation templates, never suggested."""
        write_json(tmp_path, {}, name='config.example.json')
        assert discover_profiles(str(tmp_path)) == []

    def test_invalid_names_skipped(self, tmp_path):
        """Path-hostile names (dots, ..) can never appear as suggestions."""
        (tmp_path / 'config.a.b.json').write_text('{}', encoding='utf-8')
        (tmp_path / 'config...json').write_text('{}', encoding='utf-8')
        write_json(tmp_path, {}, name='config.home.json')
        assert discover_profiles(str(tmp_path)) == ['home']

    def test_missing_directory_returns_empty(self, tmp_path):
        assert discover_profiles(str(tmp_path / 'does-not-exist')) == []


class TestSchema:
    """The schema must cover exactly the configurable values."""

    def test_schema_covers_all_expected_keys(self):
        expected = {
            'RATE_LIMIT_INTERVAL',
            'RATE_LIMIT_BURST',
            'AUTO_BLOCK_THRESHOLD',
            'AUTO_BLOCK_ENABLED',
            'LOG_FILE',
            'LOG_MAX_SIZE',
            'LOG_BACKUP_COUNT',
            'DB_PATH',
            'RULES',
            'CONFIG_PROFILE',
        }
        assert set(SCHEMA) == expected

    def test_defaults_pass_validation(self):
        """The shipped defaults must satisfy their own validators."""
        for key, (_, validator) in SCHEMA.items():
            assert validator(DEFAULTS[key]), f'{key} default fails validation'


# =============================================================================
# 11. Shipped Example Files
# =============================================================================

class TestShippedExamples:
    """The example configs shipped in the repo root must never drift from the schema.

    Each example is copied into a fresh directory under its canonical loader
    filename (config.json / config.yaml) and loaded through the real
    load_config() path: zero warnings means every value passes its schema
    validator, and the key-set check means a future schema key can never be
    silently missing from the examples (or an example key removed while the
    schema still expects it).
    """

    REPO_ROOT = Path(__file__).resolve().parent

    def test_config_example_json_loads_with_zero_warnings(self, tmp_path):
        """config.example.json validates cleanly and covers every schema key."""
        src = self.REPO_ROOT / 'config.example.json'
        assert src.is_file(), f'missing shipped example: {src}'
        shutil.copy(src, tmp_path / 'config.json')

        overrides, warnings = load_config(DEFAULTS, str(tmp_path))

        assert warnings == []
        assert set(overrides) == set(SCHEMA)

    def test_config_example_yaml_loads_with_zero_warnings(self, tmp_path):
        """config.example.yaml validates cleanly and covers every schema key."""
        pytest.importorskip('yaml')  # YAML parsing needs PyYAML
        src = self.REPO_ROOT / 'config.example.yaml'
        assert src.is_file(), f'missing shipped example: {src}'
        shutil.copy(src, tmp_path / 'config.yaml')

        overrides, warnings = load_config(DEFAULTS, str(tmp_path))

        assert warnings == []
        assert set(overrides) == set(SCHEMA)


# =============================================================================
# Run Tests
# =============================================================================

if __name__ == '__main__':
    pytest.main([__file__, '-v', '--tb=short'])
