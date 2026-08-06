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
"""

import json
import os
from typing import Any, Dict

import pytest

from config_loader import load_config, SCHEMA

DEFAULTS: Dict[str, Any] = {
    'RATE_LIMIT_INTERVAL': 1.0,
    'RATE_LIMIT_BURST': 1,
    'AUTO_BLOCK_THRESHOLD': 100,
    'AUTO_BLOCK_ENABLED': True,
    'LOG_FILE': 'antiddos.log',
    'LOG_MAX_SIZE': 5 * 1024 * 1024,
    'LOG_BACKUP_COUNT': 3,
    'DB_PATH': 'attacks.db',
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
# 7. Schema Completeness Guard
# =============================================================================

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
        }
        assert set(SCHEMA) == expected

    def test_defaults_pass_validation(self):
        """The shipped defaults must satisfy their own validators."""
        for key, (_, validator) in SCHEMA.items():
            assert validator(DEFAULTS[key]), f'{key} default fails validation'


# =============================================================================
# Run Tests
# =============================================================================

if __name__ == '__main__':
    pytest.main([__file__, '-v', '--tb=short'])
