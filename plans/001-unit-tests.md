# Plan 001: Add Unit Test Suite

**Finding:** No unit tests whatsoever  
**Category:** Test Coverage  
**Impact:** HIGH  
**Effort:** M (Medium)  
**Risk:** LOW  
**Commit:** `1329e5a`

---

## Why This Matters

The entire codebase has zero tests. This means:
- No way to verify correctness after changes
- No regression detection
- No documentation of expected behavior
- High risk when modifying code

---

## Scope

### Files IN Scope
- `Anti-DDoS_enhanced.py` — Main application (test core logic)
- `Anti_DDoS_whitelist.py` — Whitelist manager (test validation)
- `Anti_DDoS_report.py` — PDF generator (test report generation)
- `tests/` — New directory for test files

### Files OUT of Scope
- `Anti_DDoS_visualization.py` — GUI-heavy, hard to unit test
- `Anti-DDoS_reconstructed.py` — Original version, not maintained
- `GeoLite2-Country.mmdb` — External data file

---

## Implementation Steps

### Step 1: Create test directory and configuration

```bash
mkdir -p tests
```

Create `tests/__init__.py` (empty file).

Create `tests/conftest.py` with shared fixtures:

```python
import pytest
import tempfile
import os

@pytest.fixture
def temp_dir():
    """Create a temporary directory for test files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield tmpdir

@pytest.fixture
def sample_excluded_ips(temp_dir):
    """Create a sample excluded_ips.txt file."""
    filepath = os.path.join(temp_dir, 'excluded_ips.txt')
    with open(filepath, 'w') as f:
        f.write('# Comment line\n')
        f.write('192.168.1.0/24\n')
        f.write('10.0.0.1\n')
        f.write('172.16.0.0/16\n')
    return filepath
```

### Step 2: Write tests for `validate_ip()`

Create `tests/test_validation.py`:

```python
import pytest
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from Anti_DDoS_enhanced import validate_ip

class TestValidateIP:
    """Tests for IP validation function."""
    
    def test_valid_ipv4(self):
        assert validate_ip('192.168.1.1') is True
        assert validate_ip('10.0.0.1') is True
        assert validate_ip('255.255.255.255') is True
    
    def test_invalid_ipv4(self):
        assert validate_ip('256.1.1.1') is False
        assert validate_ip('1.1.1.256') is False
        assert validate_ip('abc.def.ghi.jkl') is False
    
    def test_empty_and_none(self):
        assert validate_ip('') is False
        assert validate_ip(None) is False
        assert validate_ip(123) is False
    
    def test_shell_metacharacters(self):
        assert validate_ip('1.1.1.1; rm -rf /') is False
        assert validate_ip('1.1.1.1`whoami`') is False
        assert validate_ip('1.1.1.1$(cmd)') is False
    
    def test_cidr_notation(self):
        # validate_ip should reject CIDR (use ipaddress for that)
        assert validate_ip('192.168.1.0/24') is False
```

### Step 3: Write tests for rate limiting

Create `tests/test_rate_limiting.py`:

```python
import pytest
import time
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Note: These tests require mocking the global state
# This is a simplified version - full implementation needs more setup

class TestRateLimiting:
    """Tests for rate limiting logic."""
    
    def test_rate_limit_window(self):
        """Test that rate limiting resets after interval."""
        # This test verifies the logic concept
        # Full implementation requires mocking CONFIG and global dicts
        pass  # TODO: Implement with proper mocking
    
    def test_auto_block_threshold(self):
        """Test that auto-block triggers at threshold."""
        pass  # TODO: Implement with proper mocking
```

### Step 4: Write tests for whitelist management

Create `tests/test_whitelist.py`:

```python
import pytest
import tempfile
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from Anti_DDoS_whitelist import WhitelistManager

class TestWhitelistManager:
    """Tests for whitelist management."""
    
    def test_validate_ip_input_valid(self):
        """Test valid IP validation."""
        # Create a minimal manager instance for testing
        with tempfile.TemporaryDirectory() as tmpdir:
            filepath = os.path.join(tmpdir, 'test.txt')
            manager = WhitelistManager(
                parent=None,
                excluded_ips_set=set(),
                excluded_file_path=filepath,
            )
            
            # Test valid IPs
            result, error = manager._validate_ip_input('192.168.1.1')
            assert result == '192.168.1.1'
            assert error is None
    
    def test_validate_ip_input_cidr(self):
        """Test CIDR validation."""
        with tempfile.TemporaryDirectory() as tmpdir:
            filepath = os.path.join(tmpdir, 'test.txt')
            manager = WhitelistManager(
                parent=None,
                excluded_ips_set=set(),
                excluded_file_path=filepath,
            )
            
            result, error = manager._validate_ip_input('192.168.1.0/24')
            assert result == '192.168.1.0/24'
            assert error is None
    
    def test_validate_ip_input_invalid(self):
        """Test invalid IP validation."""
        with tempfile.TemporaryDirectory() as tmpdir:
            filepath = os.path.join(tmpdir, 'test.txt')
            manager = WhitelistManager(
                parent=None,
                excluded_ips_set=set(),
                excluded_file_path=filepath,
            )
            
            result, error = manager._validate_ip_input('not-an-ip')
            assert result is None
            assert error is not None
```

### Step 5: Write tests for PDF report generation

Create `tests/test_report.py`:

```python
import pytest
import tempfile
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from Anti_DDoS_report import AttackReportGenerator, generate_attack_report

class TestReportGenerator:
    """Tests for PDF report generation."""
    
    def test_generate_report(self):
        """Test that report generates without errors."""
        attackers = {
            '192.168.1.100': {
                'count': 150,
                'country': 'China',
                'port': 80,
                'attack_type': 'SYN Flood',
                'timestamp': '2026-08-06 19:30:00',
            }
        }
        blocked = {'192.168.1.100'}
        ignored = {'10.0.0.0/8'}
        
        with tempfile.TemporaryDirectory() as tmpdir:
            filepath = os.path.join(tmpdir, 'test_report.pdf')
            result = generate_attack_report(attackers, blocked, ignored, filepath)
            
            assert os.path.exists(result)
            assert os.path.getsize(result) > 0
    
    def test_empty_report(self):
        """Test report with no data."""
        with tempfile.TemporaryDirectory() as tmpdir:
            filepath = os.path.join(tmpdir, 'empty_report.pdf')
            result = generate_attack_report({}, set(), set(), filepath)
            
            assert os.path.exists(result)
```

---

## Verification Commands

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ -v --cov=Anti_DDoS_enhanced --cov=Anti_DDoS_whitelist --cov=Anti_DDoS_report

# Expected: All tests pass, coverage > 50%
```

---

## Done Criteria

- [ ] `pytest tests/ -v` passes with 0 failures
- [ ] Coverage report shows > 50% for core modules
- [ ] Tests cover: validate_ip, rate limiting, whitelist validation, report generation
- [ ] No GUI-dependent tests (those require integration tests)

---

## Maintenance Notes

- Tests use `sys.path.insert` to import modules — consider proper package structure later
- Mocking GUI elements is complex — focus on business logic tests
- Add new tests when adding new features
