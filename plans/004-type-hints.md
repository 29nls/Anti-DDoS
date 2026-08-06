# Plan 004: Add Type Hints

**Finding:** No type annotations throughout codebase  
**Category:** DX  
**Impact:** MEDIUM  
**Effort:** M (Medium)  
**Risk:** LOW  
**Commit:** `1329e5a`

---

## Why This Matters

Type hints improve:
- IDE autocomplete and error detection
- Code documentation and readability
- Catch bugs at development time
- Enable static analysis with mypy

---

## Scope

### Files IN Scope
- `Anti-DDoS_enhanced.py` — Add type hints to all functions
- `Anti_DDoS_whitelist.py` — Add type hints to all methods
- `Anti_DDoS_report.py` — Add type hints to all functions

### Files OUT of Scope
- `Anti_DDoS_visualization.py` — GUI-heavy, lower priority
- Test files

---

## Implementation Steps

### Step 1: Add type hints to main module functions

**File:** `Anti-DDoS_enhanced.py`

Add `from typing import Dict, Set, List, Optional, Tuple` at top.

Example changes:

```python
def validate_ip(ip_str: str) -> bool:
    """Validate IP address format — reject anything with shell metacharacters."""
    ...

def is_admin() -> bool:
    """Check if running with Administrator privileges."""
    ...

def load_excluded_ips() -> Set[str]:
    """Load excluded IPs and CIDR ranges from excluded_ips.txt."""
    ...

def save_excluded_ip(ip: str) -> None:
    """Append an IP address to the excluded_ips.txt file."""
    ...

def get_country(ip: str) -> str:
    """Get country name from IP address using GeoIP database."""
    ...

def is_ignored_ip(ip: str) -> bool:
    """Check if IP is in the exclusion list or matches a CIDR range."""
    ...

def is_rate_limited(ip: str) -> bool:
    """Check if IP is rate-limited."""
    ...

def check_auto_block(ip: str) -> bool:
    """Check if IP should be auto-blocked based on threshold."""
    ...

def log_attack(ip: str, attack_type: str, port: int, packet: object) -> None:
    """Log a detected attack."""
    ...

def detect_ddos(packet: object) -> None:
    """Capture traffic and detect DDoS attacks."""
    ...
```

### Step 2: Add type hints to global variables

```python
attackers: Dict[str, Dict] = {}
blocked_ips: Set[str] = set()
ignored_ips: Set[str] = set()
sniffing: bool = False
sniff_thread: Optional[threading.Thread] = None
_stop_event: threading.Event = threading.Event()

_last_log_time: Dict[str, float] = {}
_rate_limit_count: Dict[str, int] = {}
_total_packet_count: Dict[str, int] = {}
_gui_queue: List[Tuple[str, any]] = []
```

### Step 3: Add type hints to whitelist module

**File:** `Anti_DDoS_whitelist.py`

```python
def __init__(self, parent: tk.Tk, excluded_ips_set: Set[str], 
             excluded_file_path: str, on_update_callback: Optional[Callable] = None):
    ...

def _validate_ip_input(self, ip_str: str) -> Tuple[Optional[str], Optional[str]]:
    ...
```

### Step 4: Add type hints to report module

**File:** `Anti_DDoS_report.py`

```python
def generate_attack_report(
    attackers: Dict[str, Dict],
    blocked_ips: Set[str],
    ignored_ips: Set[str],
    filepath: Optional[str] = None
) -> str:
    ...
```

---

## Verification Commands

```bash
# Run mypy (install first: pip install mypy)
mypy Anti-DDoS_enhanced.py --ignore-missing-imports
mypy Anti_DDoS_whitelist.py --ignore-missing-imports
mypy Anti_DDoS_report.py --ignore-missing-imports

# Expected: No type errors (or only minor warnings)
```

---

## Done Criteria

- [ ] All public functions have type hints
- [ ] All global variables have type annotations
- [ ] mypy runs without critical errors
- [ ] IDE shows proper autocomplete

---

## Maintenance Notes

- Use `--ignore-missing-imports` for third-party libs without stubs
- Add type hints to new functions as they're created
- Consider adding `py.typed` marker for PEP 561 compliance
