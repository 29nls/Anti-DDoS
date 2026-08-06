# Plan 002: Remove Dead Code

**Finding:** Multiple unused variables and config values  
**Category:** Tech Debt  
**Impact:** LOW  
**Effort:** S (Small)  
**Risk:** NONE  
**Commit:** `1329e5a`

---

## Why This Matters

Dead code confuses readers and makes the codebase harder to maintain. It also suggests incomplete features or copy-paste artifacts.

---

## Scope

### Files IN Scope
- `Anti-DDoS_enhanced.py` — Remove unused variables and config

### Files OUT of Scope
- All other files

---

## Implementation Steps

### Step 1: Remove `RATE_LIMIT_BURST` config

**File:** `Anti-DDoS_enhanced.py`  
**Line:** 68

```python
# REMOVE this line:
'RATE_LIMIT_BURST': 10,            # Max packets before rate limiting kicks in
```

**Reason:** This config value is defined but never referenced anywhere in the code.

### Step 2: Remove `traffic_data` variable

**File:** `Anti-DDoS_enhanced.py`  
**Line:** ~143 (in original, may have shifted)

```python
# REMOVE this line:
traffic_data = defaultdict(int)   # Tracks packet count per port
```

**Reason:** This variable is declared but never used anywhere in the codebase.

### Step 3: Remove unused import

**File:** `Anti-DDoS_enhanced.py`

```python
# REMOVE this import if not used elsewhere:
from collections import defaultdict
```

**Reason:** Only used for `traffic_data` which is being removed.

---

## Verification Commands

```bash
# Verify no references to removed items
grep -n "RATE_LIMIT_BURST" Anti-DDoS_enhanced.py
grep -n "traffic_data" Anti-DDoS_enhanced.py

# Expected: No output (no references)

# Run the application to verify no breakage
python Anti-DDoS_enhanced.py
```

---

## Done Criteria

- [ ] `RATE_LIMIT_BURST` removed from CONFIG
- [ ] `traffic_data` variable removed
- [ ] Unused `defaultdict` import removed (if confirmed unused)
- [ ] Application runs without errors
- [ ] Grep confirms no remaining references

---

## Maintenance Notes

- Search for any new dead code when adding features
- Consider using `pyflakes` or `flake8` to detect unused code automatically
