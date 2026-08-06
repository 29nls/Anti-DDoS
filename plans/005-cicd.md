# Plan 005: Add GitHub Actions CI/CD

**Finding:** No CI/CD pipeline  
**Category:** DX  
**Impact:** MEDIUM  
**Effort:** M (Medium)  
**Risk:** LOW  
**Commit:** `1329e5a`  
**Depends on:** Plan 001 (unit tests must exist first)

---

## Why This Matters

Without CI/CD:
- No automated testing on PRs
- No quality gates before merge
- No automated deployments
- Manual testing required for every change

---

## Scope

### Files IN Scope
- `.github/workflows/ci.yml` — New CI workflow
- `requirements-dev.txt` — New dev dependencies file

### Files OUT of Scope
- Application code (only adding CI config)

---

## Implementation Steps

### Step 1: Create dev requirements file

Create `requirements-dev.txt`:

```
-r requirements.txt
pytest>=7.0.0
pytest-cov>=4.0.0
mypy>=1.0.0
flake8>=6.0.0
```

### Step 2: Create GitHub Actions workflow

Create `.github/workflows/ci.yml`:

```yaml
name: CI

on:
  push:
    branches: [ main, develop ]
  pull_request:
    branches: [ main ]

jobs:
  test:
    runs-on: ubuntu-latest
    
    steps:
    - uses: actions/checkout@v4
    
    - name: Set up Python 3.11
      uses: actions/setup-python@v4
      with:
        python-version: '3.11'
    
    - name: Install dependencies
      run: |
        python -m pip install --upgrade pip
        pip install -r requirements-dev.txt
    
    - name: Lint with flake8
      run: |
        # stop the build if there are Python syntax errors or undefined names
        flake8 . --count --select=E9,F63,F7,F82 --show-source --statistics
        # exit-zero treats all errors as warnings
        flake8 . --count --exit-zero --max-complexity=10 --max-line-length=127 --statistics
    
    - name: Type check with mypy
      run: |
        mypy Anti-DDoS_enhanced.py --ignore-missing-imports || true
    
    - name: Run tests
      run: |
        pytest tests/ -v --cov=Anti_DDoS_enhanced --cov=Anti_DDoS_whitelist --cov=Anti_DDoS_report
    
    - name: Upload coverage reports
      uses: codecov/codecov-action@v3
      if: matrix.python-version == '3.11'
      with:
        files: ./coverage.xml
        flags: unittests
        name: codecov-umbrella
        fail_ci_if_error: false
```

### Step 3: Create `.flake8` configuration

Create `.flake8`:

```ini
[flake8]
max-line-length = 127
exclude =
    .git,
    __pycache__,
    Anti-DDoS_reconstructed.py,
    Anti-DDoS.exe_extracted
```

### Step 4: Create `mypy.ini` configuration

Create `mypy.ini`:

```ini
[mypy]
ignore_missing_imports = True
warn_return_any = True
warn_unused_configs = True
```

---

## Verification Commands

```bash
# Test locally before pushing
pytest tests/ -v
flake8 . --count --select=E9,F63,F7,F82 --show-source --statistics
mypy Anti-DDoS_enhanced.py --ignore-missing-imports

# Push and verify GitHub Actions runs
git add .github/
git commit -m "ci: add GitHub Actions workflow"
git push
```

---

## Done Criteria

- [ ] `.github/workflows/ci.yml` created
- [ ] `requirements-dev.txt` created
- [ ] `.flake8` configuration created
- [ ] `mypy.ini` configuration created
- [ ] CI runs successfully on GitHub
- [ ] Tests pass in CI environment

---

## Maintenance Notes

- Update Python version as needed
- Add more linting rules over time
- Consider adding security scanning (bandit, safety)
- Add deployment steps when ready
