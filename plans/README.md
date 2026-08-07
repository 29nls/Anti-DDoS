# Anti-DDoS System v2.1 — Improvement Plans

**Audit Date:** August 6, 2026  
**Commit:** `1329e5a`  
**Auditor:** Buffy (Senior Advisor)

---

## Findings Table

| # | Finding | Category | Impact | Effort | Risk | Confidence |
|---|---------|----------|--------|--------|------|------------|
| 1 | No unit tests whatsoever | Test Coverage | HIGH | M | LOW | HIGH |
| 2 | RATE_LIMIT_BURST defined but never used | Correctness | MEDIUM | S | LOW | HIGH |
| 3 | Memory leak in rate limiting dicts | Performance | MEDIUM | S | LOW | HIGH |
| 4 | `traffic_data` declared but never used | Tech Debt | LOW | S | NONE | HIGH |
| 5 | No type hints throughout codebase | DX | MEDIUM | M | LOW | HIGH |
| 6 | No CI/CD pipeline | DX | MEDIUM | M | LOW | HIGH |
| 7 | validate_ip doesn't reject IPv6 explicitly | Security | LOW | S | LOW | MEDIUM |
| 8 | Console logging too verbose in production | Performance | LOW | S | NONE | HIGH |

---

## Direction Findings

| # | Suggestion | Evidence | Trade-offs | Effort |
|---|------------|----------|------------|--------|
| D1 | Plugin system for custom detection | Only SYN/UDP/ICMP detected; users may need custom rules | Adds complexity but enables extensibility | L |
| D2 | REST API for remote monitoring | No way to monitor remotely; GUI-only | Enables dashboards but adds attack surface | M |

---

## Dependency Graph

```
Plan 001 (tests) ──────┐
                       ├──→ Plan 004 (type hints)
Plan 002 (dead code) ──┘
                       
Plan 003 (memory) ─────→ independent

Plan 005 (CI/CD) ─────→ depends on Plan 001 (needs tests first)
```

---

## Execution Order

| Priority | Plan | Description | Dependencies |
|----------|------|-------------|--------------|
| 1 | `001-unit-tests.md` | Add unit test suite | None |
| 2 | `002-dead-code.md` | Remove unused code | None |
| 3 | `003-memory-leak.md` | Fix rate limiting memory leak | None |
| 4 | `004-type-hints.md` | Add type annotations | After 001, 002 |
| 5 | `005-cicd.md` | Add GitHub Actions CI | After 001 |

---

## Status

| Plan | Status | Assignee |
|------|--------|----------|
| 001 | TODO | — |
| 002 | TODO | — |
| 003 | TODO | — |
| 004 | TODO | — |
| 005 | TODO | — |
