# Plan 003: Fix Memory Leak in Rate Limiting

**Finding:** Rate limiting dicts grow unbounded for attacking IPs  
**Category:** Performance  
**Impact:** MEDIUM  
**Effort:** S (Small)  
**Risk:** LOW  
**Commit:** `1329e5a`

---

## Why This Matters

The dictionaries `_last_log_time`, `_rate_limit_count`, and `_total_packet_count` store data for every IP that has ever been seen. During a large DDoS attack with thousands of unique source IPs, these dicts will grow indefinitely, consuming memory.

---

## Scope

### Files IN Scope
- `Anti-DDoS_enhanced.py` — Add cleanup logic

### Files OUT of Scope
- All other files

---

## Implementation Steps

### Step 1: Add cleanup function

Add a new function to periodically clean up old entries:

```python
def _cleanup_rate_limit_data(max_age_seconds=3600):
    """
    Remove entries older than max_age_seconds from rate limiting dicts.
    Called periodically to prevent memory growth.
    """
    now = time.time()
    cutoff = now - max_age_seconds
    
    with _data_lock:
        # Find IPs that haven't been seen recently
        stale_ips = [
            ip for ip, timestamp in _last_log_time.items()
            if timestamp < cutoff
        ]
        
        # Remove stale entries
        for ip in stale_ips:
            _last_log_time.pop(ip, None)
            _rate_limit_count.pop(ip, None)
            _total_packet_count.pop(ip, None)
        
        if stale_ips:
            logger.debug(f'Cleaned up {len(stale_ips)} stale rate limit entries')
```

### Step 2: Schedule periodic cleanup

Add cleanup to the statistics update cycle (every 60 seconds):

```python
def update_statistics():
    """Update statistics display periodically."""
    with _data_lock:
        total_attacks = sum(d['count'] for d in attackers.values())
        unique_ips = len(attackers)
        blocked_count = len(blocked_ips)
    
    stats_text = f'Attacks: {total_attacks} | IPs: {unique_ips} | Blocked: {blocked_count}'
    stats_label.config(text=stats_text)
    
    # Cleanup old rate limit data every 60 seconds
    _cleanup_rate_limit_data(max_age_seconds=3600)
    
    # Schedule next update
    if root.winfo_exists():
        root.after(2000, update_statistics)
```

---

## Verification Commands

```bash
# Run the application and monitor memory
python Anti-DDoS_enhanced.py

# Check logs for cleanup messages
grep "Cleaned up" antiddos.log

# Expected: Periodic cleanup messages appearing
```

---

## Done Criteria

- [ ] `_cleanup_rate_limit_data()` function added
- [ ] Cleanup called every 60 seconds
- [ ] Logs show cleanup activity
- [ ] Memory usage stays bounded during长时间运行

---

## Maintenance Notes

- `max_age_seconds=3600` (1 hour) is a reasonable default
- Adjust based on attack patterns — shorter for high-volume attacks
- Consider making this configurable in CONFIG dict
