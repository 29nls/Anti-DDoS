#!/usr/bin/env python3
"""
Detection Engine Module for Anti-DDoS System v2.1

This module encapsulates all DDoS detection logic, rate limiting,
threshold-based auto-blocking, and IP validation. It has NO tkinter/GUI
dependencies and uses callbacks for event notification.

Usage:
    from detection_engine import DetectionEngine, DetectionConfig
    
    config = DetectionConfig(
        rate_limit_interval=1.0,
        auto_block_threshold=100,
        auto_block_enabled=True,
    )
    
    def on_attack(event):
        print(f"Attack detected: {event['ip']} - {event['attack_type']}")
    
    def on_auto_block(ip):
        print(f"Auto-blocking: {ip}")
    
    engine = DetectionEngine(
        config=config,
        geoip_db_path='GeoLite2-Country.mmdb',
        ignored_ips={'10.0.0.0/8', '192.168.1.100'},
    )
    engine.on_attack = on_attack
    engine.on_auto_block = on_auto_block
    
    # In your packet sniffing callback:
    engine.analyze_packet(packet)
"""

import re
import time
import ipaddress
import threading
import logging
from dataclasses import dataclass, field
from typing import Dict, Set, Optional, Callable, Any, List
from datetime import datetime

# Persistent attack history storage (optional, GUI-free)
from storage import AttackStore

# Pluggable detection rules
from detection_rules import DetectionRule, default_rules

# Optional: scapy for packet analysis
try:
    from scapy.all import IP, TCP, UDP, ICMP
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False

# Optional: geoip2 for country lookup
try:
    import geoip2.database
    HAS_GEOIP = True
except ImportError:
    HAS_GEOIP = False


# =============================================================================
# Configuration
# =============================================================================
@dataclass
class DetectionConfig:
    """Configuration for the detection engine."""
    
    # Rate limiting
    rate_limit_interval: float = 1.0  # Minimum seconds between logs per IP
    rate_limit_burst: int = 1  # Max events (incl. first) per interval per IP
    
    # Threshold-based auto-blocking
    auto_block_threshold: int = 100  # Auto-block after this many packets
    auto_block_enabled: bool = True  # Enable/disable auto-blocking
    
    # Memory cleanup
    cleanup_interval: int = 60  # Seconds between cleanup runs
    max_entry_age: int = 3600  # Max age for rate limit entries (seconds)


# =============================================================================
# Event Types
# =============================================================================
@dataclass
class AttackEvent:
    """Event emitted when an attack is detected."""
    ip: str
    attack_type: str
    port: Any
    country: str
    count: int
    timestamp: str
    summary: str


# =============================================================================
# Detection Engine
# =============================================================================
class DetectionEngine:
    """
    Thread-safe DDoS detection engine with no GUI dependencies.
    
    This class encapsulates:
    - Packet analysis (SYN/UDP/ICMP flood detection)
    - Rate limiting per IP
    - Threshold-based auto-block triggering
    - IP validation and filtering
    - GeoIP lookup
    - Attack record management
    """
    
    def __init__(
        self,
        config: Optional[DetectionConfig] = None,
        geoip_db_path: Optional[str] = None,
        ignored_ips: Optional[Set[str]] = None,
        blocked_ips: Optional[Set[str]] = None,
        store: Optional[AttackStore] = None,
        rules: Optional[List[DetectionRule]] = None,
    ):
        """
        Initialize the detection engine.
        
        Args:
            config: Detection configuration (uses defaults if None)
            geoip_db_path: Path to GeoLite2-Country.mmdb (optional)
            ignored_ips: Initial set of IPs/CIDRs to ignore
            blocked_ips: Initial set of blocked IPs
            store: Optional AttackStore for persistent attack history
            rules: Optional list of DetectionRule instances. Defaults to
                   the built-in SYN/UDP/ICMP rules.
        """
        self.config = config or DetectionConfig()
        self._lock = threading.RLock()  # Reentrant lock for nested access
        
        # Persistent attack history store (optional)
        self.store: Optional[AttackStore] = store
        
        # Detection rules (pluggable; first match wins per packet)
        self._rules: List[DetectionRule] = list(rules) if rules is not None else default_rules()
        
        # Logger
        self._logger = logging.getLogger('DetectionEngine')
        
        # GeoIP database
        self._geoip_db = None
        if geoip_db_path and HAS_GEOIP:
            try:
                self._geoip_db = geoip2.database.Reader(geoip_db_path)
                self._logger.info(f'GeoIP database loaded: {geoip_db_path}')
            except Exception as e:
                self._logger.error(f'Failed to load GeoIP database: {e}')
        
        # IP sets (thread-safe)
        self._ignored_ips: Set[str] = set(ignored_ips or set())
        self._blocked_ips: Set[str] = set(blocked_ips or set())
        
        # Attack records: {ip: attack_data}
        self._attackers: Dict[str, Dict] = {}
        
        # Rate limiting state
        self._last_log_time: Dict[str, float] = {}
        self._rate_limit_count: Dict[str, int] = {}
        self._total_packet_count: Dict[str, int] = {}
        
        # Per-rule event counters: {attack_type: number of matches}. Used by
        # the PDF report to show how many events each detection rule fired.
        self._rule_counts: Dict[str, int] = {}
        
        # Per-rule LOGGED-event counters: {attack_type: number of events that
        # passed rate limiting (and auto-block) and were actually emitted as
        # attack events. The difference vs _rule_counts is the amount of each
        # rule's traffic suppressed by rate limiting (plus auto-blocked
        # packets, which are also never logged as events).
        self._rule_logged_counts: Dict[str, int] = {}
        
        # Event callbacks (set by caller)
        self.on_attack: Optional[Callable[[AttackEvent], None]] = None
        self.on_auto_block: Optional[Callable[[str], None]] = None
        self.on_rate_limited: Optional[Callable[[str, int], None]] = None
        
        self._logger.info('DetectionEngine initialized')
    
    # =========================================================================
    # Public API
    # =========================================================================
    
    def analyze_packet(self, packet) -> None:
        """
        Analyze a network packet for DDoS attacks.
        
        This is the main entry point for packet analysis.
        Thread-safe and can be called from any thread.
        
        Args:
            packet: Scapy packet object (must have haslayer, IP, TCP, UDP, ICMP)
        """
        if not HAS_SCAPY:
            self._logger.warning('Scapy not available - cannot analyze packets')
            return
        
        try:
            if not packet.haslayer(IP):
                return
            
            src_ip = packet[IP].src
            
            # Skip ignored/blocked IPs
            if self.is_ignored_ip(src_ip):
                return
            
            if self.is_blocked_ip(src_ip):
                return
            
            # Iterate registered detection rules; first match wins (preserves
            # the original single-attack-type-per-packet elif semantics).
            with self._lock:
                rules = list(self._rules)
            
            for rule in rules:
                try:
                    if rule.matches(packet):
                        # Count the rule fire. Counts EVERY match, including
                        # rate-limited packets; each packet is counted once,
                        # by the first matching rule (first-match-wins).
                        with self._lock:
                            self._rule_counts[rule.attack_type] = self._rule_counts.get(rule.attack_type, 0) + 1
                        port = rule.get_port(packet)
                        self._handle_attack(src_ip, rule.attack_type, port, packet)
                        break
                except Exception as e:
                    self._logger.error(f'Error evaluating rule {rule.attack_type}: {e}')
        
        except Exception as e:
            self._logger.error(f'Error analyzing packet: {e}')
    
    # =========================================================================
    # Rule Management
    # =========================================================================

    def add_rule(self, rule: DetectionRule) -> None:
        """
        Register an additional detection rule.
        
        Args:
            rule: A DetectionRule instance to add.
        """
        with self._lock:
            self._rules.append(rule)
        self._logger.info(f'Detection rule added: {rule.attack_type}')

    def remove_rule(self, attack_type: str) -> bool:
        """
        Remove a detection rule by its attack type label.
        
        Args:
            attack_type: The attack type of the rule to remove
                         (e.g. 'SYN Flood').
        
        Returns:
            True if a rule was removed, False if none matched.
        """
        with self._lock:
            for i, rule in enumerate(self._rules):
                if rule.attack_type == attack_type:
                    del self._rules[i]
                    self._logger.info(f'Detection rule removed: {attack_type}')
                    return True
        return False

    def get_rule_types(self) -> List[str]:
        """
        Return the attack type labels of all registered rules.
        
        Returns:
            List of attack type strings in registration order.
        """
        with self._lock:
            return [rule.attack_type for rule in self._rules]

    def validate_ip(self, ip_str: str) -> bool:
        """
        Validate IPv4 address format.
        
        Rejects anything with shell metacharacters.
        
        Args:
            ip_str: IP address string to validate
            
        Returns:
            True if valid IPv4, False otherwise
        """
        if not isinstance(ip_str, str):
            return False
        
        # Only allow digits and dots for IPv4
        if not re.fullmatch(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', ip_str):
            return False
        
        # Validate each octet
        for octet in ip_str.split('.'):
            if int(octet) > 255:
                return False
        
        # Also validate via ipaddress module
        try:
            ipaddress.ip_address(ip_str)
            return True
        except ValueError:
            return False
    
    def is_ignored_ip(self, ip: str) -> bool:
        """
        Check if IP is in the exclusion list or matches a CIDR range.
        
        Args:
            ip: IP address to check
            
        Returns:
            True if IP should be ignored
        """
        with self._lock:
            try:
                ip_obj = ipaddress.ip_address(ip)
                for ignored in self._ignored_ips:
                    if '/' in ignored:
                        network = ipaddress.ip_network(ignored, strict=False)
                        if ip_obj in network:
                            return True
                    elif ip == ignored:
                        return True
            except ValueError:
                pass
        return False
    
    def is_blocked_ip(self, ip: str) -> bool:
        """
        Check if IP is in the blocked list.
        
        Args:
            ip: IP address to check
            
        Returns:
            True if IP is blocked
        """
        with self._lock:
            return ip in self._blocked_ips
    
    def add_ignored_ip(self, ip: str) -> bool:
        """
        Add an IP or CIDR to the ignored list.
        
        Args:
            ip: IP address or CIDR to ignore
            
        Returns:
            True if added successfully
        """
        if not self._validate_ip_or_cidr(ip):
            self._logger.warning(f'Invalid IP/CIDR: {ip}')
            return False
        
        with self._lock:
            self._ignored_ips.add(ip)
            self._logger.info(f'Added to ignored list: {ip}')
            return True
    
    def remove_ignored_ip(self, ip: str) -> bool:
        """
        Remove an IP or CIDR from the ignored list.
        
        Args:
            ip: IP address or CIDR to remove
            
        Returns:
            True if removed successfully
        """
        with self._lock:
            if ip in self._ignored_ips:
                self._ignored_ips.remove(ip)
                self._logger.info(f'Removed from ignored list: {ip}')
                return True
            return False
    
    def add_blocked_ip(self, ip: str) -> bool:
        """
        Add an IP to the blocked list.
        
        Args:
            ip: IP address to block
            
        Returns:
            True if added successfully
        """
        if not self.validate_ip(ip):
            self._logger.warning(f'Invalid IP for blocking: {ip}')
            return False
        
        with self._lock:
            if ip in self._blocked_ips:
                return False  # Already blocked
            
            self._blocked_ips.add(ip)
            
            # Reset rate limiting state for this IP
            self._total_packet_count.pop(ip, None)
            self._rate_limit_count.pop(ip, None)
            self._last_log_time.pop(ip, None)
            
            self._logger.info(f'Added to blocked list: {ip}')
            return True
    
    def remove_blocked_ip(self, ip: str) -> bool:
        """
        Remove an IP from the blocked list.
        
        Args:
            ip: IP address to unblock
            
        Returns:
            True if removed successfully
        """
        with self._lock:
            if ip in self._blocked_ips:
                self._blocked_ips.remove(ip)
                self._logger.info(f'Removed from blocked list: {ip}')
                return True
            return False
    
    def get_country(self, ip: str) -> str:
        """
        Get country name from IP address using GeoIP database.
        
        Args:
            ip: IP address to lookup
            
        Returns:
            Country name or 'Unknown'
        """
        if not self._geoip_db:
            return 'Unknown'
        
        try:
            response = self._geoip_db.country(ip)
            return response.country.name or 'Unknown'
        except Exception:
            return 'Unknown'
    
    def get_attackers(self) -> Dict[str, Dict]:
        """
        Get a copy of all attack records.
        
        Returns:
            Dictionary of {ip: attack_data}
        """
        with self._lock:
            return dict(self._attackers)
    
    def get_blocked_ips(self) -> Set[str]:
        """
        Get a copy of all blocked IPs.
        
        Returns:
            Set of blocked IP addresses
        """
        with self._lock:
            return set(self._blocked_ips)
    
    def get_ignored_ips(self) -> Set[str]:
        """
        Get a copy of all ignored IPs/CIDRs.
        
        Returns:
            Set of ignored IPs/CIDRs
        """
        with self._lock:
            return set(self._ignored_ips)
    
    def get_statistics(self) -> Dict[str, int]:
        """
        Get current statistics.
        
        Returns:
            Dictionary with total_attacks, unique_ips, blocked_count
        """
        with self._lock:
            return {
                'total_attacks': sum(d['count'] for d in self._attackers.values()),
                'unique_ips': len(self._attackers),
                'blocked_count': len(self._blocked_ips),
                'ignored_count': len(self._ignored_ips),
            }
    
    def get_rule_counts(self) -> Dict[str, int]:
        """
        Get a copy of the per-rule MATCH counters.
        
        Each entry maps an attack type (e.g. 'SYN Flood') to the number of
        packets that rule matched since the engine started. Counts include
        rate-limited events; every packet is counted once, by the first
        matching rule. Rules removed mid-session keep their historical count.
        
        Returns:
            Dictionary of {attack_type: matches} (a copy, not a reference).
        """
        with self._lock:
            return dict(self._rule_counts)
    
    def get_rule_stats(self) -> Dict[str, Dict[str, int]]:
        """
        Get per-rule split statistics: matched vs logged.
        
        For each rule that fired, returns both counters so callers (e.g. the
        PDF report's Detection Rule Activity section) can show how much of
        the rule's traffic was suppressed by rate limiting:
        
        - 'matched': every packet the rule matched (including rate-limited
          and auto-blocked packets), identical to get_rule_counts().
        - 'logged': events that passed rate limiting (and auto-block) and
          were actually emitted/logged as attack events.
        
        The difference matched - logged is the amount suppressed by rate
        limiting (plus any packets that hit the auto-block threshold and
        were therefore not logged as individual events).
        
        Returns:
            {attack_type: {'matched': n, 'logged': m}} (a copy).
        """
        with self._lock:
            matched = dict(self._rule_counts)
            logged = dict(self._rule_logged_counts)
        
        all_types = set(matched) | set(logged)
        return {
            t: {'matched': matched.get(t, 0), 'logged': logged.get(t, 0)}
            for t in all_types
        }
    
    def reset_rule_counts(self) -> None:
        """
        Reset all per-rule event counters (matched and logged) to zero.
        
        Lets callers start a clean observation window (e.g. after a config
        reload, or before an incident investigation) so the PDF report's
        Detection Rule Activity section reflects only events that happen
        after the reset. Thread-safe: both counters are cleared under the
        engine lock, so a concurrently running sniffing thread can never
        observe a partially-cleared dict.
        """
        with self._lock:
            self._rule_counts.clear()
            self._rule_logged_counts.clear()
    
    def cleanup_old_entries(self, max_age_seconds: Optional[int] = None) -> int:
        """
        Remove old entries from rate limiting dicts.
        
        Args:
            max_age_seconds: Max age in seconds (uses config if None)
            
        Returns:
            Number of entries removed
        """
        if max_age_seconds is None:
            max_age_seconds = self.config.max_entry_age
        
        now = time.time()
        cutoff = now - max_age_seconds
        
        removed = 0
        with self._lock:
            stale_ips = [
                ip for ip, timestamp in self._last_log_time.items()
                if timestamp < cutoff
            ]
            
            for ip in stale_ips:
                self._last_log_time.pop(ip, None)
                self._rate_limit_count.pop(ip, None)
                self._total_packet_count.pop(ip, None)
                removed += 1
        
        if removed > 0:
            self._logger.debug(f'Cleaned up {removed} stale rate limit entries')
        
        return removed
    
    def close(self) -> None:
        """Clean up resources."""
        if self._geoip_db:
            self._geoip_db.close()
            self._geoip_db = None
        if self.store is not None:
            try:
                self.store.close()
            except Exception as e:
                self._logger.error(f'Failed to close attack store: {e}')
            self.store = None
        self._logger.info('DetectionEngine closed')
    
    # =========================================================================
    # Internal Methods
    # =========================================================================
    
    def _handle_attack(self, ip: str, attack_type: str, port: Any, packet) -> None:
        """Handle a detected attack."""
        # Rate limiting
        if self._is_rate_limited(ip):
            # Still count packets even if rate limited
            with self._lock:
                if ip in self._attackers:
                    self._attackers[ip]['count'] += 1
            
            if self.on_rate_limited:
                with self._lock:
                    count = self._total_packet_count.get(ip, 0)
                self.on_rate_limited(ip, count)
            return
        
        # Check auto-block threshold
        if self._check_auto_block(ip):
            if self.on_auto_block:
                self.on_auto_block(ip)
            return
        
        # This event passed rate limiting (and auto-block): it will actually
        # be logged/emitted, so count it as a logged event for the rule.
        with self._lock:
            self._rule_logged_counts[attack_type] = \
                self._rule_logged_counts.get(attack_type, 0) + 1
        
        # Build attack record
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        country = self.get_country(ip)
        summary = packet.summary() if packet else ''
        
        with self._lock:
            if ip not in self._attackers:
                self._attackers[ip] = {
                    'timestamp': timestamp,
                    'attack_type': attack_type,
                    'country': country,
                    'port': port,
                    'count': 0,
                    'packet_summary': summary,
                }
            self._attackers[ip]['count'] += 1
            count = self._attackers[ip]['count']
        
        # Persist to attack history store (if configured)
        if self.store is not None:
            try:
                self.store.record_attack(
                    ip=ip,
                    attack_type=attack_type,
                    port=port,
                    country=country,
                    timestamp=timestamp,
                )
            except Exception as e:
                self._logger.error(f'Failed to record attack in store: {e}')
        
        # Log to file
        self._logger.info(
            f'Attack detected: {ip} | {attack_type} | Port: {port} | '
            f'Country: {country} | Count: {count}'
        )
        
        # Emit event
        if self.on_attack:
            event = AttackEvent(
                ip=ip,
                attack_type=attack_type,
                port=port,
                country=country,
                count=count,
                timestamp=timestamp,
                summary=summary,
            )
            self.on_attack(event)
    
    def _is_rate_limited(self, ip: str) -> bool:
        """Check if IP is rate-limited within the current interval window.

        Each IP may emit up to `config.rate_limit_burst` events per
        `rate_limit_interval` window (the first event opens the window);
        further events are rate-limited until the window expires. The
        default burst of 1 preserves the historical one-event-per-window
        behavior.
        """
        now = time.time()
        
        with self._lock:
            # Initialize if new IP
            if ip not in self._last_log_time:
                self._last_log_time[ip] = now
                self._rate_limit_count[ip] = 0
                self._total_packet_count[ip] = 0
                return False
            
            # Check rate limit
            elapsed = now - self._last_log_time[ip]
            if elapsed < self.config.rate_limit_interval:
                self._total_packet_count[ip] = self._total_packet_count.get(ip, 0) + 1
                self._rate_limit_count[ip] = self._rate_limit_count.get(ip, 0) + 1
                return self._rate_limit_count[ip] >= self.config.rate_limit_burst
            
            # Rate limit window expired
            self._last_log_time[ip] = now
            self._rate_limit_count[ip] = 0
            self._total_packet_count[ip] = self._total_packet_count.get(ip, 0) + 1
            return False
    
    def _check_auto_block(self, ip: str) -> bool:
        """Check if IP should be auto-blocked."""
        if not self.config.auto_block_enabled:
            return False
        
        with self._lock:
            count = self._total_packet_count.get(ip, 0)
            if count >= self.config.auto_block_threshold:
                self._logger.warning(
                    f'Auto-block threshold reached for {ip}: {count} packets'
                )
                return True
        return False
    
    def _validate_ip_or_cidr(self, ip_str: str) -> bool:
        """Validate IP address or CIDR notation."""
        ip_str = ip_str.strip()
        if not ip_str:
            return False
        
        # Check for CIDR
        if '/' in ip_str:
            try:
                ipaddress.ip_network(ip_str, strict=False)
                return True
            except ValueError:
                return False
        
        # Check for single IP
        return self.validate_ip(ip_str)


# =============================================================================
# Standalone Test
# =============================================================================
if __name__ == '__main__':
    # Simple test without GUI
    print("Testing DetectionEngine...")
    
    config = DetectionConfig(
        rate_limit_interval=0.5,
        auto_block_threshold=5,
        auto_block_enabled=True,
    )
    
    engine = DetectionEngine(config=config)
    
    # Test IP validation
    assert engine.validate_ip('192.168.1.1') is True
    assert engine.validate_ip('256.1.1.1') is False
    assert engine.validate_ip('1.1.1.1; rm -rf /') is False
    print("✓ IP validation works")
    
    # Test ignored IPs
    engine.add_ignored_ip('10.0.0.0/8')
    assert engine.is_ignored_ip('10.0.0.1') is True
    assert engine.is_ignored_ip('192.168.1.1') is False
    print("✓ Ignored IP filtering works")
    
    # Test blocked IPs
    engine.add_blocked_ip('192.168.1.100')
    assert engine.is_blocked_ip('192.168.1.100') is True
    assert engine.is_blocked_ip('192.168.1.101') is False
    print("✓ Blocked IP filtering works")
    
    # Test callbacks
    attacks: list = []
    blocks: list = []
    
    def on_attack(event):
        attacks.append(event)
    
    def on_block(ip):
        blocks.append(ip)
    
    engine.on_attack = on_attack
    engine.on_auto_block = on_block
    
    # Test statistics
    stats = engine.get_statistics()
    assert stats['unique_ips'] == 0
    print("✓ Statistics work")
    
    # Cleanup
    engine.close()
    
    print("\nAll tests passed!")
