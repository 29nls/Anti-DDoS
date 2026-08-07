#!/usr/bin/env python3
"""
Detection Rules Module for Anti-DDoS System v2.1

Pluggable DDoS detection rules. Each rule is a small class implementing the
DetectionRule interface (matches() + get_port() + attack_type). The
DetectionEngine iterates registered rules instead of a hardcoded if/elif
chain, so new attack types (HTTP flood, DNS amplification, NTP reflection,
Slowloris, ...) can be added without touching engine internals.

Usage:
    from detection_rules import DetectionRule, SynFloodRule

    class HttpFloodRule(DetectionRule):
        attack_type = 'HTTP Flood'

        def matches(self, packet) -> bool:
            return packet.haslayer(TCP) and packet[TCP].dport == 80

        def get_port(self, packet):
            return packet[TCP].dport

    engine.add_rule(HttpFloodRule())
"""

from abc import ABC, abstractmethod
from typing import Any, List, Tuple

# Optional: scapy for packet layer access.
# When scapy is unavailable (e.g., in unit tests), placeholder layer classes
# with the same __name__ keep the module importable and rules testable.
try:
    from scapy.all import IP, TCP, UDP, ICMP  # type: ignore[no-redef]
except ImportError:
    class IP:  # type: ignore[no-redef]
        pass

    class TCP:  # type: ignore[no-redef]
        pass

    class UDP:  # type: ignore[no-redef]
        pass

    class ICMP:  # type: ignore[no-redef]
        pass


# =============================================================================
# Rule Interface
# =============================================================================
class DetectionRule(ABC):
    """
    Interface for a single DDoS detection rule.

    Subclasses MUST define all three members:
    - ``attack_type``: the attack type label (e.g. 'SYN Flood').
    - ``matches(packet)``: whether the packet triggers this rule.
    - ``get_port(packet)``: the target port for the attack (or 'N/A').

    ``attack_type`` is abstract: a subclass that forgets to define it fails
    at instantiation instead of silently labeling attacks 'Unknown'.
    """

    @property
    @abstractmethod
    def attack_type(self) -> str:
        """The attack type label for this rule."""

    @abstractmethod
    def matches(self, packet) -> bool:
        """Return True if this rule detects an attack in the packet."""

    @abstractmethod
    def get_port(self, packet) -> Any:
        """Extract the target port from the packet (or 'N/A' if not applicable)."""


# =============================================================================
# Built-in Rules
# =============================================================================
class SynFloodRule(DetectionRule):
    """Detect TCP SYN flood attacks (SYN flag set, ACK flag not set)."""

    attack_type = 'SYN Flood'

    def matches(self, packet) -> bool:
        if not packet.haslayer(TCP):
            return False
        flags = packet[TCP].flags
        # SYN flag (0x02) set, but ACK flag (0x10) not set
        return bool(flags & 0x02) and not bool(flags & 0x10)

    def get_port(self, packet) -> Any:
        return packet[TCP].dport


class UdpFloodRule(DetectionRule):
    """Detect UDP flood attacks (any UDP packet)."""

    attack_type = 'UDP Flood'

    def matches(self, packet) -> bool:
        return bool(packet.haslayer(UDP))

    def get_port(self, packet) -> Any:
        return packet[UDP].dport


class IcmpFloodRule(DetectionRule):
    """Detect ICMP flood attacks (any ICMP packet)."""

    attack_type = 'ICMP Flood'

    def matches(self, packet) -> bool:
        return bool(packet.haslayer(ICMP))

    def get_port(self, packet) -> Any:
        return 'N/A'


class HttpFloodRule(DetectionRule):
    """
    Detect HTTP flood attacks (TCP traffic to web ports 80/443).

    What it detects:
    - TCP packets whose destination port is 80 or 443, regardless of flags.
      This catches both connection attempts and in-flight requests, which
      are the two shapes an HTTP flood takes.

    What it does NOT detect (honest limits):
    - It does not inspect the application payload, so it cannot tell a real
      HTTP request from arbitrary TCP data on those ports. A port-80 Telnet
      session would also match. Rate limiting + auto-block thresholds are
      what separate flood behavior from normal traffic.
    - It is not a stateful Slowloris detector; that requires tracking
      half-open connections over time.

    Placement note: keep this AFTER SynFloodRule so a SYN packet to port 80
    is still reported as 'SYN Flood' (matching the original behavior).
    """

    attack_type = 'HTTP Flood'

    #: Web ports targeted by HTTP floods
    WEB_PORTS = (80, 443)

    def matches(self, packet) -> bool:
        if not packet.haslayer(TCP):
            return False
        dport = packet[TCP].dport
        return bool(dport in self.WEB_PORTS)

    def get_port(self, packet) -> Any:
        return packet[TCP].dport


class SlowlorisRule(DetectionRule):
    """
    Detect Slowloris-style attack traffic (tiny data segments to web ports).

    Slowloris keeps many half-open HTTP connections alive by dribbling a few
    bytes of a request at a time, never completing it. With pure packet
    sniffing -- no connection state -- the observable per-packet signature
    is a data-bearing (PSH) TCP segment to a web port carrying only a few
    bytes.

    What it detects:
    - TCP packets to ports 80/443 with the PSH flag set and a payload of
      1..MAX_PAYLOAD bytes. This is the packet shape Slowloris uses to
      prolong handshakes.

    What it does NOT detect (honest limits):
    - It cannot see the time dimension. A true Slowloris detector must track
      per-connection state: when the connection opened, whether the request
      ever completes, and how long it has been half-open. None of that is
      visible in a single sniffed packet, so this rule matches the packet
      SHAPE, not the slow handshake itself.
    - It cannot tell a Slowloris nibble from any legitimate small request
      (a short GET, a keep-alive probe, a WebSocket control frame). As with
      HttpFloodRule, rate limiting + auto-block thresholds are what separate
      the flood from normal traffic.

    Placement note: keep this BEFORE HttpFloodRule (which matches ANY TCP to
    web ports) so small data segments get the 'Slowloris' label; keep it
    AFTER SynFloodRule so a SYN packet to port 80 stays 'SYN Flood'.
    """

    attack_type = 'Slowloris'

    #: Web ports targeted by Slowloris (same as HTTP floods)
    WEB_PORTS = (80, 443)

    #: Maximum payload bytes for the 'low data payload' heuristic
    MAX_PAYLOAD = 100

    def matches(self, packet) -> bool:
        if not packet.haslayer(TCP):
            return False
        tcp = packet[TCP]
        dport = tcp.dport
        if not bool(dport in self.WEB_PORTS):
            return False
        # Data-bearing segment (PSH). Pure handshake/ack packets carry no
        # payload and must not match.
        flags = tcp.flags
        if not bool(flags & 0x08):  # PSH
            return False
        size = self._payload_size(tcp)
        return 0 < size <= self.MAX_PAYLOAD

    def get_port(self, packet) -> Any:
        return packet[TCP].dport

    @staticmethod
    def _payload_size(tcp) -> int:
        """Best-effort payload byte count of a TCP segment (0 when unusable)."""
        try:
            payload = tcp.payload
            # scapy Raw-like layers expose .load; fall back to len() for mocks
            if hasattr(payload, 'load'):
                return len(payload.load)
            return len(payload)
        except (AttributeError, TypeError):
            return 0


class DnsAmplificationRule(DetectionRule):
    """
    Detect DNS amplification attack traffic (UDP queries to port 53).

    What it detects:
    - UDP packets whose destination port is 53 (DNS queries). DNS
      amplification floods the victim with responses to spoofed queries,
      so the query stream to port 53 is the visible attack vector.

    What it does NOT detect (honest limits):
    - It cannot see the response direction of an amplification attack by
      itself; a full detector needs to pair request (this rule) with
      response-size tracking, which requires state.
    - It matches ANY UDP packet to port 53, so legitimate DNS traffic also
      matches. As with HttpFloodRule, thresholds separate attack from noise.

    Placement note: keep this BEFORE UdpFloodRule so port-53 UDP is reported
    as 'DNS Amplification' rather than generic 'UDP Flood'.
    """

    attack_type = 'DNS Amplification'

    def matches(self, packet) -> bool:
        if not packet.haslayer(UDP):
            return False
        dport = packet[UDP].dport
        return bool(dport == 53)

    def get_port(self, packet) -> Any:
        return packet[UDP].dport


class NtpAmplificationRule(DetectionRule):
    """
    Detect NTP reflection/amplification attack traffic (UDP to port 123).

    NTP amplification floods the victim with responses to spoofed monlist
    queries, so the visible attack vector in sniffed traffic is the UDP
    query stream to the amplifier ports (123 by default).

    What it detects:
    - UDP packets whose destination port is in ``ports``. The amplifier
      port list is configurable per instance via the ``ports`` constructor
      argument (e.g. (123, 1900, 11211)) to also cover other classic UDP
      amplifiers such as SSDP or memcached.

    What it does NOT detect (honest limits):
    - It cannot see the response direction or the amplification ratio;
      measuring that requires comparing request vs. response sizes, which
      needs per-flow state.
    - It matches ANY UDP packet to a configured port, so legitimate NTP
      client traffic also matches. As with DnsAmplificationRule, rate
      limiting + auto-block thresholds separate attack from noise.

    Placement note: keep this BEFORE UdpFloodRule so port-123 UDP is
    reported as 'NTP Amplification' rather than generic 'UDP Flood'.
    """

    attack_type = 'NTP Amplification'

    #: Default NTP amplifier port
    DEFAULT_PORTS: Tuple[int, ...] = (123,)

    def __init__(self, ports: Tuple[int, ...] = DEFAULT_PORTS) -> None:
        """Create an NTP amplification rule for the given amplifier ports.

        Args:
            ports: Destination ports treated as amplifiers. An empty tuple
                makes the rule match nothing (handy for config-driven
                disabling).
        """
        self.ports: Tuple[int, ...] = tuple(ports)

    def matches(self, packet) -> bool:
        if not packet.haslayer(UDP):
            return False
        dport = packet[UDP].dport
        return bool(dport in self.ports)

    def get_port(self, packet) -> Any:
        return packet[UDP].dport


# =============================================================================
# Default Rule Set
# =============================================================================
def default_rules() -> List[DetectionRule]:
    """
    Return the default set of built-in detection rules.

    Order is load-bearing: the engine evaluates rules first-match-wins, so a
    packet that matches several rules fires only the FIRST one in this list.
    The order below replicates the original hardcoded if/elif priority
    (SYN > UDP > ICMP) — keep it unless a behavior change is intended.

    Note: this is the compatibility set (unchanged from v2.0). The main
    application extends it with HttpFloodRule and DnsAmplificationRule; see
    ``extended_rules()`` below.
    """
    return [
        SynFloodRule(),
        UdpFloodRule(),
        IcmpFloodRule(),
    ]


def extended_rules() -> List[DetectionRule]:
    """
    Return the extended rule set used by the main application.

    Order is load-bearing (first-match-wins):

    1. SYN Flood    — before HTTP/Slowloris so SYN-on-80 stays 'SYN Flood'
    2. Slowloris    — small data segments to 80/443, before HTTP so they
                      get their own label
    3. HTTP Flood   — any TCP to 80/443, after SYN + Slowloris
    4. DNS Amplif.  — UDP to 53, before generic UDP so it gets its own label
    5. NTP Amplif.  — UDP to 123 (or configured amplifier ports), before
                      generic UDP so it gets its own label
    6. UDP Flood    — generic UDP, catches everything else on UDP
    7. ICMP Flood   — generic ICMP

    The relative priority of the original three (SYN > UDP > ICMP) is
    preserved.
    """
    return [
        SynFloodRule(),
        SlowlorisRule(),
        HttpFloodRule(),
        DnsAmplificationRule(),
        NtpAmplificationRule(),
        UdpFloodRule(),
        IcmpFloodRule(),
    ]
