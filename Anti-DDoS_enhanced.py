#!/usr/bin/env python3
"""
Anti-DDoS System v2.1 — Enhanced Edition
Copyright (c) OllyDbg x RaGEZONE 2025

A Windows-based DDoS Attack Detection and Mitigation System.
Enhanced with: rate limiting, threshold-based auto-blocking, file logging,
thread-safe GUI updates, and security hardening.

Changes from v1.2:
- Rate limiting per IP (prevents GUI flooding during real attacks)
- Threshold-based auto-blocking (configurable)
- File-based logging with rotation
- Thread-safe GUI updates via root.after()
- threading.Lock() for all shared state
- subprocess.run() instead of os.system() (security fix)
- IP validation before firewall operations
- Admin privilege check at startup
- Stop Detection button
"""

import tkinter as tk
from tkinter import ttk, Menu, messagebox
import ttkbootstrap as tb
from scapy.all import *

import threading
import datetime
import ipaddress
import os
import sys
import copy
import pyperclip
import subprocess
import re
import logging
import time
import ctypes
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Dict, Set, List, Optional, Tuple, Any

# Detection Engine (extracted module)
from detection_engine import DetectionEngine, DetectionConfig, AttackEvent
from detection_rules import DetectionRule, extended_rules

# Persistent attack history storage
from storage import AttackStore

# External configuration loader (GUI-free, stdlib only)
from config_loader import load_config, resolve_config, discover_profiles

# Visualization (optional)
try:
    from Anti_DDoS_visualization import VisualizationWindow
    HAS_VISUALIZATION = True
except ImportError:
    HAS_VISUALIZATION = False

# Whitelist Manager
try:
    from Anti_DDoS_whitelist import WhitelistManager
    HAS_WHITELIST_MANAGER = True
except ImportError:
    HAS_WHITELIST_MANAGER = False

# Settings Dialog (writes a validated config.json)
try:
    from Anti_DDoS_settings import SettingsDialog
    HAS_SETTINGS_DIALOG = True
except ImportError:
    HAS_SETTINGS_DIALOG = False

# PDF Report Generator
try:
    from Anti_DDoS_report import generate_attack_report
    HAS_REPORT_GENERATOR = True
except ImportError:
    HAS_REPORT_GENERATOR = False

# =============================================================================
# Configuration
# =============================================================================
CONFIG = {
    # Rate limiting
    'RATE_LIMIT_INTERVAL': 1.0,        # Minimum seconds between logs per IP
    'RATE_LIMIT_BURST': 1,             # Max events (incl. first) per interval per IP
    
    # Threshold-based auto-blocking
    'AUTO_BLOCK_THRESHOLD': 100,       # Auto-block IP after this many packets
    'AUTO_BLOCK_ENABLED': True,        # Enable/disable auto-blocking
    
    # Logging
    'LOG_FILE': 'antiddos.log',
    'LOG_MAX_SIZE': 5 * 1024 * 1024,  # 5 MB per file
    'LOG_BACKUP_COUNT': 3,             # Keep 3 backup files
    
    # Persistent attack history (SQLite)
    'DB_PATH': 'attacks.db',           # Attack history database file
    
    # Active detection rules (attack type names, runtime-toggleable in the
    # GUI). The default is auto-synced with extended_rules(); an external
    # config file may override it, and toggles update it during the session.
    'RULES': [r.attack_type for r in extended_rules()],
    
    # Per-environment profile (empty = none). Set via config file, or
    # overridden by the --profile command-line flag at launch.
    'CONFIG_PROFILE': '',
    
    # Paths (anchored to script directory)
    'SCRIPT_DIR': os.path.dirname(os.path.abspath(__file__)),
}

# =============================================================================
# External Configuration (base file + optional per-environment profile)
# =============================================================================
# Snapshot pristine defaults (before any file merge) so a live 'Reload
# Config' can always re-resolve from a clean baseline.
_CONFIG_DEFAULTS = copy.deepcopy(CONFIG)


def _parse_profile_arg(argv: Optional[List[str]] = None) -> Optional[str]:
    """Extract the --profile argument from the command line, if any.

    Supports both ``--profile aggressive`` and ``--profile=aggressive``.
    The first occurrence wins; a flag with no value is treated as absent.
    """
    argv = list(argv) if argv is not None else sys.argv
    for i, arg in enumerate(argv):
        if arg == '--profile':
            if i + 1 < len(argv):
                return argv[i + 1]
        elif arg.startswith('--profile='):
            return arg[len('--profile='):]
    return None


# Discover the profile name: the --profile CLI flag wins over the
# CONFIG_PROFILE key in the base config file. The discovery read's warnings
# are intentionally dropped — resolve_config below re-reads and re-emits
# them, so nothing is lost.
_CLI_PROFILE = _parse_profile_arg()
_discovery, _ = load_config(_CONFIG_DEFAULTS, CONFIG['SCRIPT_DIR'])
_PROFILE_NAME = _CLI_PROFILE or _discovery.get('CONFIG_PROFILE') or None
CONFIG['CONFIG_PROFILE'] = _PROFILE_NAME or ''  # single source of truth

# Load the base config file plus the active profile in one canonical merge
# (base wins over defaults, profile wins over base). Invalid values fall
# back to defaults and are reported as warnings once logging is set up.
_CONFIG_EFFECTIVE, _CONFIG_WARNINGS = resolve_config(
    _CONFIG_DEFAULTS, CONFIG['SCRIPT_DIR'], profile=_PROFILE_NAME
)
CONFIG.update(_CONFIG_EFFECTIVE)

# =============================================================================
# Logging Setup
# =============================================================================
#: The rotating file handler, replaced live by a config reload.
_log_file_handler: Optional[logging.Handler] = None


def setup_logging() -> logging.Logger:
    """Configure file-based logging with rotation."""
    global _log_file_handler
    log_path = os.path.join(CONFIG['SCRIPT_DIR'], CONFIG['LOG_FILE'])
    
    logger = logging.getLogger('AntiDDoS')
    logger.setLevel(logging.DEBUG)
    
    # File handler with rotation
    file_handler = RotatingFileHandler(
        log_path,
        maxBytes=CONFIG['LOG_MAX_SIZE'],
        backupCount=CONFIG['LOG_BACKUP_COUNT'],
        encoding='utf-8'
    )
    file_handler.setLevel(logging.DEBUG)
    
    # Console handler (optional)
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    
    # Formatter
    formatter = logging.Formatter(
        '%(asctime)s | %(levelname)-8s | %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    file_handler.setFormatter(formatter)
    console_handler.setFormatter(formatter)
    
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    _log_file_handler = file_handler
    
    return logger

logger = setup_logging()

# Report external config warnings now that logging is available
for _config_warning in _CONFIG_WARNINGS:
    logger.warning(f'Config: {_config_warning}')
logger.info(f'Config profile: {_PROFILE_NAME or "default (no profile)"}')

# =============================================================================
# Detection Engine Initialization
# =============================================================================
_detection_config = DetectionConfig(
    rate_limit_interval=CONFIG['RATE_LIMIT_INTERVAL'],
    rate_limit_burst=CONFIG['RATE_LIMIT_BURST'],
    auto_block_threshold=CONFIG['AUTO_BLOCK_THRESHOLD'],
    auto_block_enabled=CONFIG['AUTO_BLOCK_ENABLED'],
)

# Load initial ignored IPs from file
_initial_ignored = set()
_excluded_file = os.path.join(CONFIG['SCRIPT_DIR'], 'excluded_ips.txt')
if os.path.exists(_excluded_file):
    try:
        with open(_excluded_file, 'r') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    _initial_ignored.add(line)
    except IOError:
        pass

# Create persistent attack history store
attack_store = AttackStore(
    db_path=os.path.join(CONFIG['SCRIPT_DIR'], CONFIG['DB_PATH'])
)

# Rule registry: one instance per built-in rule, keyed by attack type.
# Rules are stateless (matches()/get_port() are pure), so a single instance
# can be shared between the registry and the engine's rule list.
_RULE_REGISTRY: Dict[str, DetectionRule] = {
    rule.attack_type: rule for rule in extended_rules()
}


def _build_enabled_rules() -> List[DetectionRule]:
    """
    Build the engine's rule list from CONFIG['RULES'].

    The result always follows the canonical extended priority order
    (SYN > Slowloris > HTTP > DNS > UDP > ICMP), regardless of the order
    the rules were listed in the config file. Unknown names are logged and
    skipped; duplicates collapse automatically.
    """
    enabled_names = set()
    for name in CONFIG['RULES']:
        if name not in _RULE_REGISTRY:
            logger.warning(f'Unknown rule in CONFIG[RULES]: {name}')
            continue
        enabled_names.add(name)

    enabled = [_RULE_REGISTRY[name] for name in _RULE_REGISTRY if name in enabled_names]
    if not enabled:
        logger.warning('CONFIG[RULES] resolves to no active rules — all detection is disabled')
    return enabled


# Create detection engine instance
engine = DetectionEngine(
    config=_detection_config,
    geoip_db_path=os.path.join(CONFIG['SCRIPT_DIR'], 'GeoLite2-Country.mmdb'),
    ignored_ips=_initial_ignored,
    store=attack_store,
    rules=_build_enabled_rules(),  # from CONFIG['RULES'] (runtime-toggleable)
)

sniffing = False                   # Current sniffing state
sniff_thread = None                # Reference to sniffing thread
_stop_event = threading.Event()    # Event to signal sniffing stop

# GUI update queue (thread-safe)
_gui_queue = []
_gui_queue_lock = threading.Lock()

# Visualization window reference
_viz_window = None

# Settings dialog handle (reused so rapid double-clicks lift instead of
# stacking multiple modal windows)
_settings_dialog = None

# Whitelist manager handle (same reuse pattern: rapid double-clicks on the
# Whitelist button must lift the open window instead of stacking a second
# modal window on top of the first)
_whitelist_manager = None

# =============================================================================
# Engine Callbacks
# =============================================================================
def _on_attack_event(event: AttackEvent):
    """Callback when engine detects an attack."""
    _queue_gui_update('log_attack', {
        'timestamp': event.timestamp,
        'ip': event.ip,
        'attack_type': event.attack_type,
        'country': event.country,
        'port': event.port,
        'count': event.count,
        'summary': event.summary,
    })


def _on_auto_block(ip: str):
    """Callback when engine triggers auto-block."""
    _queue_gui_update('auto_block', ip)


# Wire up callbacks
engine.on_attack = _on_attack_event
engine.on_auto_block = _on_auto_block


# =============================================================================
# Utility Functions
# =============================================================================
def is_admin() -> bool:
    """Check if running with Administrator privileges."""
    try:
        return os.name == 'nt' and ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


# =============================================================================
# Exclusion List Functions (delegate to engine)
# =============================================================================
def load_excluded_ips() -> Set[str]:
    """
    Load excluded IPs from file and add to engine.
    Returns the current set of ignored IPs.
    """
    return engine.get_ignored_ips()


def save_excluded_ip(ip: str) -> None:
    """Append an IP address to the excluded_ips.txt file."""
    if not engine.validate_ip(ip):
        logger.warning(f'Attempted to save invalid IP: {ip}')
        return
    
    excluded_file = os.path.join(CONFIG['SCRIPT_DIR'], 'excluded_ips.txt')
    
    try:
        with open(excluded_file, 'a') as f:
            f.write(f'{ip}\n')
        engine.add_ignored_ip(ip)
        logger.info(f'Excluded IP added: {ip}')
    except IOError as e:
        logger.error(f'Failed to save excluded IP: {e}')


# =============================================================================
# Geolocation Function (delegate to engine)
# =============================================================================
def get_country(ip: str) -> str:
    """Get country name from IP address using engine's GeoIP database."""
    return engine.get_country(ip)


# =============================================================================
# IP Validation & Filtering (delegate to engine)
# =============================================================================
def is_ignored_ip(ip: str) -> bool:
    """Check if IP is in the exclusion list or matches a CIDR range."""
    return engine.is_ignored_ip(ip)


def validate_ip(ip_str: str) -> bool:
    """Validate IP address format."""
    return engine.validate_ip(ip_str)


def _queue_gui_update(action: str, data: Any) -> None:
    """Thread-safe GUI update queue."""
    with _gui_queue_lock:
        _gui_queue.append((action, data))


def _process_gui_queue():
    """Process pending GUI updates on the main thread."""
    while True:
        with _gui_queue_lock:
            if not _gui_queue:
                break
            action, data = _gui_queue.pop(0)
        
        try:
            if action == 'log_attack':
                _gui_log_attack(data)
            elif action == 'auto_block':
                _gui_auto_block(data)
            elif action == 'refresh_log':
                _gui_refresh_log()
        except Exception as e:
            logger.error(f'GUI update error: {e}')
    
    # Schedule next check
    if root.winfo_exists():
        root.after(100, _process_gui_queue)


def _gui_log_attack(data: Dict[str, Any]) -> None:
    """Update treeview with new attack entry (runs on main thread)."""
    ip = data['ip']
    
    # Check if IP already exists in treeview
    for item in tree.get_children():
        values = tree.item(item, 'values')
        if values and len(values) > 1 and values[1] == ip:
            # Update existing row count
            new_values = list(values)
            new_values[5] = str(data['count'])
            tree.item(item, values=new_values)
            return
    
    # Insert new row
    tree.insert('', 'end', values=(
        data['timestamp'],
        data['ip'],
        data['attack_type'],
        data['country'],
        str(data['port']),
        str(data['count']),
        data['summary'],
    ))


def _gui_auto_block(ip: str) -> None:
    """Auto-block an IP via Windows Firewall (runs on main thread)."""
    logger.info(f'Auto-blocking IP: {ip}')
    
    if not engine.validate_ip(ip):
        logger.error(f'Invalid IP for auto-block: {ip}')
        return
    
    # Add to engine's blocked list
    engine.add_blocked_ip(ip)
    
    # Block via Windows Firewall
    ip_parts = ip.split('.')
    ip_network = '.'.join(ip_parts[:3]) + '.0/24'
    
    try:
        # Block single IP (using subprocess for security)
        subprocess.run([
            'netsh', 'advfirewall', 'firewall', 'add', 'rule',
            f'name=Auto-Blocked IP - {ip}',
            'dir=in', 'action=block',
            f'remoteip={ip}'
        ], check=True, capture_output=True)
        
        # Block /24 subnet
        subprocess.run([
            'netsh', 'advfirewall', 'firewall', 'add', 'rule',
            f'name=Auto-Blocked Range - {ip_network}',
            'dir=in', 'action=block',
            f'remoteip={ip_network}'
        ], check=True, capture_output=True)
        
        logger.info(f'Successfully blocked IP: {ip} and subnet: {ip_network}')
        
        # Save to file
        _save_blocked_ip(ip)
        
        # Update status
        status_label.config(
            text=f'Auto-Blocked: {ip}',
            foreground='red',
        )
    except subprocess.CalledProcessError as e:
        logger.error(f'Failed to block IP {ip}: {e}')


# =============================================================================
# IP Blocking via Windows Firewall
# =============================================================================
def block_selected_attackers():
    """Block selected IPs using Windows Firewall."""
    selected_items = tree.selection()
    if not selected_items:
        return
    
    blocked_list = []
    
    for item in selected_items:
        values = tree.item(item, 'values')
        if not values or len(values) < 2:
            continue
        
        ip = values[1]
        
        # Validate IP
        if not engine.validate_ip(ip):
            logger.warning(f'Invalid IP skipped: {ip}')
            continue
        
        # Check if already blocked
        if engine.is_blocked_ip(ip):
            continue
        
        # Add to engine's blocked list
        engine.add_blocked_ip(ip)
        
        # Build CIDR /24 range from IP
        ip_parts = ip.split('.')
        ip_network = '.'.join(ip_parts[:3]) + '.0/24'
        
        try:
            # Block single IP via Windows Firewall
            subprocess.run([
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name=Blocked IP - {ip}',
                'dir=in', 'action=block',
                f'remoteip={ip}'
            ], check=True, capture_output=True)
            
            # Block entire /24 subnet
            subprocess.run([
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name=Blocked Range - {ip_network}',
                'dir=in', 'action=block',
                f'remoteip={ip_network}'
            ], check=True, capture_output=True)
            
            blocked_list.append(ip)
            logger.info(f'Blocked IP: {ip} and subnet: {ip_network}')
            
        except subprocess.CalledProcessError as e:
            logger.error(f'Failed to block IP {ip}: {e}')
    
    if blocked_list:
        _save_blocked_ips(blocked_list)
        _queue_gui_update('refresh_log', None)
        status_label.config(
            text=f'Blocked: {", ".join(blocked_list)}',
            foreground='red',
        )


def _save_blocked_ips(ips: List[str]) -> None:
    """Append blocked IPs to blocked_ips.txt."""
    blocked_file = os.path.join(CONFIG['SCRIPT_DIR'], 'blocked_ips.txt')
    
    existing_ips = set()
    if os.path.exists(blocked_file):
        try:
            with open(blocked_file, 'r') as f:
                existing_ips = {line.strip() for line in f if line.strip()}
        except IOError:
            pass
    
    new_ips = [ip for ip in ips if ip not in existing_ips]
    if not new_ips:
        return
    
    try:
        with open(blocked_file, 'a') as f:
            for ip in new_ips:
                f.write(f'{ip}\n')
        logger.info(f'Saved {len(new_ips)} blocked IPs to file')
    except IOError as e:
        logger.error(f'Failed to save blocked IPs: {e}')


def _save_blocked_ip(ip: str) -> None:
    """Save a single blocked IP to file."""
    _save_blocked_ips([ip])


# =============================================================================
# Clipboard Operations
# =============================================================================
def copy_selected_ips():
    """Copy selected IP addresses from the table to clipboard."""
    selected_items = tree.selection()
    if not selected_items:
        return
    
    selected_ips = []
    for item in selected_items:
        values = tree.item(item, 'values')
        if values and len(values) > 1:
            selected_ips.append(values[1])
    
    if selected_ips:
        pyperclip.copy('\n'.join(selected_ips))
        status_label.config(
            text='Copied IPs to Clipboard',
            foreground='green',
        )


# =============================================================================
# Exclude IPs from Detection
# =============================================================================
def exclude_selected_ips():
    """Add selected IPs to the exclusion list."""
    selected_items = tree.selection()
    if not selected_items:
        return
    
    excluded_list = []
    for item in selected_items:
        values = tree.item(item, 'values')
        if values and len(values) > 1:
            ip = values[1]
            if engine.validate_ip(ip):
                save_excluded_ip(ip)
                excluded_list.append(ip)
    
    if excluded_list:
        _queue_gui_update('refresh_log', None)
        status_label.config(
            text=f'Excluded IP(s) added: {", ".join(excluded_list)}',
            foreground='yellow',
        )


# =============================================================================
# Log Refreshing
# =============================================================================
def refresh_log():
    """Queue a log refresh on the main thread."""
    _queue_gui_update('refresh_log', None)


def _gui_refresh_log():
    """Refresh the attack log table (runs on main thread)."""
    # Clear existing entries
    for item in tree.get_children():
        tree.delete(item)
    
    # Get sorted attackers from engine (thread-safe)
    attackers_dict = engine.get_attackers()
    blocked_set = engine.get_blocked_ips()
    
    sorted_attackers = sorted(
        attackers_dict.items(),
        key=lambda x: int(x[1]['count']),
        reverse=True,
    )
    
    # Re-insert sorted entries, skipping excluded/blocked IPs
    for ip, data in sorted_attackers:
        if ip in blocked_set or engine.is_ignored_ip(ip):
            continue
        
        tree.insert('', 'end', values=(
            data['timestamp'],
            ip,
            data['attack_type'],
            data['country'],
            str(data['port']),
            str(data['count']),
            data['packet_summary'],
        ))


# =============================================================================
# DDoS Detection Logic (delegated to engine)
# =============================================================================
def detect_ddos(packet: Any) -> None:
    """
    Capture traffic and detect DDoS attacks.
    Delegates to DetectionEngine for all analysis.
    """
    engine.analyze_packet(packet)


# =============================================================================
# Sniffing Control
# =============================================================================
def _should_stop(packet: Any) -> bool:
    """Stop filter for scapy.sniff — returns True when stop is requested."""
    return _stop_event.is_set()


def _cleanup_loop():
    """Periodically clean up old rate limit entries."""
    if not sniffing:
        return
    engine.cleanup_old_entries()
    if root.winfo_exists():
        root.after(60000, _cleanup_loop)  # Run every 60 seconds


def start_sniffing():
    """Start packet sniffing in a background daemon thread."""
    global sniffing, sniff_thread
    
    if sniffing:
        return  # Already running
    
    _stop_event.clear()
    sniffing = True
    
    sniff_thread = threading.Thread(
        target=lambda: scapy.sniff(
            prn=detect_ddos,
            store=False,
            stop_filter=_should_stop,
        ),
        daemon=True,
    )
    sniff_thread.start()
    
    # Start periodic cleanup
    root.after(60000, _cleanup_loop)
    
    # Update button states
    start_button.config(state='disabled')
    stop_button.config(state='normal')
    
    status_label.config(
        text='Sniffing Started...',
        foreground='green',
    )
    
    logger.info('Sniffing started')


def stop_sniffing():
    """Stop the packet sniffing thread gracefully."""
    global sniffing
    
    if not sniffing:
        return
    
    _stop_event.set()
    sniffing = False
    
    # Update button states
    start_button.config(state='normal')
    stop_button.config(state='disabled')
    
    status_label.config(
        text='Sniffing Stopped.',
        foreground='orange',
    )
    
    logger.info('Sniffing stopped')


# =============================================================================
# Context Menu
# =============================================================================
def show_context_menu(event):
    """Display right-click context menu on the treeview."""
    if tree.selection():
        context_menu.post(event.x_root, event.y_root)


# =============================================================================
# Search Function
# =============================================================================
def search_log():
    """
    Filter the attack log by search query.
    Supports searching by Port number or Country name.
    """
    search_query = search_entry.get().lower().strip()
    search_type = search_type_combobox.get()
    
    # Clear existing entries
    for item in tree.get_children():
        tree.delete(item)
    
    # Get sorted attackers from engine (thread-safe)
    attackers_dict = engine.get_attackers()
    blocked_set = engine.get_blocked_ips()
    
    sorted_attackers = sorted(
        attackers_dict.items(),
        key=lambda x: int(x[1]['count']),
        reverse=True,
    )
    
    # Filter and re-insert matching entries
    for ip, data in sorted_attackers:
        if ip in blocked_set or engine.is_ignored_ip(ip):
            continue
        
        country_value = data['country'].lower()
        port_value = str(data['port'])
        
        if search_query:
            if search_type == 'Search by Port':
                if search_query not in port_value:
                    continue
            elif search_type == 'Search by Country':
                if search_query not in country_value:
                    continue
        
        tree.insert('', 'end', values=(
            data['timestamp'],
            ip,
            data['attack_type'],
            data['country'],
            port_value,
            str(data['count']),
            data['packet_summary'],
        ))


# =============================================================================
# PDF Report Export
# =============================================================================
def export_pdf_report():
    """Export attack report to PDF file."""
    if not HAS_REPORT_GENERATOR:
        messagebox.showwarning(
            'PDF Export Not Available',
            'reportlab is required for PDF export.\n'
            'Install with: pip install reportlab'
        )
        return
    
    from tkinter import filedialog
    
    # Ask user for save location
    timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    default_filename = f'antiddos_report_{timestamp}.pdf'
    
    filepath = filedialog.asksaveasfilename(
        title='Export Attack Report',
        defaultextension='.pdf',
        initialfile=default_filename,
        filetypes=[('PDF files', '*.pdf'), ('All files', '*.*')],
    )
    
    if not filepath:
        return
    
    try:
        # Get thread-safe copies from engine
        attackers_copy = engine.get_attackers()
        blocked_copy = engine.get_blocked_ips()
        ignored_copy = engine.get_ignored_ips()
        
        result = generate_attack_report(
            attackers=attackers_copy,
            blocked_ips=blocked_copy,
            ignored_ips=ignored_copy,
            filepath=filepath,
            store=attack_store,  # Include historical data from persistent store
            rule_stats=engine.get_rule_stats(),  # Per-rule matched vs logged split
        )
        
        logger.info(f'PDF report exported: {result}')
        status_label.config(
            text=f'Report exported: {os.path.basename(result)}',
            foreground='green',
        )
        messagebox.showinfo(
            'Export Complete',
            f'Report saved to:\n{result}'
        )
    except Exception as e:
        logger.error(f'Failed to export report: {e}')
        messagebox.showerror(
            'Export Error',
            f'Failed to generate report:\n{e}'
        )


# =============================================================================
# Whitelist Management
# =============================================================================
def open_whitelist_manager():
    """Open the whitelist management window."""
    global _whitelist_manager

    if not HAS_WHITELIST_MANAGER:
        messagebox.showwarning(
            'Whitelist Manager Not Available',
            'Could not load whitelist manager module.'
        )
        return

    # Reuse the open window (lift) instead of stacking a second modal window
    # on rapid double-clicks; a stale handle (closed window) is replaced.
    if _whitelist_manager is not None and _whitelist_manager.window is not None \
            and _whitelist_manager.window.winfo_exists():
        _whitelist_manager.window.lift()
        return

    excluded_file = os.path.join(CONFIG['SCRIPT_DIR'], 'excluded_ips.txt')
    
    def on_whitelist_update():
        """Callback when whitelist is updated."""
        logger.info('Whitelist updated')
    
    # Get current ignored IPs from engine
    current_ignored = engine.get_ignored_ips()
    
    _whitelist_manager = WhitelistManager(
        parent=root,
        excluded_ips_set=current_ignored,
        excluded_file_path=excluded_file,
        on_update_callback=on_whitelist_update,
    )
    _whitelist_manager.show()


# =============================================================================
# Settings Dialog
# =============================================================================
def open_settings_dialog():
    """Open the settings dialog — writes a validated config.json."""
    global _settings_dialog

    if not HAS_SETTINGS_DIALOG:
        messagebox.showwarning(
            'Settings Not Available',
            'Could not load the settings dialog module.'
        )
        return

    # Reuse the open dialog (lift) instead of stacking a second modal window
    if _settings_dialog is not None and _settings_dialog.window is not None \
            and _settings_dialog.window.winfo_exists():
        _settings_dialog.window.lift()
        return

    _settings_dialog = SettingsDialog(
        parent=root,
        config=CONFIG,
        defaults=_CONFIG_DEFAULTS,  # pristine defaults for Reset to Defaults
        config_path=os.path.join(CONFIG['SCRIPT_DIR'], 'config.json'),
        on_apply=_reload_config,   # apply changes live after saving
        active_profile=_PROFILE_NAME,
        rule_types=list(_RULE_REGISTRY.keys()),  # canonical rule order
        profile_names=discover_profiles(CONFIG['SCRIPT_DIR']),
    )
    _settings_dialog.show()


# =============================================================================
# Visualization
# =============================================================================
def open_visualization():
    """Open the real-time attack visualization window."""
    global _viz_window
    
    if not HAS_VISUALIZATION:
        messagebox.showwarning(
            'Visualization Not Available',
            'matplotlib is required for visualization.\n'
            'Install with: pip install matplotlib'
        )
        return
    
    def get_attack_data():
        # Get thread-safe copies from engine
        return (engine.get_attackers(), engine.get_blocked_ips(),
                engine.get_ignored_ips(), engine.get_rule_counts())
    
    _viz_window = VisualizationWindow(
        get_data_func=get_attack_data,
        lock=engine._lock,  # Use engine's lock for consistency
        refresh_interval=2000,
    )
    _viz_window.show()


# =============================================================================
# Rule Management (runtime toggle)
# =============================================================================
# Checkbox variables for the GUI rule panel; populated when the panel is
# built in the GUI Setup section below.
_rule_vars: Dict[str, tk.BooleanVar] = {}


def _update_rule_count_label() -> None:
    """Refresh the panel's enabled-rule counter.

    Guarded so it is safe even if called before the GUI panel exists
    (e.g. programmatic calls during module import).
    """
    label = globals().get('rules_count_label')
    if label is not None:
        label.config(text=f'{len(CONFIG["RULES"])}/{len(_RULE_REGISTRY)} rules active')


def _sync_engine_rules() -> None:
    """Rebuild the engine's active rules to match CONFIG['RULES'] (in order).

    The engine lock is held during the rebuild so a concurrently running
    sniffing thread can never observe a torn rule list.
    """
    with engine._lock:
        for name in list(engine.get_rule_types()):
            engine.remove_rule(name)
        for rule in _build_enabled_rules():
            engine.add_rule(rule)
    logger.info(f'Active detection rules: {engine.get_rule_types()}')


def _on_rule_toggle() -> None:
    """Sync CONFIG['RULES'] and the engine with the panel's checkbox state."""
    for name, var in _rule_vars.items():
        if var.get():
            if name not in CONFIG['RULES']:
                CONFIG['RULES'].append(name)
        elif name in CONFIG['RULES']:
            CONFIG['RULES'].remove(name)

    # Keep the persisted set in canonical priority order
    CONFIG['RULES'] = [n for n in _RULE_REGISTRY if n in CONFIG['RULES']]

    _sync_engine_rules()
    _update_rule_count_label()


def _reset_rules() -> None:
    """Re-enable every built-in rule."""
    for var in _rule_vars.values():
        var.set(True)
    CONFIG['RULES'] = list(_RULE_REGISTRY.keys())
    _sync_engine_rules()
    _update_rule_count_label()


def _reset_rule_counters() -> None:
    """Zero the engine's per-rule counters (clean observation window).

    The counters feed the PDF report's Detection Rule Activity section;
    resetting here means the next report covers only events from now on
    (e.g. after a config reload changed the active rule set).
    """
    engine.reset_rule_counts()
    logger.info('Per-rule event counters reset')
    status_label.config(
        text='Rule counters reset — next PDF report covers events from now',
        foreground='green',
    )


# =============================================================================
# Live Config Reload
# =============================================================================
def _resync_rule_panel() -> None:
    """Make the rule panel checkboxes reflect CONFIG['RULES'] after a reload."""
    enabled = set(CONFIG['RULES'])
    for name, var in _rule_vars.items():
        var.set(name in enabled)
    _update_rule_count_label()


def _reload_logging() -> None:
    """Recreate the rotating file handler with the current log settings.

    The console handler is left untouched. On failure (e.g. a locked log
    file), the previous handler stays active and the error is logged.
    """
    global _log_file_handler
    log_path = os.path.join(CONFIG['SCRIPT_DIR'], CONFIG['LOG_FILE'])
    try:
        new_handler = RotatingFileHandler(
            log_path,
            maxBytes=CONFIG['LOG_MAX_SIZE'],
            backupCount=CONFIG['LOG_BACKUP_COUNT'],
            encoding='utf-8',
        )
        new_handler.setLevel(logging.DEBUG)
        formatter = logging.Formatter(
            '%(asctime)s | %(levelname)-8s | %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S',
        )
        new_handler.setFormatter(formatter)
        if _log_file_handler is not None:
            logger.removeHandler(_log_file_handler)
            _log_file_handler.close()
        logger.addHandler(new_handler)
        _log_file_handler = new_handler
        logger.info(f'Log handler recreated: {log_path}')
    except Exception as e:
        logger.error(f'Failed to recreate log handler: {e}')


def _reload_config() -> None:
    """Re-read config files and apply changes to the running engine live.

    Applies without restart: rate-limit settings, auto-block threshold and
    toggle, the rule set (including the GUI panel), and file logging.
    DB_PATH / CONFIG_PROFILE / SCRIPT_DIR changes require a restart and are
    kept at their current values with a warning. Runtime rule toggles are
    reset to whatever the config files define (a reload applies the files
    as if starting fresh).
    """
    merged, warnings = resolve_config(
        _CONFIG_DEFAULTS, CONFIG['SCRIPT_DIR'], profile=_PROFILE_NAME
    )

    # Values that cannot be applied live keep their current setting
    for key in ('DB_PATH', 'CONFIG_PROFILE', 'SCRIPT_DIR'):
        if CONFIG.get(key) != merged.get(key):
            warnings.append(f'{key} changed — requires restart; keeping current value')
            merged[key] = CONFIG[key]

    CONFIG.update(merged)

    # Apply to the running engine (atomic field writes, safe under the GIL)
    engine.config.rate_limit_interval = CONFIG['RATE_LIMIT_INTERVAL']
    engine.config.rate_limit_burst = CONFIG['RATE_LIMIT_BURST']
    engine.config.auto_block_threshold = CONFIG['AUTO_BLOCK_THRESHOLD']
    engine.config.auto_block_enabled = CONFIG['AUTO_BLOCK_ENABLED']

    # Apply the rule set and resync the panel checkboxes
    _sync_engine_rules()
    _resync_rule_panel()

    # Recreate the file log handler with the reloaded settings
    _reload_logging()

    # Refresh GUI indicators
    config_label.config(
        text=f'Auto-Block: {"ON" if CONFIG["AUTO_BLOCK_ENABLED"] else "OFF"} '
             f'({CONFIG["AUTO_BLOCK_THRESHOLD"]} pkts)',
    )
    status_label.config(
        text='Config reloaded' + (f' — {len(warnings)} warning(s)' if warnings else ' — no warnings'),
        foreground='green',
    )

    for w in warnings:
        logger.warning(f'Config reload: {w}')
    logger.info('Config reloaded')


# =============================================================================
# Statistics Display
# =============================================================================
def update_statistics():
    """Update statistics display periodically."""
    stats = engine.get_statistics()
    
    stats_text = f'Attacks: {stats["total_attacks"]} | IPs: {stats["unique_ips"]} | Blocked: {stats["blocked_count"]}'
    stats_label.config(text=stats_text)
    
    # Schedule next update
    if root.winfo_exists():
        root.after(2000, update_statistics)


# =============================================================================
# GUI Setup
# =============================================================================
# Create main window with ttkbootstrap "superhero" theme
root = tb.Window(themename='superhero')
root.title('DDoS Attack Detector v2.1 — Enhanced')
root.geometry('1200x600')

# Button Frame
button_frame = tk.Frame(root)
button_frame.pack(pady=10, fill='x')

# Control Buttons
start_button = tb.Button(
    button_frame,
    text='▶ Start Detection',
    bootstyle='primary-outline',
    command=start_sniffing,
)
start_button.pack(side='left', padx=5)

stop_button = tb.Button(
    button_frame,
    text='⏹ Stop Detection',
    bootstyle='danger-outline',
    command=stop_sniffing,
    state='disabled',
)
stop_button.pack(side='left', padx=5)

block_button = tb.Button(
    button_frame,
    text='Block Selected IPs',
    bootstyle='danger-outline',
    command=block_selected_attackers,
)
block_button.pack(side='left', padx=5)

copy_button = tb.Button(
    button_frame,
    text='Copy IPs',
    bootstyle='info-outline',
    command=copy_selected_ips,
)
copy_button.pack(side='left', padx=5)

exclude_button = tb.Button(
    button_frame,
    text='Exclude IPs',
    bootstyle='warning-outline',
    command=exclude_selected_ips,
)
exclude_button.pack(side='left', padx=5)

refresh_button = tb.Button(
    button_frame,
    text='Refresh Log',
    bootstyle='secondary-outline',
    command=refresh_log,
)
refresh_button.pack(side='left', padx=5)

# Live Config Reload Button
reload_config_button = tb.Button(
    button_frame,
    text='⟳ Reload Config',
    bootstyle='secondary-outline',
    command=_reload_config,
)
reload_config_button.pack(side='left', padx=5)

# Settings Dialog Button (writes a validated config.json)
settings_button = tb.Button(
    button_frame,
    text='⚙ Settings',
    bootstyle='info-outline',
    command=open_settings_dialog,
)
settings_button.pack(side='left', padx=5)

# Whitelist Management Button
whitelist_button = tb.Button(
    button_frame,
    text='📋 Whitelist',
    bootstyle='warning-outline',
    command=open_whitelist_manager,
)
whitelist_button.pack(side='left', padx=5)

# PDF Export Button
if HAS_REPORT_GENERATOR:
    export_btn = tb.Button(
        button_frame,
        text='📄 Export PDF',
        bootstyle='info-outline',
        command=export_pdf_report,
    )
    export_btn.pack(side='left', padx=5)

# Visualization Button (only if matplotlib available)
if HAS_VISUALIZATION:
    charts_button = tb.Button(
        button_frame,
        text='📊 Show Charts',
        bootstyle='success-outline',
        command=open_visualization,
    )
    charts_button.pack(side='left', padx=5)

# Config display
config_label = tb.Label(
    button_frame,
    text=f'Auto-Block: {"ON" if CONFIG["AUTO_BLOCK_ENABLED"] else "OFF"} ({CONFIG["AUTO_BLOCK_THRESHOLD"]} pkts)',
    bootstyle='info',
    font=('Arial', 9),
)
config_label.pack(side='right', padx=10)

# Search Frame
search_frame = tk.Frame(root)
search_frame.pack(pady=5, fill='x')

search_label = tb.Label(
    search_frame,
    text='Search:',
    bootstyle='info',
)
search_label.pack(side='left', padx=5)

search_type_combobox = ttk.Combobox(
    search_frame,
    values=['Search by Port', 'Search by Country'],
    state='readonly',
)
search_type_combobox.current(0)
search_type_combobox.pack(side='left', padx=5)

search_entry = tk.Entry(search_frame)
search_entry.pack(side='left', padx=5, fill='x', expand=True)

search_button = tb.Button(
    search_frame,
    text='Search',
    command=search_log,
)
search_button.pack(side='left', padx=5)

# Rule Management Panel — list active rules and toggle them at runtime
rule_frame = tb.Labelframe(root, text='Detection Rules', bootstyle='info')
rule_frame.pack(pady=5, fill='x', padx=10)

rule_hint = tb.Label(
    rule_frame,
    text='Rules:',
    bootstyle='info',
    font=('Arial', 9),
)
rule_hint.pack(side='left', padx=5)

_active_rule_types = set(engine.get_rule_types())
for _rule in extended_rules():
    _rule_vars[_rule.attack_type] = tk.BooleanVar(value=_rule.attack_type in _active_rule_types)
    tb.Checkbutton(
        rule_frame,
        text=_rule.attack_type,
        variable=_rule_vars[_rule.attack_type],
        command=_on_rule_toggle,
        bootstyle='round-toggle',
    ).pack(side='left', padx=6)

reset_rules_button = tb.Button(
    rule_frame,
    text='↺ Reset Rules',
    bootstyle='secondary-outline',
    command=_reset_rules,
)
reset_rules_button.pack(side='left', padx=8)

reset_counters_button = tb.Button(
    rule_frame,
    text='Reset Counters',
    bootstyle='secondary-outline',
    command=_reset_rule_counters,
)
reset_counters_button.pack(side='left', padx=8)

rules_count_label = tb.Label(
    rule_frame,
    text=f'{len(CONFIG["RULES"])}/{len(_RULE_REGISTRY)} rules active',
    bootstyle='info',
    font=('Arial', 9),
)
rules_count_label.pack(side='right', padx=10)

# Treeview (Main Data Table)
columns = (
    'Timestamp',
    'IP',
    'Attack Type',
    'Country',
    'Port',
    'Attack Count',
    'Packet Summary',
)

tree_frame = tk.Frame(root)
tree_frame.pack(expand=True, fill='both', padx=10, pady=5)

tree = ttk.Treeview(
    tree_frame,
    columns=columns,
    show='headings',
    height=15,
)

# Configure columns
for col in columns:
    tree.heading(col, text=col)
    tree.column(col, width=160)

tree.pack(expand=True, fill='both', padx=5, pady=5)

# Scrollbar
scrollbar = ttk.Scrollbar(tree_frame, orient='vertical', command=tree.yview)
tree.configure(yscrollcommand=scrollbar.set)
scrollbar.pack(side='right', fill='y')

# Context Menu
context_menu = tk.Menu(root, tearoff=0)
context_menu.add_command(
    label='Block IP Range',
    command=block_selected_attackers,
)
context_menu.add_command(
    label='Copy IP',
    command=copy_selected_ips,
)
context_menu.add_command(
    label='Exclude IP',
    command=exclude_selected_ips,
)

# Bind right-click to show context menu
tree.bind('<Button-3>', show_context_menu)

# Status Bar Frame
status_frame = tk.Frame(root)
status_frame.pack(fill='x', side='bottom')

# Status Label
status_label = tb.Label(
    status_frame,
    text='Ready. Click "Start Detection" to begin.',
    font=('Arial', 10),
    bootstyle='inverse-dark',
)
status_label.pack(fill='x', side='bottom')

# Statistics Label
stats_frame = tk.Frame(root)
stats_frame.pack(fill='x', side='bottom')

stats_label = tb.Label(
    stats_frame,
    text='Attacks: 0 | IPs: 0 | Blocked: 0',
    font=('Arial', 9),
    bootstyle='info',
)
stats_label.pack(side='left', padx=10)

# Credit Label
credit_label = tb.Label(
    root,
    text='(c) OllyDbg x RaGEZONE 2025 — v2.1 Enhanced',
    font=('Arial', 9),
)
credit_label.pack(side='bottom', anchor='e', padx=5, pady=2)

# Version Label
version_label = tb.Label(
    root,
    text='v2.1',
    font=('Arial', 9),
)
version_label.pack(side='bottom', anchor='e', padx=5, pady=2)

# =============================================================================
# Initialization
# =============================================================================
# Load excluded IPs
ignored_ips = load_excluded_ips()

# Check admin privileges
if not is_admin():
    logger.warning('Not running as Administrator — IP blocking may fail')
    messagebox.showwarning(
        'Admin Required',
        'For IP blocking to work, run as Administrator.\n'
        'Right-click the exe → Run as administrator.'
    )
    block_button.config(state='disabled')

# Start GUI queue processor
root.after(100, _process_gui_queue)

# Start statistics updates
root.after(2000, update_statistics)

# =============================================================================
# Main Loop
# =============================================================================
if __name__ == '__main__':
    logger.info('Anti-DDoS System v2.1 started')
    root.mainloop()
    
    # Cleanup
    logger.info('Anti-DDoS System v2.1 shutting down')
    stop_sniffing()
    if _viz_window:
        _viz_window.destroy()
    engine.close()  # Closes GeoIP database and other resources
