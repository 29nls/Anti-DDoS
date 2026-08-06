#!/usr/bin/env python3
"""
Anti-DDoS System v1.2
Copyright (c) OllyDbg x RaGEZONE 2025

A Windows-based DDoS Attack Detection and Mitigation System.
Sniffs network traffic, detects DDoS attacks (SYN Flood, UDP Flood, ICMP Flood),
identifies attacker geolocation, and blocks IPs via Windows Firewall.
"""

import tkinter as tk
from tkinter import ttk, Menu, messagebox
import ttkbootstrap as tb
from scapy.all import *
import geoip2.database
from collections import defaultdict
import threading
import datetime
import ipaddress
import os
import pyperclip

# =============================================================================
# GeoIP Database Initialization
# =============================================================================
try:
    geoip_db = geoip2.database.Reader('GeoLite2-Country.mmdb')
except Exception as e:
    messagebox.showerror('Error', f'GeoIP database failed to load: {e}')
    exit()

# =============================================================================
# Global Data Structures
# =============================================================================
traffic_data = defaultdict(int)   # Tracks packet count per port
attackers = {}                     # Stores attack records per source IP
blocked_ips = set()                # Set of already blocked IP addresses
ignored_ips = set()                # Set of IP/CIDR to exclude from detection
sniffing = False                   # Current sniffing state
sniff_thread = None                # Reference to sniffing thread
_stop_event = threading.Event()    # Event to signal sniffing stop


# =============================================================================
# Exclusion List Functions
# =============================================================================
def load_excluded_ips():
    """
    Load excluded IPs and CIDR ranges from excluded_ips.txt.
    Lines starting with '#' are treated as comments.
    Returns a set of IP strings and CIDR ranges.
    """
    excluded_set = set()
    if os.path.exists('excluded_ips.txt'):
        with open('excluded_ips.txt', 'r') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    excluded_set.add(line)
    return excluded_set


def save_excluded_ip(ip):
    """
    Append an IP address to the excluded_ips.txt file.
    Also adds the IP to the runtime ignored_ips set.
    """
    global ignored_ips
    with open('excluded_ips.txt', 'a') as f:
        f.write(f'{ip}\n')
    ignored_ips.add(ip)


# =============================================================================
# Geolocation Function
# =============================================================================
def get_country(ip):
    """Get country name from IP address using GeoIP database."""
    try:
        response = geoip_db.country(ip)
        return response.country.name
    except Exception:
        return 'Unknown'


# =============================================================================
# IP Validation & Filtering
# =============================================================================
_data_lock = threading.Lock()


def is_ignored_ip(ip):
    """
    Check if IP is in the exclusion list or matches a CIDR range.
    Supports both single IPs and CIDR notation (e.g., 192.168.1.0/24).
    """
    with _data_lock:
        try:
            ip_obj = ipaddress.ip_address(ip)
            for ignored in ignored_ips:
                if '/' in ignored:
                    network = ipaddress.ip_network(ignored, strict=False)
                    if ip_obj in network:
                        return True
                elif ip == ignored:
                    return True
        except ValueError:
            pass
    return False


# =============================================================================
# Attack Logging
# =============================================================================
def log_attack(ip, attack_type, port, packet):
    """
    Log a detected attack. Records timestamp, geolocation, packet summary,
    and inserts the entry into the GUI treeview.
    Skips logging if the IP is already blocked or ignored.
    """
    if ip in blocked_ips or is_ignored_ip(ip):
        return

    timestamp = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    country = get_country(ip)

    # Build packet summary
    summary = packet.summary() if packet else ''

    # Store attack record
    if ip not in attackers:
        attackers[ip] = {
            'timestamp': timestamp,
            'attack_type': attack_type,
            'country': country,
            'port': port,
            'count': 0,
            'packet_summary': summary,
        }
    attackers[ip]['count'] += 1

    # Update GUI table
    if tree.get_children():
        row = tree.item(tree.get_children()[0])
        current_values = row.get('values', [''] * 7)
        if current_values[1] == ip:
            # Update existing row count
            current_values[5] = str(attackers[ip]['count'])
            tree.item(tree.get_children()[0], values=current_values)
            return

    # Insert new row
    tree.insert(
        '',
        'end',
        values=(
            timestamp,
            ip,
            attack_type,
            country,
            str(port),
            str(attackers[ip]['count']),
            summary,
        ),
    )


# =============================================================================
# IP Blocking via Windows Firewall
# =============================================================================
def block_selected_attackers():
    """
    Block selected IPs using Windows Firewall (netsh advfirewall).
    For each selected IP, creates both a single-IP block rule
    and a CIDR /24 range block rule.
    """
    selected_items = tree.selection()
    if not selected_items:
        return

    blocked_list = []
    for item in selected_items:
        ip = tree.item(item, 'values')[1]

        if ip in blocked_ips:
            continue

        blocked_ips.add(ip)

        # Build CIDR /24 range from IP
        ip_parts = ip.split('.')
        ip_network = '.'.join(ip_parts[:3]) + '.0/24'

        # Block single IP via Windows Firewall
        os.system(
            f'netsh advfirewall firewall add rule '
            f'name="Blocked IP - {ip}" dir=in action=block remoteip={ip}'
        )

        # Block entire /24 subnet
        os.system(
            f'netsh advfirewall firewall add rule '
            f'name="Blocked Range - {ip_network}" '
            f'dir=in action=block remoteip={ip_network}'
        )

        blocked_list.append(ip)

    if blocked_list:
        save_blocked_ips(blocked_list)
        refresh_log()
        status_label.config(
            text=f'Blocked: {", ".join(blocked_list)}',
            foreground='red',
        )


def save_blocked_ips(ips):
    """
    Append blocked IPs to blocked_ips.txt if not already present.
    """
    existing_ips = set()
    if os.path.exists('blocked_ips.txt'):
        with open('blocked_ips.txt', 'r') as f:
            existing_ips = {line.strip() for line in f if line.strip()}

    new_ips = [ip for ip in ips if ip not in existing_ips]
    if not new_ips:
        return

    with open('blocked_ips.txt', 'a') as f:
        for ip in new_ips:
            f.write(f'{ip}\n')

    status_label.config(
        text='Blocked IPs saved to blocked_ips.txt',
        foreground='red',
    )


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
        ip = tree.item(item, 'values')[1]
        selected_ips.append(ip)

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

    excluded_ips = []
    for item in selected_items:
        ip = tree.item(item, 'values')[1]
        save_excluded_ip(ip)
        excluded_ips.append(ip)

    refresh_log()
    status_label.config(
        text='Excluded IP(s) added',
        foreground='yellow',
    )


# =============================================================================
# Log Refreshing
# =============================================================================
def refresh_log():
    """
    Refresh the attack log table, removing entries for excluded IPs
    and sorting by attack count (descending).
    """
    # Clear existing entries
    for item in tree.get_children():
        tree.delete(item)

    # Sort attackers by count (descending)
    sorted_attackers = sorted(
        attackers.items(),
        key=lambda x: int(x[1]['count']),
        reverse=True,
    )

    # Re-insert sorted entries, skipping excluded/blocked IPs
    for ip, data in sorted_attackers:
        if ip in blocked_ips or is_ignored_ip(ip):
            continue

        tree.insert(
            '',
            'end',
            values=(
                data['timestamp'],
                ip,
                data['attack_type'],
                data['country'],
                str(data['port']),
                str(data['count']),
                data['packet_summary'],
            ),
        )


# =============================================================================
# DDoS Detection Logic
# =============================================================================
def detect_ddos(packet):
    """
    Capture traffic and detect DDoS attacks.
    
    Detection types:
    - SYN Flood: TCP packet with SYN flag set, ACK flag NOT set
    - UDP Flood: Any UDP packet
    - ICMP Flood: Any ICMP packet
    """
    if packet.haslayer(scapy.IP):
        src_ip = packet[scapy.IP].src

        # Skip ignored/blocked IPs
        if is_ignored_ip(src_ip) or src_ip in blocked_ips:
            return

        dst_port = 'N/A'

        # TCP SYN Flood Detection
        if packet.haslayer(scapy.TCP):
            dst_port = packet[scapy.TCP].dport
            flags = packet[scapy.TCP].flags
            # SYN flag (0x02) set, but ACK flag (0x10) not set
            if flags & 0x02 and not (flags & 0x10):
                log_attack(src_ip, 'SYN Flood', dst_port, packet)

        # UDP Flood Detection
        elif packet.haslayer(scapy.UDP):
            dst_port = packet[scapy.UDP].dport
            log_attack(src_ip, 'UDP Flood', dst_port, packet)

        # ICMP Flood Detection
        elif packet.haslayer(scapy.ICMP):
            log_attack(src_ip, 'ICMP Flood', dst_port, packet)


# =============================================================================
# Sniffing Control
# =============================================================================
def _should_stop(packet):
    """Stop filter for scapy.sniff — returns True when stop is requested."""
    return _stop_event.is_set()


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

    # Update button states
    start_button.config(state='disabled')
    stop_button.config(state='normal')

    status_label.config(
        text='Sniffing Started...',
        foreground='green',
    )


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

    # Sort attackers by count (descending)
    sorted_attackers = sorted(
        attackers.items(),
        key=lambda x: int(x[1]['count']),
        reverse=True,
    )

    # Filter and re-insert matching entries
    for ip, data in sorted_attackers:
        if ip in blocked_ips or is_ignored_ip(ip):
            continue

        ip_value = str(ip)
        country_value = data['country'].lower()
        port_value = str(data['port'])

        if search_query:
            if search_type == 'Search by Port':
                if search_query not in port_value:
                    continue
            elif search_type == 'Search by Country':
                if search_query not in country_value:
                    continue

        tree.insert(
            '',
            'end',
            values=(
                data['timestamp'],
                ip,
                data['attack_type'],
                data['country'],
                port_value,
                str(data['count']),
                data['packet_summary'],
            ),
        )


# =============================================================================
# GUI Setup
# =============================================================================
# Create main window with ttkbootstrap "superhero" theme
root = tb.Window(themename='superhero')
root.title('DDoS Attack Detector')
root.geometry('1200x500')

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
    text='',
    font=('Arial', 10),
    bootstyle='inverse-dark',
)
status_label.pack(fill='x', side='bottom')

# Credit Label
credit_label = tb.Label(
    root,
    text='(c) OllyDbg x RaGEZONE 2025',
    font=('Arial', 9),
)
credit_label.pack(side='bottom', anchor='e', padx=5, pady=2)

# Version Label
version_label = tb.Label(
    root,
    text='v1.2',
    font=('Arial', 9),
)
version_label.pack(side='bottom', anchor='e', padx=5, pady=2)

# =============================================================================
# Main Loop
# =============================================================================
if __name__ == '__main__':
    root.mainloop()
