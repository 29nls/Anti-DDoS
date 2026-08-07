#!/usr/bin/env python3
"""
Anti-DDoS Whitelist Management Module
UI for managing excluded/whitelisted IPs directly from the application.

Features:
- View all current excluded IPs/CIDRs
- Add new IP or CIDR range
- Remove selected IPs
- Import from file
- Export to file
- Bulk add (one per line)
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import ipaddress
import os
import re


class WhitelistManager:
    """Whitelist management dialog window."""
    
    def __init__(self, parent, excluded_ips_set, excluded_file_path, on_update_callback=None):
        """
        Initialize whitelist manager.
        
        Args:
            parent: Parent tkinter window
            excluded_ips_set: Current set of excluded IPs (will be modified in-place)
            excluded_file_path: Full path to excluded_ips.txt
            on_update_callback: Function to call when whitelist is updated
        """
        self.parent = parent
        self.excluded_ips = excluded_ips_set
        self.excluded_file = excluded_file_path
        self.on_update = on_update_callback
        self.window = None
    
    def show(self):
        """Show the whitelist management window."""
        if self.window and self.window.winfo_exists():
            self.window.lift()
            return
        
        self._create_window()
    
    def _create_window(self):
        """Create the management window."""
        self.window = tk.Toplevel(self.parent)
        self.window.title('Manage Whitelist — Excluded IPs')
        self.window.geometry('650x550')
        self.window.transient(self.parent)
        self.window.grab_set()
        # Route the window-manager close (X button) through _on_close so the
        # grab is released and the window reference is nulled - keeps the
        # app-level handle (_whitelist_manager) from holding a dead widget.
        self.window.protocol('WM_DELETE_WINDOW', self._on_close)
        
        # Main frame
        main_frame = tk.Frame(self.window, padx=16, pady=16)
        main_frame.pack(fill='both', expand=True)
        
        # Header
        header_frame = tk.Frame(main_frame)
        header_frame.pack(fill='x', pady=(0, 12))
        
        tk.Label(
            header_frame,
            text='📋 Whitelist Management',
            font=('Arial', 14, 'bold'),
        ).pack(side='left')
        
        tk.Label(
            header_frame,
            text=f'({len(self.excluded_ips)} IPs/CIDRs)',
            font=('Arial', 10),
            fg='gray',
        ).pack(side='left', padx=(8, 0))
        
        # Listbox with scrollbar
        list_frame = tk.Frame(main_frame)
        list_frame.pack(fill='both', expand=True, pady=(0, 12))
        
        self.listbox = tk.Listbox(
            list_frame,
            selectmode='extended',
            font=('Consolas', 10),
            height=15,
        )
        scrollbar = ttk.Scrollbar(list_frame, orient='vertical', command=self.listbox.yview)
        self.listbox.configure(yscrollcommand=scrollbar.set)
        
        self.listbox.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')
        
        # Populate listbox
        self._refresh_list()
        
        # Add IP frame
        add_frame = tk.Frame(main_frame)
        add_frame.pack(fill='x', pady=(0, 8))
        
        tk.Label(add_frame, text='Add IP/CIDR:', font=('Arial', 10)).pack(side='left')
        
        self.add_entry = tk.Entry(add_frame, font=('Consolas', 10), width=25)
        self.add_entry.pack(side='left', padx=(8, 4))
        self.add_entry.bind('<Return>', lambda e: self._add_ip())
        
        tk.Label(add_frame, text='(e.g., 192.168.1.0/24)', font=('Arial', 9), fg='gray').pack(side='left', padx=(4, 8))
        
        add_btn = tk.Button(
            add_frame,
            text='➕ Add',
            command=self._add_ip,
            bg='#3fb950',
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=12,
        )
        add_btn.pack(side='left', padx=4)
        
        # Bulk add button
        bulk_btn = tk.Button(
            add_frame,
            text='📝 Bulk Add',
            command=self._bulk_add_dialog,
            font=('Arial', 10),
            padx=8,
        )
        bulk_btn.pack(side='left', padx=4)
        
        # Action buttons frame
        action_frame = tk.Frame(main_frame)
        action_frame.pack(fill='x', pady=(8, 0))
        
        # Left side - Remove buttons
        left_frame = tk.Frame(action_frame)
        left_frame.pack(side='left')
        
        remove_btn = tk.Button(
            left_frame,
            text='🗑️ Remove Selected',
            command=self._remove_selected,
            bg='#f85149',
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=12,
        )
        remove_btn.pack(side='left', padx=(0, 4))
        
        clear_btn = tk.Button(
            left_frame,
            text='Clear All',
            command=self._clear_all,
            font=('Arial', 10),
            padx=8,
        )
        clear_btn.pack(side='left', padx=4)
        
        # Right side - File operations
        right_frame = tk.Frame(action_frame)
        right_frame.pack(side='right')
        
        import_btn = tk.Button(
            right_frame,
            text='📥 Import from File',
            command=self._import_from_file,
            font=('Arial', 10),
            padx=8,
        )
        import_btn.pack(side='left', padx=4)
        
        export_btn = tk.Button(
            right_frame,
            text='📤 Export to File',
            command=self._export_to_file,
            font=('Arial', 10),
            padx=8,
        )
        export_btn.pack(side='left', padx=4)
        
        # Bottom buttons
        bottom_frame = tk.Frame(main_frame)
        bottom_frame.pack(fill='x', pady=(12, 0))
        
        # Info label
        self.info_label = tk.Label(
            bottom_frame,
            text='Lines starting with # are comments. Supports IPv4 and CIDR notation.',
            font=('Arial', 9),
            fg='gray',
        )
        self.info_label.pack(side='left')
        
        # Close button
        close_btn = tk.Button(
            bottom_frame,
            text='✅ Done',
            command=self._on_close,
            font=('Arial', 11, 'bold'),
            padx=20,
            pady=4,
        )
        close_btn.pack(side='right')
    
    def _refresh_list(self):
        """Refresh the listbox with current excluded IPs."""
        self.listbox.delete(0, tk.END)
        for ip in sorted(self.excluded_ips):
            self.listbox.insert(tk.END, ip)
    
    def _validate_ip_input(self, ip_str):
        """Validate IP or CIDR input."""
        ip_str = ip_str.strip()
        if not ip_str:
            return None, 'Empty input'
        
        # Check for CIDR
        if '/' in ip_str:
            try:
                network = ipaddress.ip_network(ip_str, strict=False)
                return str(network), None
            except ValueError:
                return None, f'Invalid CIDR: {ip_str}'
        
        # Check for single IP
        try:
            addr = ipaddress.ip_address(ip_str)
            return str(addr), None
        except ValueError:
            return None, f'Invalid IP: {ip_str}'
    
    def _add_ip(self):
        """Add IP/CIDR from entry field."""
        ip_str = self.add_entry.get().strip()
        if not ip_str:
            return
        
        validated, error = self._validate_ip_input(ip_str)
        if error:
            messagebox.showwarning('Invalid Input', error, parent=self.window)
            return
        
        if validated in self.excluded_ips:
            messagebox.showinfo('Already Exists', f'{validated} is already in the whitelist.', parent=self.window)
            return
        
        self.excluded_ips.add(validated)
        self._save_to_file()
        self._refresh_list()
        self.add_entry.delete(0, tk.END)
        self.info_label.config(text=f'Added: {validated}', fg='#3fb950')
        
        if self.on_update:
            self.on_update()
    
    def _bulk_add_dialog(self):
        """Open dialog for bulk adding IPs."""
        dialog = tk.Toplevel(self.window)
        dialog.title('Bulk Add IPs')
        dialog.geometry('450x350')
        dialog.transient(self.window)
        dialog.grab_set()
        
        tk.Label(
            dialog,
            text='Enter IPs/CIDRs (one per line):',
            font=('Arial', 10, 'bold'),
            anchor='w',
        ).pack(fill='x', padx=16, pady=(12, 4))
        
        text_frame = tk.Frame(dialog)
        text_frame.pack(fill='both', expand=True, padx=16, pady=(0, 8))
        
        text_widget = tk.Text(
            text_frame,
            font=('Consolas', 10),
            height=12,
        )
        scrollbar = ttk.Scrollbar(text_frame, orient='vertical', command=text_widget.yview)
        text_widget.configure(yscrollcommand=scrollbar.set)
        
        text_widget.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')
        
        # Status label
        status_label = tk.Label(dialog, text='', font=('Arial', 9))
        status_label.pack(fill='x', padx=16)
        
        def do_bulk_add():
            content = text_widget.get('1.0', tk.END)
            lines = content.strip().split('\n')
            
            added = 0
            skipped = 0
            errors = []
            
            for line in lines:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                
                validated, error = self._validate_ip_input(line)
                if error:
                    errors.append(f'{line}: {error}')
                    skipped += 1
                    continue
                
                if validated in self.excluded_ips:
                    skipped += 1
                    continue
                
                self.excluded_ips.add(validated)
                added += 1
            
            self._save_to_file()
            self._refresh_list()
            
            msg = f'Added: {added} | Skipped: {skipped}'
            if errors:
                msg += f' | Errors: {len(errors)}'
            
            status_label.config(text=msg)
            
            if errors:
                messagebox.showwarning(
                    'Import Errors',
                    f'{len(errors)} lines had errors:\n\n' + '\n'.join(errors[:10]),
                    parent=dialog,
                )
            
            if self.on_update:
                self.on_update()
        
        btn_frame = tk.Frame(dialog)
        btn_frame.pack(fill='x', padx=16, pady=(0, 12))
        
        tk.Button(
            btn_frame,
            text='➕ Add All',
            command=do_bulk_add,
            bg='#3fb950',
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=16,
        ).pack(side='left')
        
        tk.Button(
            btn_frame,
            text='Cancel',
            command=dialog.destroy,
            font=('Arial', 10),
            padx=12,
        ).pack(side='right')
    
    def _remove_selected(self):
        """Remove selected IPs from whitelist."""
        selected = self.listbox.curselection()
        if not selected:
            messagebox.showinfo('No Selection', 'Please select IPs to remove.', parent=self.window)
            return
        
        removed = []
        for idx in reversed(selected):
            ip = self.listbox.get(idx)
            self.excluded_ips.discard(ip)
            removed.append(ip)
        
        self._save_to_file()
        self._refresh_list()
        self.info_label.config(text=f'Removed: {", ".join(removed[:5])}{"..." if len(removed) > 5 else ""}', fg='#f85149')
        
        if self.on_update:
            self.on_update()
    
    def _clear_all(self):
        """Clear all excluded IPs."""
        if not self.excluded_ips:
            return
        
        if messagebox.askyesno(
            'Confirm Clear',
            f'Remove ALL {len(self.excluded_ips)} IPs from whitelist?',
            parent=self.window,
        ):
            self.excluded_ips.clear()
            self._save_to_file()
            self._refresh_list()
            self.info_label.config(text='All IPs removed.', fg='#f85149')
            
            if self.on_update:
                self.on_update()
    
    def _import_from_file(self):
        """Import IPs from a text file."""
        filepath = filedialog.askopenfilename(
            title='Import IPs from File',
            filetypes=[
                ('Text files', '*.txt'),
                ('CSV files', '*.csv'),
                ('All files', '*.*'),
            ],
            parent=self.window,
        )
        
        if not filepath:
            return
        
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            
            added = 0
            skipped = 0
            errors = []
            
            for line in lines:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                
                # Handle CSV format (IP,comment)
                if ',' in line:
                    line = line.split(',')[0].strip()
                
                validated, error = self._validate_ip_input(line)
                if error:
                    errors.append(f'{line}: {error}')
                    skipped += 1
                    continue
                
                if validated in self.excluded_ips:
                    skipped += 1
                    continue
                
                self.excluded_ips.add(validated)
                added += 1
            
            self._save_to_file()
            self._refresh_list()
            
            msg = f'Imported from {os.path.basename(filepath)}: Added {added}, Skipped {skipped}'
            self.info_label.config(text=msg, fg='#3fb950')
            
            if errors:
                messagebox.showwarning(
                    'Import Warnings',
                    f'{len(errors)} lines had errors:\n\n' + '\n'.join(errors[:10]),
                    parent=self.window,
                )
            else:
                messagebox.showinfo(
                    'Import Complete',
                    f'Added {added} IPs/CIDRs.\nSkipped {skipped} (duplicates or invalid).',
                    parent=self.window,
                )
            
            if self.on_update:
                self.on_update()
        
        except Exception as e:
            messagebox.showerror('Import Error', f'Failed to read file:\n{e}', parent=self.window)
    
    def _export_to_file(self):
        """Export whitelist to a text file."""
        if not self.excluded_ips:
            messagebox.showinfo('Empty Whitelist', 'No IPs to export.', parent=self.window)
            return
        
        filepath = filedialog.asksaveasfilename(
            title='Export Whitelist',
            defaultextension='.txt',
            initialfile='excluded_ips_export.txt',
            filetypes=[
                ('Text files', '*.txt'),
                ('All files', '*.*'),
            ],
            parent=self.window,
        )
        
        if not filepath:
            return
        
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write('# Anti-DDoS Whitelist Export\n')
                f.write(f'# Exported: {__import__("datetime").datetime.now().strftime("%Y-%m-%d %H:%M:%S")}\n')
                f.write(f'# Total entries: {len(self.excluded_ips)}\n')
                f.write('#\n')
                
                for ip in sorted(self.excluded_ips):
                    f.write(f'{ip}\n')
            
            messagebox.showinfo(
                'Export Complete',
                f'Exported {len(self.excluded_ips)} IPs to:\n{filepath}',
                parent=self.window,
            )
        
        except Exception as e:
            messagebox.showerror('Export Error', f'Failed to write file:\n{e}', parent=self.window)
    
    def _save_to_file(self):
        """Save current whitelist to the excluded_ips.txt file."""
        try:
            with open(self.excluded_file, 'w', encoding='utf-8') as f:
                f.write('# Anti-DDoS Whitelist\n')
                f.write('# IPs and CIDR ranges listed here will be ignored by the detector\n')
                f.write('#\n')
                
                for ip in sorted(self.excluded_ips):
                    f.write(f'{ip}\n')
        except Exception as e:
            messagebox.showerror('Save Error', f'Failed to save whitelist:\n{e}', parent=self.window)
    
    def _on_close(self):
        """Handle window close."""
        if self.window:
            self.window.grab_release()
            self.window.destroy()
            self.window = None
