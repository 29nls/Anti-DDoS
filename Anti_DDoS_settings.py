#!/usr/bin/env python3
"""
Settings Dialog for Anti-DDoS System v2.1

A two-tab GUI form that lets non-technical users edit EVERY configurable
value and writes them to a validated config.json — no hand-editing files.

- Tab 1 (Detection): the classic detection settings — thresholds,
  intervals, log paths, database path — plus one-click presets and live
  per-field validation.
- Tab 2 (Rules & Profile): the active detection rule set (one checkbox
  per rule, same registry the main GUI panel uses) and the
  per-environment CONFIG_PROFILE selection.

The dialog itself is deliberately thin: all string-to-value conversion,
schema validation, and file I/O lives in config_loader
(parse_and_validate / update_config_file) so it stays GUI-free and
unit-testable. This module only depends on tkinter + the standard library.

Usage:
    from Anti_DDoS_settings import SettingsDialog

    SettingsDialog(
        parent=root,
        config=CONFIG,                 # current effective config (for defaults)
        defaults=_CONFIG_DEFAULTS,     # pristine defaults (Reset to Defaults)
        config_path=os.path.join(CONFIG['SCRIPT_DIR'], 'config.json'),
        on_apply=my_reload_callback,   # optional: applied live after save
        active_profile=_PROFILE_NAME,  # optional: shown as an override warning
        rule_types=list(_RULE_REGISTRY.keys()),  # canonical rule order
        profile_names=discover_profiles(CONFIG['SCRIPT_DIR']),
    ).show()
"""

import os
import tkinter as tk
from tkinter import ttk, messagebox
from typing import Any, Callable, Dict, List, Optional

from config_loader import discover_profiles, parse_and_validate, update_config_file

#: Editable keys shown on the dialog's first (Detection) tab.
EDITABLE_KEYS: tuple = (
    'RATE_LIMIT_INTERVAL',
    'RATE_LIMIT_BURST',
    'AUTO_BLOCK_THRESHOLD',
    'AUTO_BLOCK_ENABLED',
    'LOG_FILE',
    'LOG_MAX_SIZE',
    'LOG_BACKUP_COUNT',
    'DB_PATH',
)

#: Keys edited on the second (Rules & Profile) tab. RULES is written as a
#: list of enabled rule names (canonical order); CONFIG_PROFILE as a plain
#: string (empty = no profile). Both are validated by parse_and_validate.
RULES_KEY = 'RULES'
PROFILE_KEY = 'CONFIG_PROFILE'

#: Profile names suggested in the combobox even before any profile file
#: exists — the three documented presets (they ship as
#: config.home/server/forensic.example.* templates). The field stays
#: editable, so any valid name can still be typed.
_KNOWN_PROFILES: tuple = ('home', 'server', 'forensic')

#: Bytes per display unit for the log-size field (shown in MB)
_MB = 1024 * 1024

#: One-click tuning presets, mirroring the README's Tuning section.
#: These are partial overrides: keys not listed keep their current form
#: value (same semantics as config files). LOG_MAX_SIZE is stored in bytes.
PRESETS: Dict[str, Dict[str, Any]] = {
    'Home / Office (permissive)': {
        'RATE_LIMIT_INTERVAL': 5.0,
        'RATE_LIMIT_BURST': 2,
        'AUTO_BLOCK_THRESHOLD': 500,
        'AUTO_BLOCK_ENABLED': False,
        'LOG_MAX_SIZE': 2 * _MB,
        'LOG_BACKUP_COUNT': 2,
    },
    'Server (aggressive)': {
        'RATE_LIMIT_INTERVAL': 0.25,
        'RATE_LIMIT_BURST': 5,
        'AUTO_BLOCK_THRESHOLD': 50,
        'AUTO_BLOCK_ENABLED': True,
        'LOG_MAX_SIZE': 10 * _MB,
        'LOG_BACKUP_COUNT': 5,
    },
    'Forensic (max logging)': {
        'RATE_LIMIT_INTERVAL': 0.1,
        'RATE_LIMIT_BURST': 50,
        'AUTO_BLOCK_THRESHOLD': 200,
        'AUTO_BLOCK_ENABLED': True,
        'LOG_MAX_SIZE': 50 * _MB,
        'LOG_BACKUP_COUNT': 10,
    },
}

#: User-facing labels (units baked in so non-technical users understand them)
_FIELD_LABELS: Dict[str, str] = {
    'RATE_LIMIT_INTERVAL': 'Rate limit interval (seconds)',
    'RATE_LIMIT_BURST': 'Rate limit burst (packets per window)',
    'AUTO_BLOCK_THRESHOLD': 'Auto-block threshold (packets)',
    'AUTO_BLOCK_ENABLED': 'Auto-block enabled',
    'LOG_FILE': 'Log file name',
    'LOG_MAX_SIZE': 'Log max size (MB)',
    'LOG_BACKUP_COUNT': 'Log backup count',
    'DB_PATH': 'Attack history DB file',
}


class SettingsDialog:
    """Modal settings dialog that writes a validated config.json."""

    def __init__(
        self,
        parent: tk.Tk,
        config: Dict[str, Any],
        config_path: str,
        on_apply: Optional[Callable[[], None]] = None,
        active_profile: Optional[str] = None,
        defaults: Optional[Dict[str, Any]] = None,
        rule_types: Optional[List[str]] = None,
        profile_names: Optional[List[str]] = None,
    ):
        """
        Args:
            parent: Owning window (used for modal behavior).
            config: Current effective configuration (dialog defaults).
            config_path: Where to write config.json.
            on_apply: Optional callback invoked after a successful save
                (e.g. the app's live reload), so changes take effect
                without a restart.
            active_profile: If a per-environment profile is active, its
                name is shown so users know it can override config.json.
            defaults: Pristine application defaults (pre-config-file). Used
                by the 'Reset to Defaults' button. Falls back to `config`
                when omitted, so standalone usage still works.
            rule_types: All selectable rule types in canonical (priority)
                order, as shown by the main GUI's Detection Rules panel.
                When omitted, falls back to ``config['RULES']`` so
                standalone usage still works.
            profile_names: Known profile names suggested in the profile
                combobox (the field stays editable). Merged with any
                profiles discovered next to ``config_path``.
        """
        self.parent = parent
        self.config = config
        self.defaults = defaults if defaults is not None else config
        self.config_path = config_path
        self.on_apply = on_apply
        self.active_profile = active_profile
        #: All selectable rule types in canonical order.
        self.rule_types: List[str] = (
            list(rule_types) if rule_types is not None
            else [str(r) for r in (self.config.get('RULES') or [])]
        )
        #: Profile suggestions: the documented presets + caller-provided +
        #: discovered beside config.json (deduped, sorted).
        search_dir = os.path.dirname(os.path.abspath(self.config_path))
        self.profile_names: List[str] = sorted(
            set((profile_names or []) + list(_KNOWN_PROFILES)
                + discover_profiles(search_dir))
        )
        self.vars: Dict[str, Any] = {}
        self.status_labels: Dict[str, tk.Label] = {}
        self.rule_vars: Dict[str, tk.BooleanVar] = {}
        self.rules_status_label: Optional[ttk.Label] = None
        self.profile_var: Optional[tk.StringVar] = None
        self.profile_status_label: Optional[tk.Label] = None
        self.window: Optional[tk.Toplevel] = None

    # -- public -------------------------------------------------------------

    def show(self) -> None:
        """Create and display the (modal) dialog window."""
        if self.window and self.window.winfo_exists():
            self.window.lift()
            return
        self.window = tk.Toplevel(self.parent)
        self.window.title('Settings — Anti-DDoS v2.1')
        self.window.transient(self.parent)
        self.window.resizable(False, False)
        self._build_form()
        self.window.grab_set()
        self._center_window()

    # -- internals ----------------------------------------------------------

    def _default_value(self, key: str) -> str:
        """String shown in the form for a key (LOG_MAX_SIZE shown in MB)."""
        value = self.config.get(key)
        if key == 'LOG_MAX_SIZE':
            try:
                return str(int(value) // _MB) if value is not None else str(int(5 * _MB) // _MB)
            except (TypeError, ValueError):
                return str(int(5 * _MB) // _MB)
        if isinstance(value, bool):
            return 'true' if value else 'false'
        return str(value) if value is not None else ''

    def _apply_preset(self, name: str) -> None:
        """Fill the form fields from a named preset (partial override).

        Only the keys present in the preset are touched; every other field
        keeps its current value, mirroring how partial config files work.
        """
        preset = PRESETS.get(name)
        if not preset:
            return
        for key, value in preset.items():
            self._set_var(key, value)

    def _set_var(self, key: str, value: Any) -> None:
        """Set one form variable, converting the value to the field's display
        format (LOG_MAX_SIZE is shown in MB; booleans go to BooleanVar).

        A None value (a key missing from the defaults dict) leaves the field
        untouched rather than writing a misleading 'None'/'False' display.
        """
        var = self.vars.get(key)
        if var is None or value is None:
            return
        if key == 'AUTO_BLOCK_ENABLED':
            var.set(bool(value))
        elif key == 'LOG_MAX_SIZE':
            try:
                var.set(str(int(value) // _MB))
            except (TypeError, ValueError):
                var.set(str(value))
        else:
            var.set(str(value))

    def _reset_to_defaults(self) -> None:
        """Fill every form field on BOTH tabs from the pristine defaults.

        Unlike a preset (partial override), this touches ALL editable keys —
        the Detection tab fields, the rule checkboxes, and the profile
        field — fully restoring the built-in configuration.
        """
        for key in EDITABLE_KEYS:
            self._set_var(key, self.defaults.get(key))

        default_rules = self.defaults.get(RULES_KEY)
        enabled = set(default_rules if isinstance(default_rules, list) else self.rule_types)
        for name, var in self.rule_vars.items():
            var.set(name in enabled)
        self._update_rule_status()

        profile = self.defaults.get(PROFILE_KEY, '')
        if self.profile_var is not None:
            self.profile_var.set(str(profile or ''))
        self._update_profile_status()

    def _validate_field(self, key: str) -> bool:
        """Validate one form field against the schema.

        Reuses the exact same conversion + validation path as a save
        (parse_and_validate over the collected raw value), so the live
        indicator can never disagree with what _on_save would accept.

        Returns:
            True if the current field value is valid, False otherwise.
        """
        raw = self._collect_raw().get(key)
        _, errors = parse_and_validate({key: raw})
        return key not in errors

    def _update_status(self, key: str) -> None:
        """Refresh the green/red indicator for one field."""
        label = self.status_labels.get(key)
        if label is None:
            return
        valid = self._validate_field(key)
        label.config(
            text='✓' if valid else '✗',
            foreground='#3fb950' if valid else '#f85149',
        )

    def _build_form(self) -> None:
        assert self.window is not None
        main = tk.Frame(self.window, padx=18, pady=14)
        main.pack(fill='both', expand=True)

        heading = ttk.Label(main, text='Settings', font=('Segoe UI', 12, 'bold'))
        heading.pack(anchor='w', pady=(0, 10))

        # Two tabs: Detection settings, then the rule set + profile
        notebook = ttk.Notebook(main)
        notebook.pack(fill='both', expand=True)
        self._build_general_tab(notebook)
        self._build_rules_tab(notebook)

        # Footer notes
        hints = []
        if self.active_profile:
            hints.append(
                f"Profile '{self.active_profile}' is active — it overrides "
                'config.json for any matching keys.'
            )
        if os.path.exists(os.path.join(os.path.dirname(self.config_path), 'config.yaml')):
            hints.append('config.yaml takes precedence over config.json when PyYAML is installed.')
        if hints:
            note = ttk.Label(main, text='\n'.join(hints), foreground='#d97706', wraplength=440, justify='left')
            note.pack(anchor='w', pady=(10, 4))

        # Buttons
        buttons = tk.Frame(main)
        buttons.pack(fill='x', pady=(14, 0))
        ttk.Button(buttons, text='💾 Save & Apply',
                   command=lambda: self._on_save(apply_now=True)).pack(side='right', padx=(6, 0))
        ttk.Button(buttons, text='💾 Save', command=lambda: self._on_save(apply_now=False)).pack(side='right', padx=(6, 0))
        ttk.Button(buttons, text='↺ Reset to Defaults', command=self._reset_to_defaults).pack(side='left')
        ttk.Button(buttons, text='Cancel', command=self._on_cancel).pack(side='right')

    def _build_general_tab(self, notebook: ttk.Notebook) -> None:
        """Build the first tab: detection thresholds, intervals, logging."""
        tab = ttk.Frame(notebook, padding=12)
        notebook.add(tab, text=' Detection ')

        # One-click preset loader (fills the fields, then Save as usual)
        preset_row = ttk.Frame(tab)
        preset_row.pack(anchor='w', pady=(0, 10))
        ttk.Label(preset_row, text='Load preset:').pack(side='left')
        preset_combo = ttk.Combobox(
            preset_row,
            values=list(PRESETS.keys()),
            state='readonly',
            width=30,
        )
        preset_combo.pack(side='left', padx=(8, 0))
        preset_combo.bind(
            '<<ComboboxSelected>>',
            lambda _e: self._apply_preset(preset_combo.get()),
        )

        form = ttk.Frame(tab)
        form.pack(fill='both', expand=True)

        for i, key in enumerate(EDITABLE_KEYS):
            ttk.Label(form, text=_FIELD_LABELS[key]).grid(row=i, column=0, sticky='w', padx=(0, 12), pady=4)
            if key == 'AUTO_BLOCK_ENABLED':
                var: Any = tk.BooleanVar(value=bool(self.config.get(key, True)))
                ttk.Checkbutton(form, text='', variable=var).grid(row=i, column=1, sticky='w', pady=4)
            else:
                var = tk.StringVar(value=self._default_value(key))
                ttk.Entry(form, textvariable=var, width=28).grid(row=i, column=1, sticky='w', pady=4)
            self.vars[key] = var

            # Live validation indicator (green/red), refreshed on every change
            status = tk.Label(form, text='✓', fg='#3fb950', bg='#f8f9fa')
            status.grid(row=i, column=2, sticky='w', padx=(6, 0))
            self.status_labels[key] = status
            var.trace_add('write', lambda *_a, k=key: self._update_status(k))

        # Initial pass so indicators reflect the starting values
        for key in EDITABLE_KEYS:
            self._update_status(key)

    def _build_rules_tab(self, notebook: ttk.Notebook) -> None:
        """Build the second tab: the active rule set and CONFIG_PROFILE.

        Reuses the same rule registry the main GUI panel shows: one checkbox
        per rule type in canonical order. Unlike the main panel this tab does
        not touch the running engine — the collected RULES list is written to
        config.json and applied by the app's live reload / next startup.
        """
        tab = ttk.Frame(notebook, padding=12)
        notebook.add(tab, text=' Rules & Profile ')

        # --- Active detection rules -------------------------------------
        ttk.Label(tab, text='Active detection rules:',
                  font=('Segoe UI', 10, 'bold')).pack(anchor='w', pady=(0, 6))
        rules_frame = ttk.Frame(tab)
        rules_frame.pack(anchor='w', fill='x', pady=(0, 6))

        enabled = set(self.config.get('RULES') or [])
        for i, name in enumerate(self.rule_types):
            var = tk.BooleanVar(value=name in enabled)
            self.rule_vars[name] = var
            ttk.Checkbutton(
                rules_frame,
                text=name,
                variable=var,
            ).grid(row=i // 2, column=i % 2, sticky='w', padx=(0, 24), pady=3)
            # Live counter on every change (same trace pattern as the
            # Detection tab fields — works for clicks AND programmatic
            # sets such as Reset to Defaults / Select all)
            var.trace_add('write', lambda *_a: self._update_rule_status())

        actions = ttk.Frame(tab)
        actions.pack(anchor='w', fill='x', pady=(0, 4))
        ttk.Button(actions, text='Select all rules',
                   command=self._enable_all_rules).pack(side='left')
        self.rules_status_label = ttk.Label(actions, text='', foreground='#3fb950')
        self.rules_status_label.pack(side='left', padx=(12, 0))
        self._update_rule_status()

        # --- Per-environment profile -------------------------------------
        ttk.Separator(tab, orient='horizontal').pack(fill='x', pady=(8, 10))
        ttk.Label(tab, text='Config profile:',
                  font=('Segoe UI', 10, 'bold')).pack(anchor='w', pady=(0, 6))
        profile_row = ttk.Frame(tab)
        profile_row.pack(anchor='w', fill='x')
        ttk.Label(profile_row, text='Profile name:').pack(side='left')
        self.profile_var = tk.StringVar(value=str(self.config.get('CONFIG_PROFILE') or ''))
        ttk.Combobox(
            profile_row,
            textvariable=self.profile_var,
            values=self.profile_names,
            width=26,
        ).pack(side='left', padx=(8, 0))
        # Live validation indicator (green/red), refreshed on every change
        self.profile_status_label = tk.Label(profile_row, text='✓', fg='#3fb950', bg='#f8f9fa')
        self.profile_status_label.pack(side='left', padx=(6, 0))
        self.profile_var.trace_add('write', lambda *_a: self._update_profile_status())
        self._update_profile_status()

        hint = ttk.Label(
            tab,
            text=('Profile files (config.<name>.json / .yaml) override config.json for '
                  'matching keys.\nLeave empty for no profile. A changed profile is applied '
                  'on the next restart.'),
            foreground='#d97706',
            wraplength=430,
            justify='left',
        )
        hint.pack(anchor='w', pady=(10, 0))

    # -- rules & profile helpers --------------------------------------------

    def _enable_all_rules(self) -> None:
        """Check every rule checkbox (equivalent to the panel's Reset Rules)."""
        for var in self.rule_vars.values():
            var.set(True)
        self._update_rule_status()

    def _update_rule_status(self) -> None:
        """Refresh the enabled-rule counter; turns red when all rules are off."""
        label = self.rules_status_label
        if label is None:
            return
        count = len(self._collect_rules())
        label.config(
            text=f'{count}/{len(self.rule_types)} rules active',
            foreground='#f85149' if count == 0 else '#3fb950',
        )

    def _update_profile_status(self) -> None:
        """Refresh the profile field's green/red indicator."""
        label = self.profile_status_label
        if label is None or self.profile_var is None:
            return
        _, errors = parse_and_validate(
            {PROFILE_KEY: str(self.profile_var.get()).strip()}
        )
        valid = PROFILE_KEY not in errors
        label.config(
            text='✓' if valid else '✗',
            foreground='#3fb950' if valid else '#f85149',
        )

    def _collect_rules(self) -> List[str]:
        """Enabled rule names in canonical (checkbox display) order."""
        return [
            name for name in self.rule_types
            if self.rule_vars.get(name) is not None and self.rule_vars[name].get()
        ]

    def _center_window(self) -> None:
        assert self.window is not None
        self.window.update_idletasks()
        w = self.window.winfo_reqwidth()
        h = self.window.winfo_reqheight()
        x = self.parent.winfo_rootx() + (self.parent.winfo_width() - w) // 2
        y = self.parent.winfo_rooty() + (self.parent.winfo_height() - h) // 2
        self.window.geometry(f'+{max(x, 0)}+{max(y, 0)}')

    def _collect_raw(self) -> Dict[str, Any]:
        """Gather the raw form values across BOTH tabs.

        LOG_MAX_SIZE is converted from MB to bytes; RULES is the list of
        checked rule names in canonical order; CONFIG_PROFILE is the raw
        profile string (may be empty = no profile).
        """
        raw: Dict[str, Any] = {}
        for key in EDITABLE_KEYS:
            var = self.vars[key]
            if key == 'AUTO_BLOCK_ENABLED':
                raw[key] = bool(var.get())
            elif key == 'LOG_MAX_SIZE':
                try:
                    mb = int(str(var.get()).strip())
                    raw[key] = str(mb * _MB)  # bytes; invalid input passes through for the error message
                except ValueError:
                    raw[key] = str(var.get()).strip()
            else:
                raw[key] = str(var.get()).strip()
        # Only include RULES when there is a rule tab to collect from.
        # A standalone caller with no rule list must not silently overwrite
        # the file's RULES with an empty (all-detection-off) list.
        if self.rule_types:
            raw[RULES_KEY] = self._collect_rules()
        raw[PROFILE_KEY] = (
            str(self.profile_var.get()).strip() if self.profile_var is not None else ''
        )
        return raw

    def _on_save(self, apply_now: bool) -> None:
        """Validate the form, write config.json, optionally apply live."""
        assert self.window is not None
        typed, errors = parse_and_validate(self._collect_raw())

        if errors:
            messagebox.showerror(
                'Invalid settings',
                'Fix the following before saving:\n\n' + '\n'.join(f'• {m}' for m in errors.values()),
                parent=self.window,
            )
            return

        update_config_file(typed, self.config_path)
        messagebox.showinfo(
            'Settings saved',
            f'Saved to:\n{self.config_path}\n\n'
            f'{len(typed)} setting(s) written.',
            parent=self.window,
        )

        if apply_now and self.on_apply is not None:
            try:
                self.on_apply()
            except Exception as e:
                messagebox.showwarning(
                    'Applied with errors',
                    f'Changes saved, but applying them failed:\n{e}',
                    parent=self.window,
                )
                return

        self.window.destroy()

    def _on_cancel(self) -> None:
        assert self.window is not None
        self.window.destroy()
