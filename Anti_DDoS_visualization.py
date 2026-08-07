#!/usr/bin/env python3
"""
Anti-DDoS Visualization Module
Real-time charts for DDoS attack analysis using matplotlib.

Charts included:
- Top Attacking IPs (horizontal bar)
- Attacks by Country (pie chart)
- Attacks by Port (vertical bar)
- Attack Timeline (line chart with trend)
- Detection Rule Activity (horizontal bar of per-rule counters)

Usage:
    from Anti-DDoS_visualization import VisualizationWindow
    viz = VisualizationWindow(attackers_data, get_lock)
    viz.show()

Data contract for get_data_func: it may return a 3-tuple
(attackers, blocked, ignored) or a 4-tuple (attackers, blocked, ignored,
rule_counts) where rule_counts is a {attack_type: matches} dict. When the
4th element is absent, the rule chart simply stays empty.
"""

import tkinter as tk
from tkinter import ttk
try:
    import ttkbootstrap as tb
except ImportError:
    # Fallback to regular tkinter
    class FakeTB:
        class Toplevel(tk.Toplevel):
            pass
        class Button(tk.Button):
            pass
    tb = FakeTB()
import matplotlib
matplotlib.use('TkAgg')  # Use TkAgg backend for tkinter integration
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg, NavigationToolbar2Tk
from matplotlib.figure import Figure
import matplotlib.dates as mdates
from collections import defaultdict
import datetime
import threading
import time


# =============================================================================
# Color Palette (matches ttkbootstrap superhero theme)
# =============================================================================
COLORS = {
    'bg': '#0f1117',
    'panel': '#1a1f35',
    'text': '#e8eaf0',
    'text_muted': '#8892b0',
    'accent1': '#58a6ff',  # Blue
    'accent2': '#3fb950',  # Green
    'accent3': '#d29922',  # Orange
    'accent4': '#f85149',  # Red
    'accent5': '#bc8cff',  # Purple
    'accent6': '#39d353',  # Emerald
    'grid': '#21262d',
    'bar_colors': ['#58a6ff', '#3fb950', '#d29922', '#f85149', '#bc8cff',
                   '#39d353', '#79c0ff', '#ffa657', '#ff7b72', '#d2a8ff'],
}

# Configure matplotlib style
plt.rcParams.update({
    'figure.facecolor': COLORS['bg'],
    'axes.facecolor': COLORS['panel'],
    'axes.edgecolor': COLORS['grid'],
    'axes.labelcolor': COLORS['text'],
    'text.color': COLORS['text'],
    'xtick.color': COLORS['text_muted'],
    'ytick.color': COLORS['text_muted'],
    'grid.color': COLORS['grid'],
    'grid.alpha': 0.3,
    'font.family': 'sans-serif',
    'font.size': 10,
})


class VisualizationWindow:
    """Real-time DDoS attack visualization window."""
    
    def __init__(self, get_data_func, lock, refresh_interval=2000):
        """
        Initialize visualization window.
        
        Args:
            get_data_func: Callable that returns a 3-tuple
                (attackers_dict, blocked_set, ignored_set) or a 4-tuple with
                rule_counts as the final element ({attack_type: matches}).
            lock: threading.Lock for thread-safe data access
            refresh_interval: Milliseconds between chart updates
        """
        self.get_data = get_data_func
        self.lock = lock
        self.refresh_interval = refresh_interval
        self.running = False
        self.window = None
        
        # Historical data for timeline
        self.timeline_data = []  # [(timestamp, count)]
        self._last_total = 0
    
    def show(self):
        """Show the visualization window."""
        if self.window and self.window.winfo_exists():
            self.window.lift()
            return
        
        self._create_window()
        self.running = True
        self._update_charts()
    
    def _create_window(self):
        """Create the visualization window with charts."""
        self.window = tb.Toplevel(themename='superhero')
        self.window.title('DDoS Attack Visualization — Real-Time Charts')
        self.window.geometry('1200x900')
        self.window.protocol('WM_DELETE_WINDOW', self._on_close)
        
        # Main frame
        main_frame = tk.Frame(self.window, bg=COLORS['bg'])
        main_frame.pack(fill='both', expand=True)
        
        # Header
        header = tk.Frame(main_frame, bg=COLORS['panel'], height=50)
        header.pack(fill='x')
        
        title = tk.Label(
            header,
            text='📊 DDoS Attack Visualization — Real-Time',
            font=('Arial', 16, 'bold'),
            fg=COLORS['text'],
            bg=COLORS['panel'],
        )
        title.pack(side='left', padx=16, pady=10)
        
        # Refresh indicator
        self.refresh_label = tk.Label(
            header,
            text='● Live',
            font=('Arial', 10),
            fg=COLORS['accent2'],
            bg=COLORS['panel'],
        )
        self.refresh_label.pack(side='right', padx=16)
        
        # Control buttons
        btn_frame = tk.Frame(header, bg=COLORS['panel'])
        btn_frame.pack(side='right', padx=10)
        
        tb.Button(
            btn_frame,
            text='⏸ Pause',
            bootstyle='warning-outline',
            command=self._toggle_refresh,
            width=10,
        ).pack(side='left', padx=4)
        
        tb.Button(
            btn_frame,
            text='🔄 Refresh Now',
            bootstyle='info-outline',
            command=self._update_charts,
            width=12,
        ).pack(side='left', padx=4)
        
        # Chart grid (2x2)
        chart_frame = tk.Frame(main_frame, bg=COLORS['bg'])
        chart_frame.pack(fill='both', expand=True, padx=8, pady=8)
        
        # Configure grid weights for equal sizing
        chart_frame.grid_rowconfigure(0, weight=1)
        chart_frame.grid_rowconfigure(1, weight=1)
        chart_frame.grid_rowconfigure(2, weight=1)
        chart_frame.grid_columnconfigure(0, weight=1)
        chart_frame.grid_columnconfigure(1, weight=1)
        
        # Chart 1: Top Attacking IPs
        self.fig1, self.ax1 = plt.subplots(figsize=(5.5, 3.5))
        self.fig1.set_facecolor(COLORS['bg'])
        canvas1 = FigureCanvasTkAgg(self.fig1, master=chart_frame)
        canvas1.get_tk_widget().grid(row=0, column=0, padx=4, pady=4, sticky='nsew')
        self._style_axes(self.ax1, 'Top Attacking IPs')
        
        # Chart 2: Attacks by Country
        self.fig2, self.ax2 = plt.subplots(figsize=(5.5, 3.5))
        self.fig2.set_facecolor(COLORS['bg'])
        canvas2 = FigureCanvasTkAgg(self.fig2, master=chart_frame)
        canvas2.get_tk_widget().grid(row=0, column=1, padx=4, pady=4, sticky='nsew')
        self._style_axes(self.ax2, 'Attacks by Country')
        
        # Chart 3: Attacks by Port
        self.fig3, self.ax3 = plt.subplots(figsize=(5.5, 3.5))
        self.fig3.set_facecolor(COLORS['bg'])
        canvas3 = FigureCanvasTkAgg(self.fig3, master=chart_frame)
        canvas3.get_tk_widget().grid(row=1, column=0, padx=4, pady=4, sticky='nsew')
        self._style_axes(self.ax3, 'Attacks by Port')
        
        # Chart 4: Attack Timeline
        self.fig4, self.ax4 = plt.subplots(figsize=(5.5, 3.5))
        self.fig4.set_facecolor(COLORS['bg'])
        canvas4 = FigureCanvasTkAgg(self.fig4, master=chart_frame)
        canvas4.get_tk_widget().grid(row=1, column=1, padx=4, pady=4, sticky='nsew')
        self._style_axes(self.ax4, 'Attack Timeline')
        
        # Chart 5: Detection Rule Activity (full-width row)
        self.fig5, self.ax5 = plt.subplots(figsize=(11.5, 2.6))
        self.fig5.set_facecolor(COLORS['bg'])
        canvas5 = FigureCanvasTkAgg(self.fig5, master=chart_frame)
        canvas5.get_tk_widget().grid(row=2, column=0, columnspan=2, padx=4, pady=4, sticky='nsew')
        self._style_axes(self.ax5, 'Detection Rule Activity')
        
        # Status bar
        status_frame = tk.Frame(main_frame, bg=COLORS['panel'], height=30)
        status_frame.pack(fill='x')
        
        self.status_label = tk.Label(
            status_frame,
            text='Initializing charts...',
            font=('Arial', 9),
            fg=COLORS['text_muted'],
            bg=COLORS['panel'],
        )
        self.status_label.pack(side='left', padx=12, pady=4)
    
    def _style_axes(self, ax, title):
        """Apply consistent styling to axes."""
        ax.set_title(title, fontsize=11, fontweight='bold', color=COLORS['text'], pad=8)
        ax.tick_params(colors=COLORS['text_muted'], labelsize=8)
        ax.set_facecolor(COLORS['panel'])
        for spine in ax.spines.values():
            spine.set_color(COLORS['grid'])
        ax.grid(True, alpha=0.2, color=COLORS['grid'])
    
    def _get_attack_data(self):
        """Thread-safe data extraction."""
        with self.lock:
            data = self.get_data()
            return data
    
    def _update_charts(self):
        """Update all charts with current data."""
        try:
            data = self._get_attack_data()
            # Backward compatible with the 3-tuple contract: the 4th element
            # (rule_counts) is optional and defaults to empty.
            attackers, blocked, ignored = data[0], data[1], data[2]
            rule_counts = data[3] if len(data) > 3 else {}
            
            # Rule activity chart renders even with zero attacks so a fresh
            # observation window still shows the (empty) rule layout.
            self._update_rule_chart(rule_counts)
            
            if not attackers:
                self.status_label.config(text='No attacks detected yet. Waiting for data...')
                self._schedule_refresh()
                return
            
            self._update_top_ips_chart(attackers)
            self._update_country_chart(attackers)
            self._update_port_chart(attackers)
            self._update_timeline_chart(attackers)
            
            # Update status
            total = sum(d['count'] for d in attackers.values())
            unique = len(attackers)
            self.status_label.config(
                text=f'Total attacks: {total} | Unique IPs: {unique} | '
                     f'Blocked: {len(blocked)} | Last updated: {datetime.datetime.now().strftime("%H:%M:%S")}'
            )
            
            # Animate refresh indicator
            self.refresh_label.config(fg=COLORS['accent1'])
            self.window.after(200, lambda: self.refresh_label.config(fg=COLORS['accent2']))
            
        except Exception as e:
            self.status_label.config(text=f'Chart update error: {e}')
        
        self._schedule_refresh()
    
    def _update_top_ips_chart(self, attackers):
        """Update top attacking IPs bar chart."""
        self.ax1.clear()
        self._style_axes(self.ax1, 'Top Attacking IPs')
        
        # Sort by count, take top 10
        sorted_ips = sorted(attackers.items(), key=lambda x: x[1]['count'], reverse=True)[:10]
        
        if not sorted_ips:
            self.ax1.text(0.5, 0.5, 'No data', ha='center', va='center',
                         transform=self.ax1.transAxes, color=COLORS['text_muted'])
            self.fig1.tight_layout()
            return
        
        self._render_hbar(self.ax1, self.fig1,
                          [ip for ip, _ in sorted_ips],
                          [d['count'] for _, d in sorted_ips],
                          xlabel='Attack Count', fontfamily='monospace')
    
    def _render_hbar(self, ax, fig, labels, counts, xlabel, fontfamily=None):
        """Render a styled horizontal bar chart (shared by top-IPs and rule charts).

        Bars are drawn in the given order (most-active first), with count
        labels at the end of each bar, rotated-free y tick labels, an
        inverted y axis (largest on top) and a light x grid.

        Args:
            ax: matplotlib axes to draw on (already cleared/styled).
            fig: the owning figure (for tight_layout/draw).
            labels: y tick labels (one per bar).
            counts: bar lengths.
            xlabel: x axis label.
            fontfamily: optional font family for the y tick labels.
        """
        colors = [COLORS['bar_colors'][i % len(COLORS['bar_colors'])] for i in range(len(labels))]
        
        bars = ax.barh(range(len(labels)), counts, color=colors, height=0.6, edgecolor='none')
        
        # Add count labels on bars
        for bar, count in zip(bars, counts):
            ax.text(bar.get_width() + max(counts) * 0.02, bar.get_y() + bar.get_height() / 2,
                    f'{count}', va='center', fontsize=9, color=COLORS['text'], fontweight='bold')
        
        ax.set_yticks(range(len(labels)))
        ax.set_yticklabels(labels, fontsize=8, fontfamily=fontfamily)
        ax.set_xlabel(xlabel, fontsize=9)
        ax.invert_yaxis()
        ax.grid(True, axis='x', alpha=0.2, color=COLORS['grid'])
        
        fig.tight_layout()
        fig.canvas.draw_idle()
    
    def _update_country_chart(self, attackers):
        """Update attacks by country pie chart."""
        self.ax2.clear()
        self._style_axes(self.ax2, 'Attacks by Country')
        
        # Aggregate by country
        country_counts = defaultdict(int)
        for data in attackers.values():
            country = data.get('country', 'Unknown')
            country_counts[country] += data['count']
        
        if not country_counts:
            self.ax2.text(0.5, 0.5, 'No data', ha='center', va='center',
                         transform=self.ax2.transAxes, color=COLORS['text_muted'])
            self.fig2.tight_layout()
            return
        
        # Sort and take top 8
        sorted_countries = sorted(country_counts.items(), key=lambda x: x[1], reverse=True)[:8]
        
        # If more than 8, group rest as "Other"
        if len(country_counts) > 8:
            top_total = sum(c for _, c in sorted_countries)
            other_total = sum(country_counts.values()) - top_total
            if other_total > 0:
                sorted_countries.append(('Other', other_total))
        
        labels = [c for c, _ in sorted_countries]
        sizes = [s for _, s in sorted_countries]
        colors = [COLORS['bar_colors'][i % len(COLORS['bar_colors'])] for i in range(len(labels))]
        
        wedges, texts, autotexts = self.ax2.pie(
            sizes, labels=None, autopct='%1.1f%%',
            colors=colors, startangle=90,
            pctdistance=0.75, wedgeprops=dict(width=0.5, edgecolor=COLORS['panel'], linewidth=2),
        )
        
        # Style autopct text
        for autotext in autotexts:
            autotext.set_color(COLORS['text'])
            autotext.set_fontsize(8)
            autotext.set_fontweight('bold')
        
        # Add legend
        self.ax2.legend(labels, loc='center left', bbox_to_anchor=(0.9, 0.5),
                       fontsize=7, frameon=False, labelcolor=COLORS['text'])
        
        self.fig2.tight_layout()
        self.fig2.canvas.draw_idle()
    
    def _update_port_chart(self, attackers):
        """Update attacks by port bar chart."""
        self.ax3.clear()
        self._style_axes(self.ax3, 'Attacks by Port')
        
        # Aggregate by port
        port_counts = defaultdict(int)
        for data in attackers.values():
            port = str(data.get('port', 'N/A'))
            port_counts[port] += data['count']
        
        if not port_counts:
            self.ax3.text(0.5, 0.5, 'No data', ha='center', va='center',
                         transform=self.ax3.transAxes, color=COLORS['text_muted'])
            self.fig3.tight_layout()
            return
        
        # Sort by count, take top 10
        sorted_ports = sorted(port_counts.items(), key=lambda x: x[1], reverse=True)[:10]
        
        ports = [p for p, _ in sorted_ports]
        counts = [c for _, c in sorted_ports]
        colors = [COLORS['bar_colors'][i % len(COLORS['bar_colors'])] for i in range(len(ports))]
        
        bars = self.ax3.bar(range(len(ports)), counts, color=colors, width=0.6, edgecolor='none')
        
        # Add count labels on bars
        for bar, count in zip(bars, counts):
            self.ax3.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + max(counts) * 0.02,
                         f'{count}', ha='center', va='bottom', fontsize=9,
                         color=COLORS['text'], fontweight='bold')
        
        self.ax3.set_xticks(range(len(ports)))
        self.ax3.set_xticklabels(ports, fontsize=8, fontfamily='monospace', rotation=45, ha='right')
        self.ax3.set_ylabel('Attack Count', fontsize=9)
        self.ax3.grid(True, axis='y', alpha=0.2, color=COLORS['grid'])
        
        self.fig3.tight_layout()
        self.fig3.canvas.draw_idle()
    
    def _update_timeline_chart(self, attackers):
        """Update attack timeline line chart."""
        self.ax4.clear()
        self._style_axes(self.ax4, 'Attack Timeline')
        
        # Record current total
        current_total = sum(d['count'] for d in attackers.values())
        now = datetime.datetime.now()
        
        # Add to timeline
        self.timeline_data.append((now, current_total))
        
        # Keep last 60 data points (2 minutes at 2s intervals)
        if len(self.timeline_data) > 60:
            self.timeline_data = self.timeline_data[-60:]
        
        if len(self.timeline_data) < 2:
            self.ax4.text(0.5, 0.5, 'Collecting data...', ha='center', va='center',
                         transform=self.ax4.transAxes, color=COLORS['text_muted'])
            self.fig4.tight_layout()
            return
        
        timestamps = [t for t, _ in self.timeline_data]
        totals = [c for _, c in self.timeline_data]
        
        # Calculate deltas (attacks per interval)
        deltas = [totals[i] - totals[i-1] for i in range(1, len(totals))]
        delta_timestamps = timestamps[1:]
        
        # Plot area chart for deltas
        self.ax4.fill_between(delta_timestamps, deltas, alpha=0.3, color=COLORS['accent1'])
        self.ax4.plot(delta_timestamps, deltas, color=COLORS['accent1'], linewidth=2, marker='o', markersize=3)
        
        # Add total line on secondary axis
        ax4_twin = self.ax4.twinx()
        ax4_twin.plot(timestamps, totals, color=COLORS['accent4'], linewidth=1.5, linestyle='--', alpha=0.7)
        ax4_twin.set_ylabel('Total Attacks', fontsize=9, color=COLORS['accent4'])
        ax4_twin.tick_params(axis='y', colors=COLORS['accent4'])
        ax4_twin.spines['right'].set_color(COLORS['accent4'])
        
        self.ax4.set_xlabel('Time', fontsize=9)
        self.ax4.set_ylabel('Attacks/Interval', fontsize=9)
        self.ax4.grid(True, alpha=0.2, color=COLORS['grid'])
        
        # Format x-axis time
        self.ax4.xaxis.set_major_formatter(mdates.DateFormatter('%H:%M:%S'))
        self.ax4.xaxis.set_major_locator(mdates.AutoDateLocator())
        self.fig4.autofmt_xdate(rotation=30)
        
        self._last_total = current_total
        
        self.fig4.tight_layout()
        self.fig4.canvas.draw_idle()
    
    def _update_rule_chart(self, rule_counts):
        """Update detection rule activity horizontal bar chart.

        Each bar is one detection rule (attack type); bar length is the
        number of packets that rule matched. Rules are sorted most-active
        first so the busiest detection path is always at the top.

        Args:
            rule_counts: {attack_type: matches} dict (may be empty).
        """
        self.ax5.clear()
        self._style_axes(self.ax5, 'Detection Rule Activity')
        
        if not rule_counts:
            self.ax5.text(0.5, 0.5, 'No data', ha='center', va='center',
                         transform=self.ax5.transAxes, color=COLORS['text_muted'])
            self.fig5.tight_layout()
            self.fig5.canvas.draw_idle()
            return
        
        # Sort by count descending; keep every rule with a count
        sorted_rules = sorted(rule_counts.items(), key=lambda x: x[1], reverse=True)
        
        self._render_hbar(self.ax5, self.fig5,
                          [r for r, _ in sorted_rules],
                          [c for _, c in sorted_rules],
                          xlabel='Rule Matches')
    
    def _schedule_refresh(self):
        """Schedule next chart refresh."""
        if self.running and self.window and self.window.winfo_exists():
            self.window.after(self.refresh_interval, self._update_charts)
    
    def _toggle_refresh(self):
        """Toggle chart auto-refresh."""
        self.running = not self.running
        if self.running:
            self._update_charts()
            self.status_label.config(text='Charts resumed.')
        else:
            self.status_label.config(text='Charts paused.')
    
    def _on_close(self):
        """Handle window close."""
        self.running = False
        if self.window:
            self.window.destroy()
            self.window = None
    
    def destroy(self):
        """Clean up resources."""
        self.running = False
        plt.close('all')
        if self.window:
            self.window.destroy()
            self.window = None


# =============================================================================
# Standalone Test
# =============================================================================
if __name__ == '__main__':
    # Test with sample data
    test_data = {
        '192.168.1.100': {'count': 150, 'country': 'China', 'port': 80, 'attack_type': 'SYN Flood'},
        '10.0.0.50': {'count': 120, 'country': 'Russia', 'port': 443, 'attack_type': 'UDP Flood'},
        '172.16.0.25': {'count': 80, 'country': 'USA', 'port': 22, 'attack_type': 'ICMP Flood'},
        '203.0.113.5': {'count': 60, 'country': 'Germany', 'port': 80, 'attack_type': 'SYN Flood'},
        '198.51.100.10': {'count': 40, 'country': 'Brazil', 'port': 53, 'attack_type': 'UDP Flood'},
    }
    test_lock = threading.Lock()
    
    root = tb.Window(themename='superhero')
    root.title('Test Visualization')
    root.geometry('400x100')
    
    def open_viz():
        viz = VisualizationWindow(
            get_data_func=lambda: (test_data, set(), set()),
            lock=test_lock,
            refresh_interval=2000,
        )
        viz.show()
    
    tb.Button(root, text='Open Charts', command=open_viz).pack(pady=30)
    root.mainloop()
