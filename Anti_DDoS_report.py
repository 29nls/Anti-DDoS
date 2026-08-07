#!/usr/bin/env python3
"""
Anti-DDoS PDF Report Generator
Generates professional PDF reports of DDoS attack analysis.

Report sections:
- Executive Summary with key metrics
- Detection Rule Activity (per-rule event counters)
- Top Attackers table
- Country Distribution
- Port Distribution
- Attack Timeline
- Blocked IPs list
- Recommendations
"""

import os
import datetime
from collections import defaultdict
from typing import Dict, Set, Optional, List, Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch, mm
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, HRFlowable, Image
)
from reportlab.graphics.shapes import Drawing, Rect, String, Line
from reportlab.graphics.charts.barcharts import VerticalBarChart, HorizontalBarChart
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics import renderPDF


# =============================================================================
# Color Palette
# =============================================================================
COLORS = {
    'primary': colors.HexColor('#58a6ff'),
    'success': colors.HexColor('#3fb950'),
    'warning': colors.HexColor('#d29922'),
    'danger': colors.HexColor('#f85149'),
    'purple': colors.HexColor('#bc8cff'),
    'dark': colors.HexColor('#1a1f35'),
    'light': colors.HexColor('#f0f6fc'),
    'muted': colors.HexColor('#8892b0'),
    'bg': colors.HexColor('#0f1117'),
    'chart_colors': [
        colors.HexColor('#58a6ff'),
        colors.HexColor('#3fb950'),
        colors.HexColor('#d29922'),
        colors.HexColor('#f85149'),
        colors.HexColor('#bc8cff'),
        colors.HexColor('#39d353'),
        colors.HexColor('#79c0ff'),
        colors.HexColor('#ffa657'),
    ],
}


# =============================================================================
# PDF Styles
# =============================================================================
def get_styles():
    """Create custom paragraph styles."""
    styles = getSampleStyleSheet()
    
    styles.add(ParagraphStyle(
        name='ReportTitle',
        parent=styles['Title'],
        fontSize=24,
        textColor=COLORS['dark'],
        spaceAfter=6,
        alignment=TA_CENTER,
    ))
    
    styles.add(ParagraphStyle(
        name='ReportSubtitle',
        parent=styles['Normal'],
        fontSize=12,
        textColor=COLORS['muted'],
        spaceAfter=20,
        alignment=TA_CENTER,
    ))
    
    styles.add(ParagraphStyle(
        name='SectionHeader',
        parent=styles['Heading1'],
        fontSize=16,
        textColor=COLORS['primary'],
        spaceBefore=20,
        spaceAfter=10,
        borderWidth=0,
        borderPadding=0,
    ))
    
    styles.add(ParagraphStyle(
        name='SubSection',
        parent=styles['Heading2'],
        fontSize=12,
        textColor=COLORS['dark'],
        spaceBefore=12,
        spaceAfter=6,
    ))
    
    styles.add(ParagraphStyle(
        name='MetricValue',
        parent=styles['Normal'],
        fontSize=28,
        textColor=COLORS['primary'],
        alignment=TA_CENTER,
        fontName='Helvetica-Bold',
    ))
    
    styles.add(ParagraphStyle(
        name='MetricLabel',
        parent=styles['Normal'],
        fontSize=10,
        textColor=COLORS['muted'],
        alignment=TA_CENTER,
    ))
    
    styles.add(ParagraphStyle(
        name='TableCell',
        parent=styles['Normal'],
        fontSize=9,
        leading=12,
    ))
    
    styles.add(ParagraphStyle(
        name='SmallText',
        parent=styles['Normal'],
        fontSize=8,
        textColor=COLORS['muted'],
    ))
    
    return styles


# =============================================================================
# Chart Generators
# =============================================================================
def create_top_ips_chart(attackers, max_ips=10):
    """Create horizontal bar chart for top attacking IPs."""
    sorted_ips = sorted(attackers.items(), key=lambda x: x[1]['count'], reverse=True)[:max_ips]
    
    if not sorted_ips:
        return None
    
    drawing = Drawing(450, 200)
    
    chart = HorizontalBarChart()
    chart.x = 80
    chart.y = 20
    chart.width = 340
    chart.height = 160
    
    chart.data = [[d['count'] for _, d in sorted_ips]]
    chart.categoryAxis.categoryNames = [ip[:15] for ip, _ in sorted_ips]
    chart.categoryAxis.labels.fontName = 'Helvetica'
    chart.categoryAxis.labels.fontSize = 8
    
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(d['count'] for _, d in sorted_ips) * 1.1
    chart.valueAxis.labels.fontName = 'Helvetica'
    chart.valueAxis.labels.fontSize = 8
    
    chart.bars[0].fillColor = COLORS['primary']
    chart.bars[0].strokeColor = None
    
    drawing.add(chart)
    return drawing


def create_country_pie(attackers):
    """Create pie chart for country distribution."""
    country_counts = defaultdict(int)
    for data in attackers.values():
        country = data.get('country', 'Unknown')
        country_counts[country] += data['count']
    
    if not country_counts:
        return None
    
    sorted_countries = sorted(country_counts.items(), key=lambda x: x[1], reverse=True)[:6]
    
    # Group rest as "Other"
    if len(country_counts) > 6:
        top_total = sum(c for _, c in sorted_countries)
        other_total = sum(country_counts.values()) - top_total
        if other_total > 0:
            sorted_countries.append(('Other', other_total))
    
    drawing = Drawing(300, 200)
    
    pie = Pie()
    pie.x = 50
    pie.y = 20
    pie.width = 140
    pie.height = 140
    
    pie.data = [s for _, s in sorted_countries]
    pie.labels = [f'{c}\n({s})' for c, s in sorted_countries]
    
    for i, color in enumerate(COLORS['chart_colors'][:len(sorted_countries)]):
        pie.slices[i].fillColor = color
        pie.slices[i].strokeColor = colors.white
        pie.slices[i].strokeWidth = 2
    
    pie.slices[0].popout = 5
    
    drawing.add(pie)
    return drawing


def create_port_bar_chart(attackers, max_ports=8):
    """Create vertical bar chart for port distribution."""
    port_counts = defaultdict(int)
    for data in attackers.values():
        port = str(data.get('port', 'N/A'))
        port_counts[port] += data['count']
    
    if not port_counts:
        return None
    
    sorted_ports = sorted(port_counts.items(), key=lambda x: x[1], reverse=True)[:max_ports]
    
    drawing = Drawing(400, 180)
    
    chart = VerticalBarChart()
    chart.x = 50
    chart.y = 30
    chart.width = 320
    chart.height = 130
    
    chart.data = [[c for _, c in sorted_ports]]
    chart.categoryAxis.categoryNames = [f':{p}' for p, _ in sorted_ports]
    chart.categoryAxis.labels.fontName = 'Helvetica'
    chart.categoryAxis.labels.fontSize = 8
    chart.categoryAxis.labels.angle = 45
    
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(c for _, c in sorted_ports) * 1.1
    chart.valueAxis.labels.fontName = 'Helvetica'
    chart.valueAxis.labels.fontSize = 8
    
    chart.bars[0].fillColor = COLORS['warning']
    chart.bars[0].strokeColor = None
    
    drawing.add(chart)
    return drawing


# =============================================================================
# PDF Report Generator
# =============================================================================
class AttackReportGenerator:
    """Generate PDF attack reports."""
    
    def __init__(self, attackers, blocked_ips, ignored_ips, attack_log=None, store=None, rule_counts=None, rule_stats=None):
        """
        Initialize report generator.
        
        Args:
            attackers: dict of {ip: attack_data}
            blocked_ips: set of blocked IPs
            ignored_ips: set of ignored IPs
            attack_log: optional list of (timestamp, ip, type, country, port) tuples
            store: optional AttackStore for including historical data
            rule_counts: optional flat dict of {attack_type: events matched}
                (legacy form; treated as matched-only with no suppression
                information when rule_stats is absent)
            rule_stats: optional dict of {attack_type: {'matched': n,
                'logged': m}} from the engine's per-rule split counters, so
                the breakdown can show how much traffic rate limiting
                suppressed per rule
        """
        self.attackers = attackers
        self.blocked_ips = blocked_ips
        self.ignored_ips = ignored_ips
        self.attack_log = attack_log or []
        self.store = store  # Optional persistent history store
        self.rule_counts = dict(rule_counts) if rule_counts else {}
        self.rule_stats = self._normalize_rule_stats(rule_stats, self.rule_counts)
        self.styles = get_styles()
    
    @staticmethod
    def _normalize_rule_stats(rule_stats, rule_counts):
        """Normalize rule stats into {attack_type: {'matched': n, 'logged': m}}.

        Prefers the explicit matched/logged split. When only the legacy flat
        rule_counts dict is provided, every match is treated as logged (no
        suppression data available), so older callers keep working.
        """
        if rule_stats:
            return {
                t: {
                    'matched': int(s.get('matched', 0)),
                    'logged': int(s.get('logged', 0)),
                }
                for t, s in rule_stats.items() if isinstance(s, dict)
            }
        return {t: {'matched': v, 'logged': v} for t, v in rule_counts.items()}
    
    def generate(self, filepath):
        """Generate PDF report to specified filepath."""
        doc = SimpleDocTemplate(
            filepath,
            pagesize=A4,
            rightMargin=20*mm,
            leftMargin=20*mm,
            topMargin=20*mm,
            bottomMargin=20*mm,
        )
        
        elements = []
        
        # Title page
        elements.extend(self._create_title_page())
        elements.append(PageBreak())
        
        # Executive summary
        elements.extend(self._create_summary_section())
        
        # Detection rule activity (per-rule event counters). Gets its own
        # page when there is data; when no rules fired the section is a
        # single line, so it folds onto the summary page instead of wasting
        # a near-blank page.
        if self.rule_stats:
            elements.append(PageBreak())
            elements.extend(self._create_rule_breakdown_section())
            elements.append(PageBreak())
        else:
            elements.append(Spacer(1, 20))
            elements.extend(self._create_rule_breakdown_section())
        
        # Top attackers
        elements.extend(self._create_top_attackers_section())
        elements.append(PageBreak())
        
        # Charts section
        elements.extend(self._create_charts_section())
        elements.append(PageBreak())
        
        # Attack log
        elements.extend(self._create_attack_log_section())
        elements.append(PageBreak())
        
        # Blocked IPs
        elements.extend(self._create_blocked_ips_section())
        elements.append(Spacer(1, 20))
        
        # Historical data (from persistent store)
        if self.store is not None:
            elements.extend(self._create_historical_section())
            elements.append(PageBreak())
        
        # Recommendations
        elements.extend(self._create_recommendations_section())
        
        # Build PDF
        doc.build(elements)
        
        return filepath
    
    def _create_title_page(self):
        """Create title page elements."""
        elements = []
        
        elements.append(Spacer(1, 100))
        
        # Title
        elements.append(Paragraph(
            'DDoS Attack Report',
            self.styles['ReportTitle']
        ))
        
        # Subtitle
        elements.append(Paragraph(
            'Anti-DDoS System v2.1 — Analysis Report',
            self.styles['ReportSubtitle']
        ))
        
        # Divider
        elements.append(HRFlowable(
            width='80%',
            thickness=2,
            color=COLORS['primary'],
            spaceAfter=20,
        ))
        
        # Report metadata
        now = datetime.datetime.now()
        meta_data = [
            ['Generated:', now.strftime('%Y-%m-%d %H:%M:%S')],
            ['Total Attacks:', str(sum(d['count'] for d in self.attackers.values()))],
            ['Unique IPs:', str(len(self.attackers))],
            ['Blocked IPs:', str(len(self.blocked_ips))],
        ]
        
        meta_table = Table(meta_data, colWidths=[100, 200])
        meta_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 0), (1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 11),
            ('TEXTCOLOR', (0, 0), (0, -1), COLORS['muted']),
            ('TEXTCOLOR', (1, 0), (1, -1), COLORS['dark']),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        
        elements.append(meta_table)
        
        return elements
    
    def _create_summary_section(self):
        """Create executive summary section."""
        elements = []
        
        elements.append(Paragraph('Executive Summary', self.styles['SectionHeader']))
        elements.append(HRFlowable(width='100%', thickness=1, color=COLORS['primary'], spaceAfter=10))
        
        # Calculate metrics
        total_attacks = sum(d['count'] for d in self.attackers.values())
        unique_ips = len(self.attackers)
        blocked_count = len(self.blocked_ips)
        
        # Attack type breakdown
        type_counts = defaultdict(int)
        for data in self.attackers.values():
            type_counts[data.get('attack_type', 'Unknown')] += data['count']
        
        # Country breakdown
        country_counts = defaultdict(int)
        for data in self.attackers.values():
            country_counts[data.get('country', 'Unknown')] += data['count']
        
        # Top 3 countries
        top_countries = sorted(country_counts.items(), key=lambda x: x[1], reverse=True)[:3]
        
        # Metrics cards
        metrics_data = [
            [
                Paragraph(f'<font size="24"><b>{total_attacks:,}</b></font>', self.styles['Normal']),
                Paragraph(f'<font size="24"><b>{unique_ips}</b></font>', self.styles['Normal']),
                Paragraph(f'<font size="24"><b>{blocked_count}</b></font>', self.styles['Normal']),
                Paragraph(f'<font size="24"><b>{len(type_counts)}</b></font>', self.styles['Normal']),
            ],
            [
                Paragraph('<font size="9" color="#8892b0">Total Attacks</font>', self.styles['Normal']),
                Paragraph('<font size="9" color="#8892b0">Unique IPs</font>', self.styles['Normal']),
                Paragraph('<font size="9" color="#8892b0">Blocked IPs</font>', self.styles['Normal']),
                Paragraph('<font size="9" color="#8892b0">Attack Types</font>', self.styles['Normal']),
            ],
        ]
        
        metrics_table = Table(metrics_data, colWidths=[120, 120, 120, 120])
        metrics_table.setStyle(TableStyle([
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 4),
            ('TOPPADDING', (0, 1), (-1, 1), 0),
            ('BOTTOMPADDING', (0, 1), (-1, 1), 12),
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8f9fa')),
            ('ROUNDEDCORNERS', [5, 5, 5, 5]),
        ]))
        
        elements.append(metrics_table)
        elements.append(Spacer(1, 15))
        
        # Attack types summary
        elements.append(Paragraph('Attack Type Breakdown', self.styles['SubSection']))
        
        type_data = [['Type', 'Count', 'Percentage']]
        for attack_type, count in sorted(type_counts.items(), key=lambda x: x[1], reverse=True):
            pct = (count / total_attacks * 100) if total_attacks > 0 else 0
            type_data.append([attack_type, f'{count:,}', f'{pct:.1f}%'])
        
        type_table = Table(type_data, colWidths=[150, 100, 100])
        type_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), COLORS['primary']),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('ALIGN', (1, 0), (-1, -1), 'CENTER'),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ]))
        
        elements.append(type_table)
        elements.append(Spacer(1, 15))
        
        # Top countries
        elements.append(Paragraph('Top Attacking Countries', self.styles['SubSection']))
        
        country_data = [['Country', 'Attacks', 'Percentage']]
        for country, count in top_countries:
            pct = (count / total_attacks * 100) if total_attacks > 0 else 0
            country_data.append([country, f'{count:,}', f'{pct:.1f}%'])
        
        country_table = Table(country_data, colWidths=[150, 100, 100])
        country_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), COLORS['success']),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('ALIGN', (1, 0), (-1, -1), 'CENTER'),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ]))
        
        elements.append(country_table)
        
        return elements
    
    def _create_rule_breakdown_section(self):
        """
        Create the per-rule activity breakdown section.
        
        Shows two counters per rule sourced from the engine's per-rule split
        statistics: **Matched** (every rule match, including rate-limited
        packets; a packet is counted once, by the first matching rule) and
        **Logged** (events that passed rate limiting and were actually
        emitted). **Suppressed** is the difference - how much of each
        rule's traffic rate limiting held back.
        """
        elements = []
        
        elements.append(Paragraph('Detection Rule Activity', self.styles['SectionHeader']))
        elements.append(HRFlowable(width='100%', thickness=1, color=COLORS['warning'], spaceAfter=10))
        
        if not self.rule_stats:
            elements.append(Paragraph(
                'No detection rules fired during this session.',
                self.styles['Normal']
            ))
            return elements
        
        total = sum(s['matched'] for s in self.rule_stats.values())
        sorted_rules = sorted(
            self.rule_stats.items(), key=lambda x: x[1]['matched'], reverse=True
        )
        
        # Table: Rule | Matched | Logged | Suppressed
        table_data = [['Rule', 'Matched', 'Logged', 'Suppressed']]
        for attack_type, stats in sorted_rules:
            matched = stats['matched']
            logged = stats['logged']
            suppressed = max(matched - logged, 0)
            table_data.append([attack_type, f'{matched:,}', f'{logged:,}', f'{suppressed:,}'])
        
        table = Table(table_data, colWidths=[180, 90, 90, 110])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), COLORS['warning']),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('ALIGN', (1, 0), (-1, -1), 'CENTER'),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ]))
        
        elements.append(table)
        elements.append(Spacer(1, 10))
        elements.append(Paragraph(
            '<i>Matched = every rule match (first-match-wins, including '
            'rate-limited packets). Logged = events actually emitted after '
            'rate limiting. Suppressed = Matched - Logged.</i>',
            self.styles['SmallText']
        ))
        
        return elements
    
    def _create_top_attackers_section(self):
        """Create top attackers table section."""
        elements = []
        
        elements.append(Paragraph('Top Attackers', self.styles['SectionHeader']))
        elements.append(HRFlowable(width='100%', thickness=1, color=COLORS['primary'], spaceAfter=10))
        
        # Sort by count
        sorted_ips = sorted(self.attackers.items(), key=lambda x: x[1]['count'], reverse=True)[:20]
        
        if not sorted_ips:
            elements.append(Paragraph('No attack data available.', self.styles['Normal']))
            return elements
        
        # Table header
        table_data = [['Rank', 'IP Address', 'Type', 'Country', 'Port', 'Count']]
        
        for rank, (ip, data) in enumerate(sorted_ips, 1):
            table_data.append([
                str(rank),
                ip,
                data.get('attack_type', 'Unknown'),
                data.get('country', 'Unknown'),
                str(data.get('port', 'N/A')),
                f"{data['count']:,}",
            ])
        
        table = Table(table_data, colWidths=[40, 100, 80, 80, 50, 60])
        
        style_commands = [
            ('BACKGROUND', (0, 0), (-1, 0), COLORS['dark']),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 9),
            ('FONTSIZE', (0, 1), (-1, -1), 8),
            ('ALIGN', (0, 0), (0, -1), 'CENTER'),
            ('ALIGN', (-1, 0), (-1, -1), 'RIGHT'),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ]
        
        # Highlight top 3
        for i in range(1, min(4, len(table_data))):
            style_commands.append(('FONTNAME', (0, i), (-1, i), 'Helvetica-Bold'))
            if i == 1:
                style_commands.append(('TEXTCOLOR', (-1, i), (-1, i), COLORS['danger']))
            elif i == 2:
                style_commands.append(('TEXTCOLOR', (-1, i), (-1, i), COLORS['warning']))
            elif i == 3:
                style_commands.append(('TEXTCOLOR', (-1, i), (-1, i), COLORS['primary']))
        
        table.setStyle(TableStyle(style_commands))
        elements.append(table)
        
        return elements
    
    def _create_charts_section(self):
        """Create charts section."""
        elements = []
        
        elements.append(Paragraph('Visual Analysis', self.styles['SectionHeader']))
        elements.append(HRFlowable(width='100%', thickness=1, color=COLORS['primary'], spaceAfter=10))
        
        # Top IPs chart
        elements.append(Paragraph('Top Attacking IPs', self.styles['SubSection']))
        ip_chart = create_top_ips_chart(self.attackers)
        if ip_chart:
            elements.append(ip_chart)
        elements.append(Spacer(1, 15))
        
        # Country pie chart
        elements.append(Paragraph('Country Distribution', self.styles['SubSection']))
        country_chart = create_country_pie(self.attackers)
        if country_chart:
            elements.append(country_chart)
        elements.append(Spacer(1, 15))
        
        # Port bar chart
        elements.append(Paragraph('Port Distribution', self.styles['SubSection']))
        port_chart = create_port_bar_chart(self.attackers)
        if port_chart:
            elements.append(port_chart)
        
        return elements
    
    def _create_attack_log_section(self):
        """Create attack log section."""
        elements = []
        
        elements.append(Paragraph('Attack Log', self.styles['SectionHeader']))
        elements.append(HRFlowable(width='100%', thickness=1, color=COLORS['primary'], spaceAfter=10))
        
        # Sort attackers by count for log display
        sorted_ips = sorted(self.attackers.items(), key=lambda x: x[1]['count'], reverse=True)
        
        if not sorted_ips:
            elements.append(Paragraph('No attack log entries available.', self.styles['Normal']))
            return elements
        
        # Table
        table_data = [['Timestamp', 'IP', 'Type', 'Country', 'Port', 'Count']]
        
        for ip, data in sorted_ips[:50]:  # Limit to top 50
            table_data.append([
                data.get('timestamp', 'N/A'),
                ip,
                data.get('attack_type', 'Unknown'),
                data.get('country', 'Unknown'),
                str(data.get('port', 'N/A')),
                str(data['count']),
            ])
        
        table = Table(table_data, colWidths=[90, 90, 70, 70, 40, 50])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), COLORS['primary']),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 8),
            ('FONTSIZE', (0, 1), (-1, -1), 7),
            ('ALIGN', (-1, 0), (-1, -1), 'RIGHT'),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        
        elements.append(table)
        
        if len(sorted_ips) > 50:
            elements.append(Spacer(1, 10))
            elements.append(Paragraph(
                f'<i>Showing top 50 of {len(sorted_ips)} total attackers</i>',
                self.styles['SmallText']
            ))
        
        return elements
    
    def _create_blocked_ips_section(self):
        """Create blocked IPs section."""
        elements = []
        
        elements.append(Paragraph('Blocked IPs', self.styles['SectionHeader']))
        elements.append(HRFlowable(width='100%', thickness=1, color=COLORS['danger'], spaceAfter=10))
        
        if not self.blocked_ips:
            elements.append(Paragraph('No IPs have been blocked.', self.styles['Normal']))
            return elements
        
        # Display blocked IPs in a table
        blocked_list = sorted(self.blocked_ips)
        table_data = [['IP Address', 'Status']]
        
        for ip in blocked_list[:30]:  # Limit display
            table_data.append([ip, '🔴 Blocked'])
        
        table = Table(table_data, colWidths=[200, 100])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), COLORS['danger']),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#fff5f5')]),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ]))
        
        elements.append(table)
        
        if len(blocked_list) > 30:
            elements.append(Spacer(1, 10))
            elements.append(Paragraph(
                f'<i>Showing 30 of {len(blocked_list)} total blocked IPs</i>',
                self.styles['SmallText']
            ))
        
        return elements
    
    def _create_historical_section(self):
        """
        Create historical attack data section from the persistent store.
        Shows all-time stats: top attackers, country/type breakdown, timeline.
        """
        elements = []
        
        elements.append(Paragraph('Historical Attack Data', self.styles['SectionHeader']))
        elements.append(HRFlowable(width='100%', thickness=1, color=COLORS['purple'], spaceAfter=10))
        
        try:
            # Overall stats
            total = self.store.total_attacks()
            unique = self.store.unique_ips()
            top_attackers = self.store.get_top_attackers(limit=15)
            countries = self.store.attacks_by_country()
            types = self.store.attack_type_breakdown()
            timeline = self.store.timeline(granularity='day')
        except Exception as e:
            elements.append(Paragraph(
                f'Could not load historical data: {e}',
                self.styles['Normal']
            ))
            return elements
        
        # Summary metrics
        metrics_data = [
            [
                Paragraph(f'<font size="24"><b>{total:,}</b></font>', self.styles['Normal']),
                Paragraph(f'<font size="24"><b>{unique}</b></font>', self.styles['Normal']),
            ],
            [
                Paragraph('<font size="9" color="#8892b0">Historical Attacks (All Time)</font>', self.styles['Normal']),
                Paragraph('<font size="9" color="#8892b0">Historical Unique IPs</font>', self.styles['Normal']),
            ],
        ]
        
        metrics_table = Table(metrics_data, colWidths=[200, 200])
        metrics_table.setStyle(TableStyle([
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 4),
            ('TOPPADDING', (0, 1), (-1, 1), 0),
            ('BOTTOMPADDING', (0, 1), (-1, 1), 12),
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8f9fa')),
            ('ROUNDEDCORNERS', [5, 5, 5, 5]),
        ]))
        
        elements.append(metrics_table)
        elements.append(Spacer(1, 15))
        
        # Top historical attackers
        if top_attackers:
            elements.append(Paragraph('Top Historical Attackers', self.styles['SubSection']))
            table_data = [['IP Address', 'Type', 'Country', 'Attacks', 'Last Seen']]
            for entry in top_attackers:
                table_data.append([
                    entry.get('ip', 'N/A'),
                    entry.get('attack_type', 'Unknown'),
                    entry.get('country', 'Unknown'),
                    f"{entry.get('count', 0):,}",
                    entry.get('last_seen', 'N/A'),
                ])
            
            table = Table(table_data, colWidths=[90, 70, 70, 60, 90])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), COLORS['dark']),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 9),
                ('FONTSIZE', (0, 1), (-1, -1), 8),
                ('ALIGN', (3, 0), (3, -1), 'RIGHT'),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
                ('TOPPADDING', (0, 0), (-1, -1), 5),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
            ]))
            elements.append(table)
            elements.append(Spacer(1, 15))
        
        # Type breakdown
        if types:
            elements.append(Paragraph('Historical Attack Type Breakdown', self.styles['SubSection']))
            type_data = [['Type', 'Count', 'Percentage']]
            for entry in types:
                pct = (entry['count'] / total * 100) if total > 0 else 0
                type_data.append([entry['attack_type'], f"{entry['count']:,}", f'{pct:.1f}%'])
            
            type_table = Table(type_data, colWidths=[150, 100, 100])
            type_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), COLORS['primary']),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('ALIGN', (1, 0), (-1, -1), 'CENTER'),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
                ('TOPPADDING', (0, 0), (-1, -1), 6),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ]))
            elements.append(type_table)
            elements.append(Spacer(1, 15))
        
        # Country breakdown
        if countries:
            elements.append(Paragraph('Historical Country Distribution', self.styles['SubSection']))
            country_data = [['Country', 'Attacks']]
            for entry in countries[:10]:
                country_data.append([entry['country'], f"{entry['count']:,}"])
            
            country_table = Table(country_data, colWidths=[200, 150])
            country_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), COLORS['success']),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('ALIGN', (1, 0), (-1, -1), 'CENTER'),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
                ('TOPPADDING', (0, 0), (-1, -1), 6),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ]))
            elements.append(country_table)
            elements.append(Spacer(1, 15))
        
        # Timeline summary
        if timeline:
            elements.append(Paragraph('Attack Timeline (Per Day)', self.styles['SubSection']))
            timeline_data = [['Date', 'Attacks']]
            for entry in timeline[-15:]:  # Show last 15 days
                timeline_data.append([entry['bucket'], f"{entry['count']:,}"])
            
            timeline_table = Table(timeline_data, colWidths=[200, 150])
            timeline_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), COLORS['warning']),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('ALIGN', (1, 0), (-1, -1), 'CENTER'),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
                ('TOPPADDING', (0, 0), (-1, -1), 6),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ]))
            elements.append(timeline_table)
        
        return elements
    
    def _create_recommendations_section(self):
        """Create recommendations section."""
        elements = []
        
        elements.append(Paragraph('Recommendations', self.styles['SectionHeader']))
        elements.append(HRFlowable(width='100%', thickness=1, color=COLORS['success'], spaceAfter=10))
        
        recommendations = [
            ('Review Blocked IPs', 'Regularly review the blocked IP list to ensure legitimate traffic is not being blocked.'),
            ('Update Whitelist', 'Keep the exclusion list updated with known safe IPs (CDNs, monitoring services).'),
            ('Monitor Patterns', 'Watch for unusual attack patterns that may indicate new threat vectors.'),
            ('Backup Configuration', 'Export and backup your whitelist and blocked IP configurations regularly.'),
            ('Update GeoIP Database', 'Keep the GeoLite2 database updated for accurate geolocation.'),
            ('Review Firewall Rules', 'Periodically review Windows Firewall rules to remove outdated entries.'),
        ]
        
        for title, description in recommendations:
            elements.append(Paragraph(
                f'<b>• {title}</b>: {description}',
                self.styles['Normal']
            ))
            elements.append(Spacer(1, 6))
        
        # Footer
        elements.append(Spacer(1, 30))
        elements.append(HRFlowable(width='100%', thickness=1, color=COLORS['muted'], spaceAfter=10))
        elements.append(Paragraph(
            f'<i>Report generated by Anti-DDoS System v2.1 — {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</i>',
            self.styles['SmallText']
        ))
        
        return elements


# =============================================================================
# Convenience Function
# =============================================================================
def generate_attack_report(attackers, blocked_ips, ignored_ips, filepath=None, store=None, rule_counts=None, rule_stats=None):
    """
    Generate a PDF attack report.
    
    Args:
        attackers: dict of {ip: attack_data}
        blocked_ips: set of blocked IPs
        ignored_ips: set of ignored IPs
        filepath: output file path (default: antiddos_report_YYYYMMDD_HHMMSS.pdf)
        store: optional AttackStore to include historical attack data
        rule_counts: optional flat dict of {attack_type: events matched}
            (legacy; superseded by rule_stats when both are given)
        rule_stats: optional dict of {attack_type: {'matched': n, 'logged': m}}
            from the engine's per-rule split counters (Detection Rule Activity
            section shows Matched / Logged / Suppressed)
    
    Returns:
        Path to generated PDF file
    """
    if filepath is None:
        timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
        filepath = f'antiddos_report_{timestamp}.pdf'
    
    generator = AttackReportGenerator(
        attackers, blocked_ips, ignored_ips, store=store,
        rule_counts=rule_counts, rule_stats=rule_stats,
    )
    return generator.generate(filepath)


# =============================================================================
# Standalone Test
# =============================================================================
if __name__ == '__main__':
    # Test with sample data
    test_attackers = {
        '192.168.1.100': {'count': 150, 'country': 'China', 'port': 80, 'attack_type': 'SYN Flood', 'timestamp': '2026-08-06 19:30:00'},
        '10.0.0.50': {'count': 120, 'country': 'Russia', 'port': 443, 'attack_type': 'UDP Flood', 'timestamp': '2026-08-06 19:25:00'},
        '172.16.0.25': {'count': 80, 'country': 'USA', 'port': 22, 'attack_type': 'ICMP Flood', 'timestamp': '2026-08-06 19:20:00'},
        '203.0.113.5': {'count': 60, 'country': 'Germany', 'port': 80, 'attack_type': 'SYN Flood', 'timestamp': '2026-08-06 19:15:00'},
        '198.51.100.10': {'count': 40, 'country': 'Brazil', 'port': 53, 'attack_type': 'UDP Flood', 'timestamp': '2026-08-06 19:10:00'},
    }
    test_blocked = {'192.168.1.100', '10.0.0.50'}
    test_ignored = {'103.21.244.0/22', '104.16.0.0/13'}
    test_rule_counts = {
        'SYN Flood': 150, 'UDP Flood': 120, 'ICMP Flood': 80,
        'HTTP Flood': 35, 'DNS Amplification': 22,
    }
    
    filepath = generate_attack_report(
        test_attackers, test_blocked, test_ignored, rule_counts=test_rule_counts
    )
    print(f'Report generated: {filepath}')
