#!/usr/bin/env python3
"""Render colored terminal output (ANSI) as an SVG terminal window.

Used for the README screenshots:

    kemtrail scan ... --color always > out.ansi
    python3 scripts/terminal-svg.py out.ansi docs/images/scan.svg --command "kemtrail scan ..."

No dependencies. Handles the SGR codes KEMtrail emits: reset, bold, dim, red,
green, yellow, cyan and gray.
"""

import argparse
import re
from xml.sax.saxutils import escape

FG = "#c9d1d9"
COLORS = {"31": "#ff7b72", "32": "#3fb950", "33": "#e3b341", "36": "#56d4dd", "90": "#8b949e"}
FONT = "ui-monospace, 'SF Mono', Menlo, Consolas, 'DejaVu Sans Mono', 'Liberation Mono', monospace"
SIZE = 13  # px
CHAR_W = SIZE * 0.6  # typical monospace advance
LINE_H = SIZE * 1.5
MARGIN, BAR, PAD_X, PAD_Y = 20, 34, 22, 16


def parse(line: str):
    """Split a line into (text, style) runs."""
    runs, style, pos = [], frozenset(), 0
    for m in re.finditer(r"\x1b\[([0-9;]*)m", line):
        if m.start() > pos:
            runs.append((line[pos : m.start()], style))
        pos = m.end()
        codes = (m.group(1) or "0").split(";")
        for c in codes:
            style = frozenset() if c in ("0", "") else style | {c}
    if pos < len(line):
        runs.append((line[pos:], style))
    return runs


def tspan(text: str, style) -> str:
    attrs = []
    for code, color in COLORS.items():
        if code in style:
            attrs.append(f'fill="{color}"')
    if "1" in style:
        attrs.append('font-weight="700"')
    if "2" in style:
        attrs.append('fill-opacity="0.6"')
    body = escape(text)
    return f"<tspan {' '.join(attrs)}>{body}</tspan>" if attrs else body


def render(lines, title: str) -> str:
    cols = max((sum(len(t) for t, _ in parse(l)) for l in lines), default=0)
    win_w = round(cols * CHAR_W + 2 * PAD_X)
    win_h = round(BAR + PAD_Y * 2 + len(lines) * LINE_H)
    w, h = win_w + 2 * MARGIN, win_h + 2 * MARGIN
    x0, y0 = MARGIN, MARGIN
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
        '<defs><filter id="s" x="-10%" y="-10%" width="120%" height="130%">'
        '<feDropShadow dx="0" dy="6" stdDeviation="8" flood-color="#000" flood-opacity="0.3"/></filter>'
        f'<clipPath id="c"><rect x="{x0}" y="{y0}" width="{win_w}" height="{win_h}" rx="10"/></clipPath></defs>',
        f'<rect x="{x0}" y="{y0}" width="{win_w}" height="{win_h}" rx="10" fill="#0d1117" filter="url(#s)"/>',
        f'<g clip-path="url(#c)"><rect x="{x0}" y="{y0}" width="{win_w}" height="{BAR}" fill="#161b22"/>'
        f'<line x1="{x0}" y1="{y0 + BAR}" x2="{x0 + win_w}" y2="{y0 + BAR}" stroke="#30363d"/></g>',
        f'<rect x="{x0 + 0.5}" y="{y0 + 0.5}" width="{win_w - 1}" height="{win_h - 1}" rx="10" fill="none" stroke="#30363d"/>',
    ]
    for i, color in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
        out.append(f'<circle cx="{x0 + 20 + i * 20}" cy="{y0 + BAR / 2}" r="6" fill="{color}"/>')
    out.append(
        f'<text x="{x0 + win_w / 2}" y="{y0 + BAR / 2 + 4}" text-anchor="middle" fill="#8b949e" '
        f'font-family="-apple-system, \'Segoe UI\', Helvetica, Arial, sans-serif" font-size="12">{escape(title)}</text>'
    )
    out.append(f'<g font-family="{FONT}" font-size="{SIZE}" fill="{FG}">')
    for n, line in enumerate(lines):
        y = y0 + BAR + PAD_Y + (n + 1) * LINE_H - LINE_H * 0.3
        spans = "".join(tspan(t, s) for t, s in parse(line))
        out.append(f'<text x="{x0 + PAD_X}" y="{y:.1f}" xml:space="preserve">{spans}</text>')
    out.append("</g></svg>")
    return "\n".join(out) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("input", help="file with ANSI-colored output")
    ap.add_argument("output", help="SVG to write")
    ap.add_argument("--command", help="command line to show above the output")
    ap.add_argument("--title", default="Terminal", help="window title")
    a = ap.parse_args()
    lines = open(a.input, encoding="utf-8").read().rstrip("\n").split("\n")
    if a.command:
        lines.insert(0, f"\x1b[32m$\x1b[0m {a.command}")
    with open(a.output, "w", encoding="utf-8") as f:
        f.write(render(lines, a.title))
    print(f"{a.output}: {len(lines)} lines")


if __name__ == "__main__":
    main()
