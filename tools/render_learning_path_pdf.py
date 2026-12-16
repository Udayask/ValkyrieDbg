#!/usr/bin/env python3
"""Render docs/LEARNING_PATH.md to a printable PDF (US Letter) via headless Microsoft Edge.

Usage:
    python tools/render_learning_path_pdf.py [--md docs/LEARNING_PATH.md] [--out docs/LEARNING_PATH.pdf] [--keep-html]

Print adaptations:
  * every <details> answer block is rendered open
  * relative source-file links become plain text (in-document #anchors stay clickable)
  * each Phase / Appendix starts on a new page; pages are numbered in the footer
"""

import argparse
import html
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from markdown_it import MarkdownIt

EDGE_CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]

CSS = r"""
@page {
  size: Letter;
  margin: 0.7in 0.7in 0.75in 0.7in;
  @bottom-center { content: "ValkyrieDbg from the Ground Up  \2014  page " counter(page) " of " counter(pages);
                   font: 8pt "Segoe UI", Arial, sans-serif; color: #777; }
}
@page :first { @bottom-center { content: none; } }
html { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
body { font: 10.3pt/1.45 "Segoe UI", "Helvetica Neue", Arial, sans-serif; color: #1d1d1f; margin: 0; }
h1 { font-size: 26pt; margin: 0.2in 0 0.05in; color: #12355b; }
h1 + h3 { font-size: 13pt; font-weight: 500; color: #555; margin-top: 0; }
h2 { font-size: 17pt; color: #12355b; border-bottom: 2px solid #12355b; padding-bottom: 3pt; margin-top: 0; }
h2.newpage { break-before: page; }
h3 { font-size: 12.5pt; color: #1f4e79; margin-top: 16pt; }
h4 { font-size: 11pt; }
h2, h3, h4 { break-after: avoid; }
p, li { orphans: 3; widows: 3; }
a { color: #1f4e79; text-decoration: none; }
.src { font-family: "Cascadia Mono", Consolas, monospace; font-size: 8.8pt; color: #5a3d00; }
code { font-family: "Cascadia Mono", Consolas, monospace; font-size: 8.8pt;
       background: #f2f2f4; padding: 0 2px; border-radius: 2px; }
pre { font-family: "Cascadia Mono", Consolas, monospace; font-size: 7.9pt; line-height: 1.3;
      background: #f6f7f9; border: 1px solid #dcdfe4; border-left: 3px solid #1f4e79;
      padding: 6pt 8pt; white-space: pre-wrap; overflow-wrap: anywhere; break-inside: avoid; }
pre code { background: none; padding: 0; font-size: inherit; }
table { border-collapse: collapse; width: 100%; margin: 8pt 0; font-size: 9.2pt; break-inside: auto; }
tr { break-inside: avoid; }
th, td { border: 1px solid #cfd4da; padding: 3pt 6pt; vertical-align: top; text-align: left; }
th { background: #e8eef5; }
blockquote { border-left: 4px solid #c8a200; background: #fff9e0; margin: 10pt 0; padding: 4pt 10pt; }
hr { border: none; border-top: 1px solid #ccc; margin: 14pt 0; }
hr:has(+ h2.newpage) { display: none; }
details { border: 1px solid #cfd4da; background: #fafbfc; padding: 4pt 10pt; margin: 10pt 0; break-inside: avoid; }
summary { list-style: none; font-weight: 600; color: #1f4e79; margin-bottom: 4pt; }
summary::-webkit-details-marker { display: none; }
"""


def github_slug(text: str, seen: dict) -> str:
    s = text.strip().lower()
    s = re.sub(r"[^\w\- ]", "", s, flags=re.ASCII)
    s = s.replace(" ", "-")
    n = seen.get(s, 0)
    seen[s] = n + 1
    return s if n == 0 else f"{s}-{n}"


def build_html(md_text: str) -> str:
    # Paper has no collapsible blocks or clickable source links: adjust the wording that says otherwise.
    md_text = md_text.replace("<details>", "<details open>")
    md_text = re.sub(r"<summary><b>Check yourself[^<]*</b></summary>",
                     "<summary><b>Check yourself</b> (questions in italics, each followed by its answer)</summary>",
                     md_text)
    md_text = md_text.replace("The real code, with clickable links to specific lines",
                              "The real code, with file:line references to specific lines")
    md_text = md_text.replace("Questions; answers are hidden in a collapsible block",
                              "Questions, each followed by its answer")
    md = MarkdownIt("commonmark", {"html": True}).enable("table")
    tokens = md.parse(md_text)

    seen: dict = {}
    for i, tok in enumerate(tokens):
        if tok.type == "heading_open":
            inline = tokens[i + 1]
            title = "".join(c.content for c in (inline.children or []) if c.type in ("text", "code_inline"))
            tok.attrSet("id", github_slug(title, seen))
            if tok.tag == "h2" and re.match(r"(Phase \d+|Appendix [A-Z]|Table of contents)", title):
                tok.attrSet("class", "newpage")
        elif tok.type == "inline" and tok.children:
            # Relative source links are meaningless on paper: render their text as plain source refs.
            # Bare line refs like "L627-646" get their file name prepended, since the target is lost on paper.
            new_children = []
            depth_plain = 0
            children = tok.children
            for idx, c in enumerate(children):
                if c.type == "link_open":
                    href = c.attrGet("href") or ""
                    if href.startswith("#"):
                        new_children.append(c)
                    else:
                        depth_plain += 1
                        nxt = children[idx + 1] if idx + 1 < len(children) else None
                        if nxt is not None and nxt.type == "text" and re.fullmatch(r"L\d+(-\d+)?", nxt.content):
                            fname = href.split("#", 1)[0].rsplit("/", 1)[-1]
                            nxt.content = f"{fname}:{nxt.content[1:]}"
                        c.type, c.tag = "html_inline", ""
                        c.content = '<span class="src">'
                        new_children.append(c)
                    continue
                if c.type == "link_close" and depth_plain > 0:
                    depth_plain -= 1
                    c.type, c.tag = "html_inline", ""
                    c.content = "</span>"
                    new_children.append(c)
                    continue
                new_children.append(c)
            tok.children = new_children

    body = md.renderer.render(tokens, md.options, {})
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        "<title>ValkyrieDbg from the Ground Up</title>"
        f"<style>{CSS}</style></head><body>{body}</body></html>"
    )


def find_edge() -> str:
    for p in EDGE_CANDIDATES:
        if os.path.exists(p):
            return p
    sys.exit("Microsoft Edge not found; install it or add its path to EDGE_CANDIDATES.")


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser()
    ap.add_argument("--md", default=str(root / "docs" / "LEARNING_PATH.md"))
    ap.add_argument("--out", default=str(root / "docs" / "LEARNING_PATH.pdf"))
    ap.add_argument("--keep-html", action="store_true", help="also write the intermediate HTML next to the PDF")
    args = ap.parse_args()

    html_text = build_html(Path(args.md).read_text(encoding="utf-8"))
    out = Path(args.out).resolve()

    with tempfile.TemporaryDirectory() as td:
        html_path = Path(td) / "learning_path.html"
        html_path.write_text(html_text, encoding="utf-8")
        cmd = [
            find_edge(), "--headless", "--disable-gpu", "--no-pdf-header-footer",
            f"--user-data-dir={Path(td) / 'edge-profile'}",
            f"--print-to-pdf={out}", html_path.as_uri(),
        ]
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180)
        if args.keep_html:
            out.with_suffix(".html").write_text(html_text, encoding="utf-8")

    if not out.exists() or out.stat().st_size == 0:
        print(f"PDF was not produced: {out}", file=sys.stderr)
        return 1
    print(f"wrote {out} ({out.stat().st_size // 1024} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
