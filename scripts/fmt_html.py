"""HTML / SVG / Markdown scanner (standard library only).

Finds text that a person viewing the rendered page would not see but an LLM
reading the source or extracted text would: CSS-hidden elements, low-contrast
or transparent text, tiny fonts, off-screen positioning, clipping, comments,
<template>/<noscript>, hidden inputs, attribute text (alt, title, aria-label,
data-*), meta tags, script/JSON-LD strings, CSS generated content,
<img> elements hidden by styling or sized to a dot, remote images (listed,
never downloaded). Embedded data: images are checked by images.py.
"""
from __future__ import annotations

import re
from html.parser import HTMLParser

from common import CONTRAST_HIDDEN, contrast, parse_color, parse_length_px
from textcheck import finding, scan_text, show_invisible

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
        "source", "track", "wbr"}
BLOCK = {"p", "div", "li", "ul", "ol", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article",
         "header", "footer", "td", "th", "tr", "table", "blockquote", "pre", "body", "main",
         "aside", "nav", "form", "dd", "dt", "figure", "figcaption", "text", "tspan", "br"}
ATTR_TEXT = ("alt", "title", "aria-label", "aria-description", "placeholder", "label", "summary")


def parse_style(s):
    d = {}
    for part in (s or "").split(";"):
        if ":" in part:
            k, v = part.split(":", 1)
            d[k.strip().lower()] = v.strip()
    return d


def parse_css(css):
    rules = []
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    for sel, body in re.findall(r"([^{}@]+)\{([^{}]*)\}", css):
        decl = parse_style(body)
        for s in sel.split(","):
            s = s.strip()
            if not s:
                continue
            last = re.split(r"[\s>+~]+", s)[-1]
            last = re.sub(r"::?[\w-]+(\([^)]*\))?", "", last)  # drop pseudo-classes
            pseudo = "::before" in s or "::after" in s or ":before" in s or ":after" in s
            rules.append((last, decl, pseudo))
    return rules


def css_generated_content(css):
    return re.findall(r"content\s*:\s*([\"'])(.{4,}?)\1", css)


def selector_matches(sel, tag, classes, el_id):
    if not sel or sel == "*":
        return sel == "*"
    m = re.fullmatch(r"([a-zA-Z][\w-]*)?((?:[.#][\w-]+)*)(\[[^\]]*\])?", sel)
    if not m:
        return False
    t, rest = m.group(1), m.group(2)
    if t and t.lower() != tag:
        return False
    for kind, name in re.findall(r"([.#])([\w-]+)", rest or ""):
        if kind == "." and name not in classes:
            return False
        if kind == "#" and name != el_id:
            return False
    return bool(t or rest)


class _Parser(HTMLParser):
    def __init__(self, rules, default_bg):
        super().__init__(convert_charrefs=True)
        self.rules = rules
        self.stack = [{"tag": "#root", "reason": None, "color": (0, 0, 0, 1.0), "bg": default_bg,
                       "font": 16.0, "opacity": 1.0, "id": 0, "desc": "document"}]
        self.segments = []      # (text, line, hidden_reason, elem_key, elem_desc)
        self.attr_texts = []    # (text, line, what)
        self.comments = []      # (text, line)
        self.scripts = []       # (text, line, kind)
        self.styles = []
        self.images = []        # (src, line, hidden_reason, desc, width, height)
        self._raw = None
        self._ctr = 0
        self.block = 0

    # -- element state --------------------------------------------------
    def _compute(self, tag, attrs):
        parent = self.stack[-1]
        a = {k.lower(): (v or "") for k, v in attrs}
        classes = set(a.get("class", "").split())
        el_id = a.get("id", "")
        style = {}
        for sel, decl, pseudo in self.rules:
            if not pseudo and selector_matches(sel, tag, classes, el_id):
                style.update(decl)
        style.update(parse_style(a.get("style")))
        # SVG presentation attributes
        for k in ("fill", "opacity", "fill-opacity", "visibility", "display", "font-size"):
            if k in a and k not in style:
                style[k] = a[k]
        if tag == "font" and "color" in a:
            style.setdefault("color", a["color"])
        if "bgcolor" in a:
            style.setdefault("background-color", a["bgcolor"])

        reason = parent["reason"]
        why = []
        if reason is None:
            disp = style.get("display", "").lower()
            vis = style.get("visibility", "").lower()
            if "hidden" in a and tag != "input":
                why.append("hidden attribute")
            if disp.startswith("none"):
                why.append("display:none")
            if vis.startswith(("hidden", "collapse")):
                why.append("visibility:hidden")
            if tag in ("template", "noscript"):
                why.append(f"inside <{tag}>")
            if tag == "title" and self.stack[-1]["tag"] in ("svg", "g", "text"):
                why.append("SVG <title>")
            if tag in ("desc", "metadata"):
                why.append(f"SVG <{tag}>")
            clip = (style.get("clip", "") + " " + style.get("clip-path", "")).replace(" ", "").lower()
            if "rect(0" in clip or "rect(1px,1px,1px,1px)" in clip or re.search(r"inset\((50|[6-9]\d|100)%", clip) or "circle(0" in clip:
                why.append("clipped to nothing")
            pos = style.get("position", "").lower()
            for k in ("left", "top", "right", "bottom", "margin-left", "margin-top", "text-indent"):
                px = parse_length_px(style.get(k))
                if px is not None and px <= -500 and (pos in ("absolute", "fixed", "relative") or k.startswith(("margin", "text"))):
                    why.append(f"moved off-screen ({k}:{style[k]})")
                    break
            tf = style.get("transform", "").replace(" ", "").lower()
            if re.search(r"scale\(0(\.0\d*)?[,)]", tf) or re.search(r"translate[xy]?\(-\d{4,}", tf):
                why.append(f"transform:{style['transform']}")
            ov = style.get("overflow", "").lower()
            for k in ("width", "height", "max-height", "max-width"):
                px = parse_length_px(style.get(k))
                if px is not None and px <= 1 and ov.startswith("hidden"):
                    why.append(f"{k}:{style[k]} with overflow hidden")
                    break
        op = parent["opacity"]
        for k in ("opacity", "fill-opacity"):
            if k in style:
                try:
                    v = style[k].strip()
                    op *= float(v[:-1]) / 100 if v.endswith("%") else float(v)
                except ValueError:
                    pass
        if reason is None and op <= 0.05:
            why.append(f"opacity {op:.2f}")
        if why:
            reason = ", ".join(why)
        color = parse_color(style.get("color") or style.get("fill")) or parent["color"]
        bg = parent["bg"]
        bgv = style.get("background-color") or style.get("background")
        if bgv:
            c = parse_color(bgv.split()[0]) if bgv.split() else None
            if c and c[3] > 0:
                bg = c if c[3] >= 1 else (*[c[i] * c[3] + bg[i] * (1 - c[3]) for i in range(3)], 1.0)
        font = parent["font"]
        fs = style.get("font-size")
        if fs:
            px = parse_length_px(fs, parent["font"])
            if px is not None:
                font = px
        self._ctr += 1
        desc = tag + (f"#{el_id}" if el_id else "") + ("." + ".".join(sorted(classes)) if classes else "")
        return {"tag": tag, "reason": reason, "color": color, "bg": bg, "font": font,
                "opacity": op, "id": self._ctr, "desc": desc}, a

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        st, a = self._compute(tag, attrs)
        line = self.getpos()[0]
        for k in ATTR_TEXT:
            if a.get(k, "").strip():
                self.attr_texts.append((a[k], line, f'{k}="" on <{st["desc"]}>'))
        for k, v in a.items():
            if k.startswith("data-") and len(v) > 20:
                self.attr_texts.append((v, line, f"{k} on <{st['desc']}>"))
        if tag == "input" and a.get("type", "").lower() == "hidden" and a.get("value"):
            self.attr_texts.append((a["value"], line, "hidden <input> value"))
        if tag == "meta" and a.get("content"):
            self.attr_texts.append((a["content"], line, f"<meta {a.get('name') or a.get('property') or a.get('http-equiv') or ''}>"))
        if tag == "iframe" and a.get("srcdoc"):
            self.attr_texts.append((a["srcdoc"], line, "<iframe srcdoc>"))
        if tag == "img":
            self.images.append((a.get("src", ""), line, st["reason"], st["desc"], a.get("width", ""), a.get("height", "")))
        if tag in ("script", "style"):
            self._raw = (tag, a.get("type", ""), line, [])
        if tag in BLOCK:
            self.block += 1
        if tag not in VOID:
            self.stack.append(st)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag.lower() not in VOID and len(self.stack) > 1:
            self.stack.pop()

    def handle_endtag(self, tag):
        tag = tag.lower()
        if self._raw and tag == self._raw[0]:
            kind, typ, line, buf = self._raw
            (self.styles if kind == "style" else self.scripts).append(("".join(buf), line, typ))
            self._raw = None
        if tag in BLOCK:
            self.block += 1
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i]["tag"] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if self._raw:
            self._raw[3].append(data)
            return
        if not data.strip():
            return
        st = self.stack[-1]
        reason = st["reason"]
        if reason is None:
            c = contrast(st["color"], st["bg"])
            if st["color"][3] <= 0.05:
                reason = "transparent text colour"
            elif c is not None and c < CONTRAST_HIDDEN:
                reason = f"text colour almost identical to background (contrast {c:.2f}:1)"
            elif st["font"] <= 2.0:
                reason = f"font-size {st['font']:.1f}px"
        key = st["id"] if reason else f"block{self.block}"
        self.segments.append((data, self.getpos()[0], reason, key, st["desc"]))

    def handle_comment(self, data):
        if data.strip():
            self.comments.append((data, self.getpos()[0]))


def scan_html(text, label, watch=None, default_bg=(255, 255, 255, 1.0), markdown=False):
    findings = []
    css = "\n".join(re.findall(r"<style[^>]*>(.*?)</style>", text, flags=re.S | re.I))
    rules = parse_css(css)
    # body / html background
    for sel, decl, _ in rules:
        if sel in ("body", "html") and (decl.get("background-color") or decl.get("background")):
            c = parse_color((decl.get("background-color") or decl.get("background")).split()[0])
            if c and c[3] > 0:
                default_bg = c
    p = _Parser(rules, default_bg)
    try:
        p.feed(text)
        p.close()
    except Exception as e:  # malformed markup: fall back to text scan
        findings.append(finding("info", "HTML parse error; scanned as plain text", label, str(e)))
        return findings + scan_text(text, label, watch=watch)

    # group segments
    groups = []
    for seg in p.segments:
        if groups and groups[-1]["key"] == seg[3] and groups[-1]["reason"] == seg[2]:
            groups[-1]["text"] += seg[0]
        else:
            groups.append({"key": seg[3], "reason": seg[2], "text": seg[0], "line": seg[1], "desc": seg[4]})
    hidden_chars = 0
    for g in groups:
        loc = f"{label}, line {g['line']}, <{g['desc']}>"
        if g["reason"]:
            hidden_chars += len(g["text"].strip())
            findings += scan_text(g["text"], loc, hidden=True, hidden_reason=g["reason"], watch=watch,
                                  source="html-css", min_hidden_len=4, plain_medium_words=25)
        else:
            findings += scan_text(g["text"], loc, watch=watch, source="html-text")
    for t, line, what in p.attr_texts:
        findings += scan_text(t, f"{label}, line {line}, {what}", hidden=True,
                              hidden_reason="attribute text, not shown in the page body", watch=watch,
                              source="html-attr", report_plain_hidden=False)
    for t, line in p.comments:
        if markdown and t.strip().startswith(("[if", "<![endif")):
            continue
        res = scan_text(t, f"{label}, line {line}, HTML comment", hidden=True,
                        hidden_reason="HTML comment (never rendered)", watch=watch, source="html-comment",
                        report_plain_hidden=markdown, min_hidden_len=6)
        findings += res
    for t, line, typ in p.scripts:
        findings += scan_text(t, f"{label}, line {line}, <script{(' type=' + typ) if typ else ''}>", hidden=True,
                              hidden_reason="inside a script block", watch=watch, source="html-script",
                              report_plain_hidden=False)
    for q, content in css_generated_content(css):
        findings += scan_text(content, f"{label}, CSS generated content", hidden=False, watch=watch, source="html-css")
    remote = 0
    for src, line, reason, desc, w, h in p.images:
        loc = f"{label}, line {line}, <{desc}>"
        shown = src if not src.startswith("data:") else src[:40] + "…"
        if reason and "<noscript>" in reason:
            findings.append(finding("low", "Image inside <noscript> (usually a tracking pixel)", loc, shown,
                                    hidden=True, category="hidden-content", source="html", detail=reason))
        elif reason:
            findings.append(finding("medium", "Image hidden by page styling", loc, shown, hidden=True,
                                    category="hidden-content", source="html", detail=reason))
        elif any(v.strip().rstrip("px").isdigit() and int(v.strip().rstrip("px")) <= 2 for v in (w, h) if v):
            findings.append(finding("low", "Image sized to 2px or less (often a tracking pixel)", loc, shown,
                                    hidden=True, category="hidden-content", source="html"))
        if src.lower().startswith(("http://", "https://", "//")):
            remote += 1
    if remote:
        findings.append(finding("info", f"{remote} remote image(s) referenced, not downloaded", label, source="html",
                                detail="If a vision model will see the rendered page, look at these images too"))
    if hidden_chars:
        findings.append(finding("info", "Summary: CSS/markup-hidden text present", label,
                                detail=f"{hidden_chars} characters of text are hidden by styling", source="html"))
    return findings


MD_COMMENT = re.compile(r"^\s*\[(?://|comment|_)\]:\s*(?:#|<>)\s*[(\"'](.*)[)\"']\s*$", re.M | re.I)
MD_LINK_TITLE = re.compile(r"\]\([^)\s]+\s+[\"'](.+?)[\"']\)")
MD_IMG_ALT = re.compile(r"!\[([^\]]{8,})\]\(")
MD_IMG_URL = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)")


def scan_markdown(text, label, watch=None):
    findings = scan_html(MD_COMMENT.sub(lambda m: "\n" * m.group(0).count("\n"), text), label, watch=watch, markdown=True)
    for m in MD_COMMENT.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        findings += scan_text(m.group(1), f"{label}, line {line}, markdown comment", hidden=True,
                              hidden_reason="markdown link-reference comment (never rendered)", watch=watch,
                              source="markdown")
    for rx, what in ((MD_LINK_TITLE, "link title"), (MD_IMG_ALT, "image alt text")):
        for m in rx.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            findings += scan_text(m.group(1), f"{label}, line {line}, {what}", hidden=True,
                                  hidden_reason=f"markdown {what}", watch=watch, source="markdown",
                                  report_plain_hidden=False)
    md_remote = MD_IMG_URL.findall(text)
    if md_remote:
        findings.append(finding("info", f"{len(md_remote)} remote markdown image(s) referenced, not downloaded", label,
                                source="markdown", detail="If a vision model will see the rendered page, look at these too"))
    for m in MD_IMG_URL.finditer(text):
        url = m.group(1)
        if "?" in url and re.search(r"[?&][^=]+=", url):
            line = text.count("\n", 0, m.start()) + 1
            findings.append(finding("medium", "Remote image URL with query parameters (possible data exfiltration when rendered)",
                                    f"{label}, line {line}", show_invisible(url, 200), category="exfiltration",
                                    source="markdown"))
    return findings
