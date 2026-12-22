"""Word (.docx/.docm/.dotx) scanner.

Reads the Office Open XML package directly with zipfile + ElementTree, so it
needs no third-party library and sees things python-docx & co. hide:
hidden-text formatting (also via styles), text coloured like its background
(highlight, shading, cell fill, page colour), tiny fonts, tracked deletions,
field codes, comments, headers/footers/footnotes, alt text, metadata, custom XML,
external templates/links, images shrunk to nothing, and embedded files (handed
back to the caller, so images get the image checks).
"""
from __future__ import annotations

import posixpath
import re
import xml.etree.ElementTree as ET
import zipfile

from common import CONTRAST_HIDDEN, WORD_HIGHLIGHT, contrast, parse_color
from textcheck import finding, scan_text

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
A = "{http://schemas.openxmlformats.org/drawingml/2006/main}"
R = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
WP = "{http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing}"
WHITE = (255, 255, 255, 1.0)
BLACK = (0, 0, 0, 1.0)
MAX_PART = 60 * 1024 * 1024
TINY_EMU = 25400  # 2 pt
BORING = re.compile(r"(styles|settings|webSettings|fontTable|numbering|theme\d*|stylesWithEffects|people|"
                    r"commentsIds|commentsExtended|\[Content_Types\]|.*\.rels|vbaData)\.xml$", re.I)


def _unread(where):
    return finding("medium", "Not scanned: part of the Word file is damaged or too large", where, source="scan")


def _xml(z, name):
    info = z.getinfo(name)
    if info.file_size > MAX_PART:
        return None
    try:
        return ET.fromstring(z.read(name))
    except ET.ParseError:
        return None


def _all_text(el):
    return "".join((e.text or "") for e in el.iter() if e.tag in (f"{W}t", f"{A}t"))


def _join_chunks(items, maxlen=1500):
    """items: list of (location, text). Merge neighbours into bigger chunks."""
    out, buf, loc0 = [], "", None
    for loc, t in items:
        if loc0 is None:
            loc0 = loc
        if len(buf) + len(t) > maxlen and buf:
            out.append((loc0, buf))
            buf, loc0 = "", loc
        buf += t + "\n"
    if buf.strip():
        out.append((loc0, buf))
    return out


def _rels(z, part):
    """Relationship id -> target part for one package part."""
    d, b = posixpath.split(part)
    rp = f"{d}/_rels/{b}.rels"
    out = {}
    if rp in z.namelist():
        root = _xml(z, rp)
        for rel in root if root is not None else []:
            tgt = rel.get("Target", "")
            out[rel.get("Id")] = tgt if rel.get("TargetMode") == "External" else posixpath.normpath(posixpath.join(d, tgt))
    return out


# ----------------------------------------------------------------------------
# package-level checks
# ----------------------------------------------------------------------------
def _package_checks(z, label, watch, handled, embedded_cb):
    f = []
    names = z.namelist()
    for part in ("docProps/core.xml", "docProps/app.xml", "docProps/custom.xml"):
        if part in names:
            root = _xml(z, part)
            handled.add(part)
            if root is None:
                continue
            for el in root.iter():
                if el.text and len(el.text.strip()) > 3:
                    tag = el.tag.split("}")[-1]
                    if tag in ("TotalTime", "Pages", "Words", "Characters", "Lines", "Paragraphs", "Application",
                               "AppVersion", "DocSecurity", "ScaleCrop", "LinksUpToDate", "SharedDoc",
                               "HyperlinksChanged", "created", "modified", "revision", "Template",
                               "CharactersWithSpaces"):
                        continue
                    f += scan_text(el.text, f"{label} › metadata {part.split('/')[-1]}:{tag}", hidden=True,
                                   hidden_reason="document metadata (not shown in the document body)",
                                   watch=watch, source="metadata", report_plain_hidden=False)
    for name in names:
        if name.endswith(".rels"):
            handled.add(name)
            root = _xml(z, name)
            if root is None:
                continue
            for rel in root:
                if rel.get("TargetMode") == "External":
                    typ = rel.get("Type", "").split("/")[-1]
                    tgt = rel.get("Target", "")
                    if typ in ("attachedTemplate", "oleObject", "frame", "subDocument"):
                        f.append(finding("medium", f"External {typ} reference (content loaded from outside the file)",
                                         f"{label} › {name}", tgt[:200], category="external-content", source="docx"))
                    elif typ == "hyperlink":
                        f += scan_text(tgt, f"{label} › hyperlink target", watch=watch, source="docx",
                                       report_plain_hidden=False)
    for name in names:
        if name.startswith("customXml/item") and name.endswith(".xml") and "Props" not in name:
            handled.add(name)
            root = _xml(z, name)
            if root is not None:
                txt = " ".join(t.strip() for t in root.itertext() if t.strip())
                f += scan_text(txt, f"{label} › {name}", hidden=True, hidden_reason="custom XML data part",
                               watch=watch, source="docx", min_hidden_len=6)
    if any(n.endswith("vbaProject.bin") for n in names):
        f.append(finding("medium", "Contains VBA macros", label, detail="Macro code is not scanned for injection; review before enabling",
                         category="active-content", source="docx"))
    for name in names:
        if re.search(r"/(embeddings|media)/", name) and embedded_cb:
            handled.add(name)
            if z.getinfo(name).file_size <= MAX_PART:
                f += embedded_cb(z.read(name), f"{label} › {name}", name)
    return f


def _sweep(z, label, watch, handled):
    """Catch-all: any XML part we did not explicitly handle."""
    f = []
    for name in z.namelist():
        if name in handled or not name.endswith(".xml") or BORING.search(name):
            continue
        root = _xml(z, name)
        if root is None:
            continue
        txt = " ".join(t.strip() for t in root.itertext() if t.strip())
        if txt:
            f += scan_text(txt, f"{label} › {name}", hidden=True, hidden_reason="package part not normally displayed",
                           watch=watch, source="docx-sweep", report_plain_hidden=False)
    return f


# ----------------------------------------------------------------------------
# runs and styles
# ----------------------------------------------------------------------------
def _read_rpr(rpr):
    d = {}
    if rpr is None:
        return d
    for child in rpr:
        k = child.tag.replace(W, "")
        if k in ("vanish", "specVanish", "webHidden"):
            d[k] = child.get(f"{W}val", "true") not in ("0", "false", "off")
        elif k == "color":
            d["color"] = (child.get(f"{W}val"), child.get(f"{W}themeColor"))
        elif k == "shd":
            d["shd"] = child.get(f"{W}fill")
        elif k in ("sz", "highlight", "w", "spacing", "rStyle"):
            d[k] = child.get(f"{W}val")
    return d


def _word_styles(z):
    styles, defaults = {}, {}
    if "word/styles.xml" not in z.namelist():
        return styles, defaults
    root = _xml(z, "word/styles.xml")
    if root is None:
        return styles, defaults
    defaults = _read_rpr(root.find(f"{W}docDefaults/{W}rPrDefault/{W}rPr"))
    for st in root.findall(f"{W}style"):
        based = st.find(f"{W}basedOn")
        styles[st.get(f"{W}styleId")] = {"based": based.get(f"{W}val") if based is not None else None,
                                         "rpr": _read_rpr(st.find(f"{W}rPr"))}
    return styles, defaults


def _style_chain(styles, sid, depth=0):
    if not sid or sid not in styles or depth > 15:
        return {}
    d = dict(_style_chain(styles, styles[sid]["based"], depth + 1))
    d.update(styles[sid]["rpr"])
    return d


def _hex(v):
    if not v or v.lower() == "auto":
        return None
    return parse_color("#" + v) if re.fullmatch(r"[0-9a-fA-F]{6}", v) else None


def _theme_rgb(val):
    v = (val or "").lower()
    if v in ("bg1", "lt1", "background1", "light1"):
        return WHITE
    if v in ("tx1", "dk1", "text1", "dark1"):
        return BLACK
    return None


def _run_reason(eff, bg):
    why = []
    if eff.get("vanish") or eff.get("specVanish"):
        why.append("Word 'hidden text' formatting")
    if eff.get("webHidden"):
        why.append("hidden in web view")
    cv = eff.get("color")
    col = (_hex(cv[0]) or (_theme_rgb(cv[1]) if cv[1] else None)) if cv else None
    if col is not None:
        c = contrast(col, bg)
        if c is not None and c < CONTRAST_HIDDEN:
            why.append(f"text colour matches background (contrast {c:.2f}:1)")
    sz = eff.get("sz")
    if sz and sz.isdigit() and int(sz) <= 3:
        why.append(f"font size {int(sz) / 2:.1f}pt")
    w = eff.get("w")
    if w and w.isdigit() and int(w) <= 10:
        why.append(f"character width scaled to {w}%")
    sp = eff.get("spacing")
    if sp and re.fullmatch(r"-?\d+", sp) and int(sp) <= -100:
        why.append(f"characters squeezed together (spacing {sp})")
    return ", ".join(why) or None


def _drawing(el, loc, rels, findings):
    """wp:inline / wp:anchor: alt text and images shrunk to nothing."""
    pr = el.find(f"{WP}docPr")
    name = pr.get("name", "") if pr is not None else ""
    ext = el.find(f"{WP}extent")
    blip = el.find(f".//{A}blip")
    target = rels.get(blip.get(f"{R}embed")) if blip is not None else None
    if ext is not None:
        try:
            cx, cy = int(ext.get("cx")), int(ext.get("cy"))
            if min(cx, cy) < TINY_EMU:
                # both sides tiny = a dot (medium); one side tiny is often a divider line (low)
                findings.append(finding("medium" if max(cx, cy) < TINY_EMU else "low", "Image shrunk to near-zero size", f"{loc}, image '{name}'",
                                        target or "", hidden=True, category="hidden-content", source="docx",
                                        detail=f"shown at {cx / 12700:.1f}x{cy / 12700:.1f}pt; its content is "
                                               f"checked separately as {target or 'an embedded image'}"))
        except (TypeError, ValueError):
            pass


def _scan_word_part(z, part, label, watch, styles, defaults, page_bg):
    root = _xml(z, part)
    if root is None:
        return [_unread(label)]
    rels = _rels(z, part)
    findings, visible, hidden_groups = [], [], []
    para_no = [0]

    def walk(el, ctx):
        tag = el.tag
        if tag == f"{W}p":
            para_no[0] += 1
            ppr = el.find(f"{W}pPr")
            ctx = dict(ctx, pstyle=None, pshd=None, segs=[])
            if ppr is not None:
                ps = ppr.find(f"{W}pStyle")
                ctx["pstyle"] = ps.get(f"{W}val") if ps is not None else None
                sh = ppr.find(f"{W}shd")
                ctx["pshd"] = sh.get(f"{W}fill") if sh is not None else None
            for ch in el:
                walk(ch, ctx)
            loc = f"{label} › paragraph {para_no[0]}"
            vis = "".join(t for t, r in ctx["segs"] if not r)
            if vis.strip():
                visible.append((loc, vis))
            cur = None
            for t, r in ctx["segs"]:
                if r:
                    if cur and cur[1] == r:
                        cur[2] += t
                    else:
                        cur = [loc, r, t]
                        hidden_groups.append(cur)
                else:
                    cur = None
            return
        if tag == f"{W}tc":
            tcpr = el.find(f"{W}tcPr")
            sh = tcpr.find(f"{W}shd") if tcpr is not None else None
            ctx = dict(ctx, cshd=sh.get(f"{W}fill") if sh is not None else None)
        if tag in (f"{W}del", f"{W}moveFrom"):
            ctx = dict(ctx, deleted=True)
        if tag in (f"{WP}inline", f"{WP}anchor"):
            _drawing(el, f"{label} › paragraph {para_no[0]}", rels, findings)
        if tag == f"{WP}docPr":
            for k in ("descr", "title"):
                if el.get(k):
                    findings.extend(scan_text(el.get(k), f"{label} › image/shape alt text ({k})", hidden=True,
                                              hidden_reason="alt text (not shown on the page)", watch=watch,
                                              source="docx", report_plain_hidden=False))
        if tag == f"{W}r":
            eff = dict(defaults)
            eff.update(_style_chain(styles, ctx.get("pstyle")))
            direct = _read_rpr(el.find(f"{W}rPr"))
            eff.update(_style_chain(styles, direct.get("rStyle")))
            eff.update(direct)
            bg = page_bg
            for cand in (ctx.get("cshd"), ctx.get("pshd"), eff.get("shd")):
                if _hex(cand):
                    bg = _hex(cand)
            hl = eff.get("highlight")
            if hl and hl in WORD_HIGHLIGHT:
                bg = (*WORD_HIGHLIGHT[hl], 1.0)
            reason = _run_reason(eff, bg)
            if ctx.get("deleted"):
                reason = (reason + ", " if reason else "") + "tracked deletion (deleted text still stored in the file)"
            txt = ""
            for ch in el:
                if ch.tag in (f"{W}t", f"{W}delText"):
                    txt += ch.text or ""
                elif ch.tag == f"{W}tab":
                    txt += " "
                elif ch.tag == f"{W}instrText":
                    findings.extend(scan_text(ch.text or "", f"{label} › paragraph {para_no[0]} field code", hidden=True,
                                              hidden_reason="field code", watch=watch, source="docx",
                                              report_plain_hidden=False))
            if txt and "segs" in ctx:
                ctx["segs"].append((txt, reason))
            for ch in el:
                if ch.tag not in (f"{W}t", f"{W}delText", f"{W}instrText", f"{W}rPr"):
                    walk(ch, ctx)
            return
        for ch in el:
            walk(ch, ctx)

    walk(root, {"segs": []})
    for loc, reason, text in hidden_groups:
        findings += scan_text(text, loc, hidden=True, hidden_reason=reason, watch=watch, source="docx")
    for loc, text in _join_chunks(visible):
        findings += scan_text(text, loc + " (visible text)", watch=watch, source="docx")
    return findings


def scan_docx(z, label, watch=None, embedded_cb=None):
    findings, handled = [], set()
    styles, defaults = _word_styles(z)
    names = z.namelist()
    page_bg = WHITE
    if "word/document.xml" in names:
        root = _xml(z, "word/document.xml")
        bgel = root.find(f"{W}background") if root is not None else None
        if bgel is not None and _hex(bgel.get(f"{W}color")):
            page_bg = _hex(bgel.get(f"{W}color"))
    order = ["word/document.xml"] + sorted(n for n in names if re.match(r"word/(header|footer|footnotes|endnotes)\d*\.xml$", n))
    for part in order:
        if part in names:
            handled.add(part)
            where = "body" if part.endswith("document.xml") else posixpath.basename(part)[:-4]
            findings += _scan_word_part(z, part, f"{label} › {where}", watch, styles, defaults, page_bg)
    for part in names:
        if re.match(r"word/comments\w*\.xml$", part):
            handled.add(part)
            root = _xml(z, part)
            if root is None:
                findings.append(_unread(f"{label} › comments"))
                continue
            n = 0
            for c in root.findall(f"{W}comment"):
                n += 1
                findings += scan_text(_all_text(c), f"{label} › comment by {c.get(f'{W}author', '?')}", hidden=True,
                                      hidden_reason="reviewer comment (not part of the body text)", watch=watch,
                                      source="docx", report_plain_hidden=False)
            if n:
                findings.append(finding("info", f"Document has {n} comment(s)", label, source="docx",
                                        detail="Comments are read by AI tools but often unseen by readers"))
        if part == "word/glossary/document.xml":
            handled.add(part)
            root = _xml(z, part)
            if root is not None:
                findings += scan_text(_all_text(root), f"{label} › glossary (building blocks)", hidden=True,
                                      hidden_reason="glossary part (not in the document)", watch=watch, source="docx",
                                      min_hidden_len=6)
    findings += _package_checks(z, label, watch, handled, embedded_cb)
    findings += _sweep(z, label, watch, handled | {"word/styles.xml"})
    return findings


def scan_ooxml(fileobj, label, watch=None, embedded_cb=None):
    """Return findings for a Word file, or None if the ZIP is not a Word document."""
    try:
        z = zipfile.ZipFile(fileobj)
    except zipfile.BadZipFile as e:
        return [finding("medium", "Not scanned: damaged ZIP/Office file", label, str(e), source="scan")]
    if "word/document.xml" in set(z.namelist()):
        return scan_docx(z, label, watch, embedded_cb)
    return None
