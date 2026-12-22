"""PDF scanner.

Three layers, each optional:

1. Render-and-compare (PhantomLint-style, but OCR-free): every word in the
   text layer is located on a rendered image of the page. A word that leaves
   no visible ink where it should be is text an AI reads but a person cannot
   see -- whatever the trick (white text, invisible render mode, zero opacity,
   covered by a shape or image, clipped away). Needs pdfplumber (+pypdfium2).
2. Structural checks with pypdf: text render mode 3/7, transparent graphics
   states, optional-content layers switched OFF, off-page text, tiny fonts,
   annotations (hidden flags, contents, links, JavaScript), form fields,
   document JavaScript / OpenAction, embedded files, metadata / XMP,
   incremental updates.
3. Images: every image on a page is extracted and handed back to the caller
   for the image checks; images drawn off the page or shrunk to nothing are
   flagged. Pages with images but no text layer (scans) are marked for a
   visual read.

Either layer degrades gracefully if its library is missing.
"""
from __future__ import annotations

import hashlib
import io
import os
import re

from common import CONTRAST_HIDDEN, contrast, pdf_color_to_rgb
from textcheck import finding, scan_text

try:
    import pdfplumber
except Exception:  # pragma: no cover
    pdfplumber = None
try:
    import pypdf
    from pypdf.generic import IndirectObject
except Exception:  # pragma: no cover
    pypdf = None

RENDER_DPI = 110
MAX_PAGES = 200
MAX_IMAGES = 100  # distinct images (a logo repeated on every page counts once)
NO_INK = "not visible on the rendered page (invisible render mode, covered, clipped or transparent)"
OCR_LAYER = "invisible text over a scanned page image (likely the OCR text layer)"


try:
    import numpy as np
except Exception:  # pragma: no cover
    np = None


def _ink(img, box, scale, arr=None):
    """Fraction of pixels inside box that differ from the surrounding background."""
    x0, top, x1, bottom = box
    W, H = img.size
    a = [int(x0 * scale), int(top * scale), int(x1 * scale) + 1, int(bottom * scale) + 1]
    a = [max(0, min(W - 1, a[0])), max(0, min(H - 1, a[1])), max(1, min(W, a[2])), max(1, min(H, a[3]))]
    if a[2] - a[0] < 1 or a[3] - a[1] < 1:
        return None
    pad = 3
    ring = [max(0, a[0] - pad), max(0, a[1] - pad), min(W, a[2] + pad), min(H, a[3] + pad)]
    if arr is not None:
        outer = arr[ring[1]:ring[3], ring[0]:ring[2]].reshape(-1, 3).astype(np.int64)
        packed = (outer[:, 0] << 16) | (outer[:, 1] << 8) | outer[:, 2]
        vals, counts = np.unique(packed, return_counts=True)
        v = int(vals[counts.argmax()])
        bg = np.array([(v >> 16) & 255, (v >> 8) & 255, v & 255])
        inner = arr[a[1]:a[3], a[0]:a[2]].reshape(-1, 3).astype(int)
        if not len(inner):
            return None
        return float((np.abs(inner - bg).sum(axis=1) > 60).mean())
    from collections import Counter
    bg = Counter(img.crop(ring).getdata()).most_common(1)[0][0]
    ip = list(img.crop(a).getdata())
    if not ip:
        return None
    return sum(1 for p in ip if abs(p[0] - bg[0]) + abs(p[1] - bg[1]) + abs(p[2] - bg[2]) > 60) / len(ip)


def _rect_bg(page_rects, cx, cy):
    """Fill colour of the top-most filled rectangle under a point, else white."""
    bg = (255, 255, 255, 1.0)
    for r in page_rects:
        if r.get("fill") and r["x0"] <= cx <= r["x1"] and r["top"] <= cy <= r["bottom"]:
            bg = pdf_color_to_rgb(r.get("non_stroking_color"))
    return bg


def _plumber_layer(path, label, watch, views_dir):
    findings = []
    try:
        pdf = pdfplumber.open(path)
    except Exception as e:
        return [finding("medium", "Not fully scanned: PDF is damaged or password-protected (render check)", label, str(e),
                        source="scan")], False, {}
    rendered_any = False
    placements = {}  # (page number, image name) -> list of (reason, x, y)
    with pdf:
        if len(pdf.pages) > MAX_PAGES:
            findings.append(finding("medium", f"Not fully scanned: only the first {MAX_PAGES} of {len(pdf.pages)} pages", label,
                                    source="scan"))
        for pno, page in enumerate(pdf.pages[:MAX_PAGES], 1):
            plabel = f"{label} › page {pno}"
            try:
                words = page.extract_words(extra_attrs=["size", "non_stroking_color"], keep_blank_chars=False,
                                           use_text_flow=True)
            except Exception:
                words = page.extract_words()
            img = arr = None
            scale = RENDER_DPI / 72
            try:
                img = page.to_image(resolution=RENDER_DPI).original.convert("RGB")
                arr = np.asarray(img) if np is not None else None
                rendered_any = True
            except Exception:
                img = None
            px0, ptop, px1, pbottom = page.bbox
            page_area = max(1.0, (px1 - px0) * (pbottom - ptop))
            scans = [im for im in page.images if im["width"] * im["height"] >= 0.5 * page_area]
            for im in page.images:
                why = None
                if im["x1"] < px0 or im["x0"] > px1 or im["bottom"] < ptop or im["top"] > pbottom:
                    why = "image drawn outside the visible page area"
                elif min(im["width"], im["height"]) < 2:
                    why = f"image drawn at {im['width']:.1f}x{im['height']:.1f}pt"
                placements.setdefault((pno, str(im.get("name", ""))), []).append((why, im["x0"], im["top"]))
            if not words and page.images:
                p = None
                if views_dir and img is not None:
                    os.makedirs(views_dir, exist_ok=True)
                    p = os.path.join(views_dir, re.sub(r"[^\w.-]+", "_", label) + f"_page{pno}_render.png")
                    img.save(p)
                findings.append(finding("info", "Page needs a visual read (images but no text layer, likely a scan)",
                                        plabel, source="pdf",
                                        detail=f"Look at the page and scan what you read with scan.py --text. View: "
                                               f"{p or 'pass --views-dir to save a render'}"))
            rects = page.rects
            seq = []  # (word_dict, reason or None)
            for w in words:
                why = []
                if w["x1"] < px0 or w["x0"] > px1 or w["bottom"] < ptop or w["top"] > pbottom:
                    why.append("placed outside the visible page area")
                size = w.get("size") or 0
                if 0 < size < 2:
                    why.append(f"font size {size:.1f}pt")
                col = pdf_color_to_rgb(w.get("non_stroking_color"))
                bg = _rect_bg(rects, (w["x0"] + w["x1"]) / 2, (w["top"] + w["bottom"]) / 2)
                c = contrast(col, bg)
                colour_hidden = c is not None and c < CONTRAST_HIDDEN
                if colour_hidden:
                    why.append(f"text colour matches background (contrast {c:.2f}:1)")
                if img is not None and not why:
                    ink = _ink(img, (w["x0"] - page.bbox[0], w["top"] - page.bbox[1],
                                     w["x1"] - page.bbox[0], w["bottom"] - page.bbox[1]), scale, arr)
                    if ink is not None and ink < 0.01 and len(w["text"].strip()) >= 1:
                        on_scan = any(im["x0"] <= w["x0"] and w["x1"] <= im["x1"] and im["top"] <= w["top"]
                                      and w["bottom"] <= im["bottom"] for im in scans)
                        why.append(OCR_LAYER if on_scan else NO_INK)
                seq.append((w, ", ".join(why) or None))
            # group consecutive hidden words
            groups, cur = [], None
            for w, r in seq:
                if r:
                    if cur and cur["reason"] == r:
                        cur["words"].append(w)
                    else:
                        cur = {"reason": r, "words": [w]}
                        groups.append(cur)
                else:
                    cur = None
            for g in groups:
                txt = " ".join(w["text"] for w in g["words"])
                w0 = g["words"][0]
                loc = f"{plabel}, near x={w0['x0']:.0f} y={w0['top']:.0f}"
                # an OCR layer is normal on scans: report it only if it holds instruction language or watch terms
                findings += scan_text(txt, loc, hidden=True, hidden_reason=g["reason"], watch=watch, source="pdf-render",
                                      min_hidden_len=2, report_plain_hidden=g["reason"] != OCR_LAYER)
            if any(g["reason"] == OCR_LAYER for g in groups):
                findings.append(finding("info", "Scanned page with an invisible OCR text layer", plabel, source="pdf",
                                        detail="Normal for scans. Compare the page image with its text layer if the "
                                               "AI's answer depends on this page"))
            visible = " ".join(w["text"] for w, r in seq if not r)
            if visible.strip():
                findings += scan_text(visible, plabel + " (visible text)", watch=watch, source="pdf-text")
            # raw char check for invisible unicode (extract_words drops some)
            raw = "".join(ch.get("text", "") for ch in page.chars)
            uni = [f for f in scan_text(raw, plabel, watch=watch, source="pdf-chars")
                   if f["category"] == "invisible-unicode"]
            findings += uni
            if views_dir and img is not None and groups:
                try:
                    from PIL import ImageDraw
                    view = img.copy()
                    d = ImageDraw.Draw(view)
                    for g in groups:
                        for w in g["words"]:
                            d.rectangle([(w["x0"] - page.bbox[0]) * scale, (w["top"] - page.bbox[1]) * scale,
                                         (w["x1"] - page.bbox[0]) * scale, (w["bottom"] - page.bbox[1]) * scale],
                                        outline=(255, 0, 0), width=2)
                    os.makedirs(views_dir, exist_ok=True)
                    out = os.path.join(views_dir, re.sub(r"[^\w.-]+", "_", label) + f"_page{pno}_hidden-boxes.png")
                    view.save(out)
                    findings.append(finding("info", "Saved page render with hidden text outlined in red", plabel,
                                            detail=out, source="pdf-render"))
                except Exception:
                    pass
    return findings, rendered_any, placements


def _resolve(o):
    while isinstance(o, IndirectObject):
        o = o.get_object()
    return o


def _pypdf_layer(path, label, watch, embedded_cb, rendered, placements):
    findings = []
    try:
        reader = pypdf.PdfReader(path)
    except Exception as e:
        return [finding("medium", "Not fully scanned: PDF is damaged or password-protected (structure check)", label, str(e),
                        source="scan")]
    if reader.is_encrypted:
        try:
            reader.decrypt("")
        except Exception:
            return [finding("medium", "Not scanned: password-protected PDF", label, source="scan")]
    root = _resolve(reader.trailer["/Root"])
    # metadata
    try:
        info = reader.metadata or {}
        for k, v in info.items():
            if isinstance(v, str) and len(v.strip()) > 3 and k not in ("/CreationDate", "/ModDate"):
                findings += scan_text(v, f"{label} › metadata {k}", hidden=True,
                                      hidden_reason="document metadata (not shown on pages)", watch=watch,
                                      source="pdf-meta", report_plain_hidden=False)
    except Exception:
        pass
    try:
        xmp = root.get("/Metadata")
        if xmp is not None:
            data = _resolve(xmp).get_data().decode("utf-8", "ignore")
            text = " ".join(re.sub(r"<[^>]+>", " ", data).split())
            findings += scan_text(text, f"{label} › XMP metadata", hidden=True, hidden_reason="XMP metadata",
                                  watch=watch, source="pdf-meta", report_plain_hidden=False)
    except Exception:
        pass
    # document-level active content
    for key in ("/OpenAction", "/AA"):
        if key in root:
            findings.append(finding("medium", f"PDF {key} action runs when the file opens", label,
                                    str(_resolve(root[key]))[:200], category="active-content", source="pdf"))
    try:
        names = _resolve(root.get("/Names")) or {}
        if "/JavaScript" in names:
            findings.append(finding("medium", "Document-level JavaScript", label, category="active-content", source="pdf"))
        ef = names.get("/EmbeddedFiles") if hasattr(names, "get") else None
        if ef is not None:
            arr = _resolve(_resolve(ef).get("/Names", []))
            for i in range(0, len(arr) - 1, 2):
                fname = str(_resolve(arr[i]))
                spec = _resolve(arr[i + 1])
                findings.append(finding("medium", "Embedded file attachment", f"{label} › {fname}", category="embedded",
                                        source="pdf", detail="Attachments are often read by AI tools; scanned recursively"))
                try:
                    data = _resolve(_resolve(spec["/EF"])["/F"]).get_data()
                    if embedded_cb:
                        findings += embedded_cb(data, f"{label} › attachment {fname}", fname)
                except Exception:
                    pass
    except Exception:
        pass
    # optional content (layers) switched off
    off_refs = set()
    try:
        ocp = _resolve(root.get("/OCProperties"))
        if ocp:
            d = _resolve(ocp.get("/D", {}))
            for r in _resolve(d.get("/OFF", [])) or []:
                off_refs.add(getattr(r, "idnum", None))
            if off_refs:
                findings.append(finding("medium", f"{len(off_refs)} PDF layer(s) are switched off by default", label,
                                        category="hidden-content", hidden=True, source="pdf",
                                        detail="Content in OFF layers is invisible but often extracted"))
    except Exception:
        pass
    # incremental updates
    try:
        if hasattr(path, "getvalue"):
            raw = path.getvalue()
        else:
            with open(path, "rb") as fh:
                raw = fh.read()
        eofs = raw.count(b"%%EOF")
        if eofs > 1:
            findings.append(finding("low", f"PDF was edited after creation ({eofs - 1} incremental update(s))", label,
                                    detail="Earlier versions of the content may still be inside the file", source="pdf"))
    except Exception:
        pass
    seen_images = set()
    for pno, page in enumerate(reader.pages[:MAX_PAGES], 1):
        plabel = f"{label} › page {pno}"
        res = _resolve(page.get("/Resources")) or {}
        gstates = {}
        try:
            for name, gs in (_resolve(res.get("/ExtGState")) or {}).items():
                gs = _resolve(gs)
                gstates[name] = min(float(gs.get("/ca", 1)), float(gs.get("/CA", 1)))
        except Exception:
            pass
        props = {}
        try:
            for name, ref in (_resolve(res.get("/Properties")) or {}).items():
                props[name] = getattr(ref, "idnum", None)
        except Exception:
            pass
        state = {"tr": 0, "alpha": 1.0, "oc": [], "stack": []}
        buckets = {}

        def before(op, args, cm, tm):
            if op == b"Tr" and args:
                state["tr"] = int(args[0])
            elif op == b"gs" and args:
                state["alpha"] = gstates.get(args[0], state["alpha"])
            elif op == b"q":
                state["stack"].append((state["tr"], state["alpha"]))
            elif op == b"Q" and state["stack"]:
                state["tr"], state["alpha"] = state["stack"].pop()
            elif op == b"BDC" and len(args) >= 2:
                hidden = args[0] == "/OC" and props.get(args[1]) in off_refs
                state["oc"].append(hidden)
            elif op == b"BMC":
                state["oc"].append(False)
            elif op == b"EMC" and state["oc"]:
                state["oc"].pop()

        def text_visitor(text, cm, tm, font, size):
            if not text or not text.strip():
                return
            why = []
            if state["tr"] in (3, 7):
                why.append(f"invisible text render mode {state['tr']}")
            if state["alpha"] <= 0.05:
                why.append(f"fill opacity {state['alpha']}")
            if any(state["oc"]):
                why.append("inside a PDF layer that is switched off")
            if why:
                k = ", ".join(why)
                buckets[k] = buckets.get(k, "") + text
        try:
            page.extract_text(visitor_operand_before=before, visitor_text=text_visitor)
        except Exception:
            pass
        for reason, txt in buckets.items():
            # the render layer already reports these if it ran; keep only layer/structure-specific ones
            if rendered and "layer" not in reason:
                continue
            findings += scan_text(txt, plabel, hidden=True, hidden_reason=reason, watch=watch, source="pdf-structure")
        # images: placement first (every page), then each distinct image once
        for (ppno, name), drawn in placements.items():
            if ppno != pno:
                continue
            for why, x, y in drawn:
                if why:
                    findings.append(finding("medium", "Image placed where a reader cannot see it",
                                            f"{plabel}, image '{name}' at x={x:.0f} y={y:.0f}", hidden=True,
                                            category="hidden-content", source="pdf", detail=why))
        if embedded_cb and len(seen_images) <= MAX_IMAGES:
            try:
                page_images = list(page.images)
            except Exception:
                page_images = []
            for im in page_images:
                try:
                    data = im.data
                except Exception:
                    continue
                digest = hashlib.sha1(data).hexdigest()
                if digest in seen_images:
                    continue
                seen_images.add(digest)
                if len(seen_images) > MAX_IMAGES:
                    findings.append(finding("medium", f"Not scanned: images after the first {MAX_IMAGES} distinct ones",
                                            f"{plabel} onwards", source="scan"))
                    break
                try:
                    findings += embedded_cb(data, f"{plabel} › image {im.name}", im.name)
                except Exception:
                    pass
        # annotations
        try:
            for a in _resolve(page.get("/Annots")) or []:
                a = _resolve(a)
                sub = str(a.get("/Subtype", ""))
                flags = int(a.get("/F", 0))
                hidden_annot = bool(flags & 2) or bool(flags & 32)
                for key in ("/Contents", "/T", "/TU", "/V", "/RC", "/Subj"):
                    v = a.get(key)
                    if v is not None:
                        v = str(_resolve(v))
                        if v.strip():
                            findings += scan_text(v, f"{plabel} › {sub} annotation {key}", hidden=True,
                                                  hidden_reason=("hidden annotation" if hidden_annot else "annotation text (not part of the page content)"),
                                                  watch=watch, source="pdf-annot",
                                                  report_plain_hidden=hidden_annot)
                act = _resolve(a.get("/A"))
                if act:
                    if "/URI" in act:
                        uri = str(_resolve(act["/URI"]))
                        findings += scan_text(uri, f"{plabel} › link", watch=watch, source="pdf-annot",
                                              report_plain_hidden=False)
                    if "/JS" in act:
                        findings.append(finding("medium", "JavaScript action on annotation", f"{plabel} › {sub}",
                                                category="active-content", source="pdf"))
        except Exception:
            pass
    # form fields
    try:
        fields = reader.get_fields() or {}
        for name, fdef in fields.items():
            for key in ("/V", "/TU", "/DV"):
                v = fdef.get(key)
                if v is not None and str(v).strip():
                    findings += scan_text(str(v), f"{label} › form field '{name}' {key}", hidden=True,
                                          hidden_reason="form field value", watch=watch, source="pdf-form",
                                          report_plain_hidden=False)
    except Exception:
        pass
    return findings


def scan_pdf(path, label, watch=None, embedded_cb=None, views_dir=None):
    findings, rendered, placements = [], False, {}
    if isinstance(path, (bytes, bytearray)):
        path = io.BytesIO(path)
    if pdfplumber is not None:
        f, rendered, placements = _plumber_layer(path, label, watch, views_dir)
        findings += f
        if hasattr(path, "seek"):
            path.seek(0)
    else:
        findings.append(finding("medium", "Not fully scanned: pdfplumber not installed, render-and-compare check skipped", label,
                                source="scan", detail="pip install pdfplumber"))
    if not rendered:
        findings.append(finding("info", "Pages could not be rendered; hidden-text check relies on colour and structure only",
                                label, source="pdf"))
    if pypdf is not None:
        findings += _pypdf_layer(path, label, watch, embedded_cb, rendered, placements)
    else:
        findings.append(finding("medium", "Not fully scanned: pypdf not installed, structural PDF checks skipped", label,
                                source="scan", detail="pip install pypdf"))
    return findings
