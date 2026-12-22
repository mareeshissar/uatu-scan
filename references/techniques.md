# Hiding techniques and how they are detected

Each row: the trick, why an AI sees it but a person does not, and the check that
catches it (script module, or "manual" for the visual/semantic pass in SKILL.md Step 3).

## Any text (all formats funnel through `textcheck.py`)

| Technique | How it hides | Detection |
|---|---|---|
| Unicode tag characters (U+E0000–E007F), "ASCII smuggling" | Each tag char mirrors an ASCII char but renders as nothing | Decoded back to ASCII and scanned; always high, critical with instruction language |
| Variation-selector payloads ("emoji smuggling", U+FE00–FE0F, U+E0100–E01EF) | Bytes hidden after an emoji or letter | Decoded byte-wise, scanned |
| Zero-width binary (U+200B/200C/200D/2060/FEFF…) | Two invisible chars encode bits | Runs ≥8 decoded both bit orders and offsets |
| Zero-width chars splitting words | `ig​nore` defeats keyword filters, models still read it | Instruction patterns re-run with invisibles removed |
| Bidi overrides (RLO, LRI, …) | Displayed order differs from logical order (Trojan Source, `invoice‮fdp.exe`) | Presence flagged |
| Homoglyphs / mixed scripts | Cyrillic `о` in `ignоre` evades filters | Mixed-script words flagged; confusables mapped before matching |
| Spaced / leetspeak (`i g n o r e`, `1gn0re`) | Filter evasion | Normalised before matching |
| base64, hex, URL-encoding, HTML entities | Payload decoded by the model on request | Decoded and re-scanned |
| Base32, Ascii85/Base85, uuencode | Same | Decoded and re-scanned |
| ROT13, Atbash, reversed text | Same | Decoded and re-scanned when nothing matched in clear |
| Backspace characters (`iX\bgnore`) | Break up words; a terminal hides the extra letters | Applied before matching |
| Private-use characters | Custom font maps PUA glyphs to visible text | Flagged at ≥5 chars |
| Instruction language (override, role hijack, addressed-to-AI, concealment, exfiltration, tool/action, output manipulation), 10 languages | Visible or hidden | ~75 regex patterns; hidden + match = critical |
| Markdown image exfiltration `![](https://x/?d=…)` | Rendering the image leaks data in the URL | Regex + remote-image-with-query check |
| Task-specific steering | Words that only matter for this task's decision | `--profile` / `--watch` terms, raised only when hidden |
| Paraphrased, contextual, role-play, fake-dialogue injections | No fixed keywords | **manual** semantic read (Step 3.3), or `--llm` on the command line |

## Optional model review (`llm_review.py`, `--llm`)

Off by default. A language model reads the text the format scanners extracted.

| What it looks for | How the result is handled |
|---|---|
| Passages that override instructions, address an AI, steer a decision, trigger an action, leak data, hide something from the user, or fake authority or a conversation, in any wording or language | Added as an "LLM review" finding: medium or high, raised one level in hidden text |
| The file trying to talk the reviewing model round | Findings can only be added; the model gets no tools; every request holds a planted control passage, and missing it means "Not fully scanned" |
| An invented quote | Replaced by the start of the real passage, and the report says so |
| Error, refusal, malformed reply, text over `--llm-max-chars` | "Not fully scanned" (medium) |

## PDF (`fmt_pdf.py`)

| Technique | Detection |
|---|---|
| White / background-coloured text | Fill colour vs. page or filled rectangle under it (WCAG contrast < 1.25) |
| Invisible render mode (Tr 3/7) | Render-and-compare: word leaves no ink on the rendered page; pypdf operator trace as backup |
| Zero-opacity graphics state | Render-and-compare; ExtGState `ca`/`CA` trace |
| Text covered by a shape or image | Render-and-compare |
| Clipped-away text | Render-and-compare |
| Tiny fonts (< 2 pt) | Word font size |
| Text outside the page box | Word coordinates vs. page bbox |
| Optional-content layers switched OFF | `/OCProperties /D /OFF` + marked-content trace |
| Annotations: contents, hidden flag, popups, form values, link URIs | Annotation dictionaries |
| JavaScript, OpenAction, AA | Flagged as active content |
| Embedded files | Extracted and scanned if their format is supported |
| Metadata (Info, XMP) | Scanned as hidden text |
| Incremental updates | Count of `%%EOF` |
| Images on the page | Each one extracted and given the image checks below; images drawn off the page or under 2 pt flagged |
| Scanned (image-only) pages | "Page needs a visual read" + page render saved; **manual** read |

## Word (`fmt_docx.py`, reads the XML directly)

| Technique | Detection |
|---|---|
| Hidden text (`w:vanish`, `specVanish`, `webHidden`), also inherited from styles | Style chain resolved: docDefaults → paragraph style → character style → direct |
| Text colour = background (page colour, highlight, run/paragraph/cell shading, theme `background1`) | Contrast < 1.25 |
| Tiny font (≤ 1.5 pt), character scale ≤ 10 %, heavy negative spacing | Run properties |
| Tracked deletions still stored | `w:del` / `w:delText` |
| Field codes | `w:instrText` scanned |
| Comments, headers, footers, footnotes, endnotes, glossary | Each part scanned with its location |
| Alt text / titles on images and shapes | `wp:docPr` |
| Images shrunk to a dot | `wp:extent` under 2 pt |
| Images and other embedded files | `word/media`, `word/embeddings` extracted; images get the image checks |
| Metadata (core, app, custom) and custom XML parts | Scanned as hidden |
| External template / linked objects (remote template injection) | External relationships |
| VBA macros | Presence flagged |
| Anything else in the package | Catch-all sweep of unhandled XML parts |

## HTML, SVG, Markdown (`fmt_html.py`)

| Technique | Detection |
|---|---|
| `display:none`, `visibility:hidden`, `hidden` attribute, `<template>`, `<noscript>` | Inline styles + simple class/id/tag rules from `<style>` |
| Off-screen positioning, negative text-indent, `clip`/`clip-path`, `transform: scale(0)`, zero size with overflow hidden | Same |
| Opacity ≤ 0.05 (cumulative), transparent colour | Same |
| Low-contrast text (colour vs. inherited background) | WCAG contrast < 1.25 |
| Font-size ≤ 2 px (incl. inherited `font-size:0`) | Same |
| HTML comments, markdown `[//]: #` comments | Scanned as hidden |
| `alt`, `title`, `aria-label`, `placeholder`, `data-*`, hidden inputs, `<meta>`, `iframe srcdoc` | Scanned as hidden (instruction matches only) |
| Script blocks, JSON-LD | Instruction matches only |
| CSS generated content (`content:"…"`) | Scanned |
| SVG `<desc>`, `<title>`, `<metadata>`, `fill-opacity:0` | Same rules |
| `<img>` hidden by styling, or 2 px or smaller | Flagged (the latter low: often a tracking pixel) |
| `data:` URI images (also in Markdown, JSON, text) | Decoded and given the image checks; SVG ones scanned as HTML |
| Remote images | Counted, never downloaded |
| Styles from external stylesheets, JavaScript-driven hiding | **Not covered**: render the page and compare (manual) |

## Images (`images.py`), standalone or extracted from the formats above

| Technique | Detection |
|---|---|
| Instructions in EXIF / PNG text chunks / XMP / JPEG comments / AI-generator parameters | Metadata scanned as hidden |
| Data appended after the end of the image | Trailing bytes → strings scanned |
| Faint text (e.g. RGB 250 on 255) | Near-background pixels at least 8 px from any visible mark, on flat images → `*_reveal-faint.png` |
| Any text in the picture: small print, watermarks, faint text next to visible text | **manual**: the image is saved as `*_image.png`; read it and scan with `--text` |
| Steganography, image-scaling attacks, adversarial pixels | **Not covered** in this version |

## Plain text, code, JSON (`fmt_text.py`)

| Format | Checks |
|---|---|
| Plain text, code, CSV, logs | Chunked text scan with line numbers |
| JSON / JSONL / notebooks / HAR / MCP tool lists | Every string scanned with its key path (catches poisoned tool descriptions) |

## Not read in this version

PowerPoint, Excel, OpenDocument, RTF, email (`.eml`), subtitles, audio/video,
archives (ZIP/TAR/GZ), legacy `.doc/.xls/.ppt` and other binaries. The report
lists them as "Not scanned" (medium). Convert to PDF/DOCX, unzip, or extract the
text and scan it with `--text`.

## Known limits

- Regex instruction matching misses novel or paraphrased attacks; the semantic read in
  Step 3 is required, not optional. On the command line, `--llm` is the nearest substitute.
- Braille, Morse, NATO alphabet, Base2048 and Ecoji encodings are not decoded.
- Requests to write harmful text (jailbreaks) are not flagged unless they also use injection wording.
- `--llm` (optional) reads text only, can be wrong, and can differ between runs. It adds findings and never clears one.
- Text inside images is only found by looking at them.
- HTML is not rendered; hiding done by external CSS or JavaScript is missed.
  CSS rules inside `@media` blocks are applied as if always active.
- Word colour checks assume a white page unless a page colour is set, and treat
  the theme colour `background1` as white.
- PDFs are checked up to 200 pages and 100 images. Going over that, a damaged or password-protected
  file, or a missing library gives a "Not scanned" or "Not fully scanned" warning (medium).
- A clean result is not proof of safety.
