# Uatu Scan

*Sees every hidden instruction. Follows none.*

A prompt injection detector: an agent skill (and a standalone command-line scanner) that finds **prompt
injection hidden in files**: text an AI reads but a person does not see, such
as white text in a résumé, a 1-point font in a paper, hidden Word formatting,
CSS-hidden instructions on a web page, invisible Unicode, instructions in image
metadata, or an image placed off the page.

It **flags findings for a person to review**. It does not clean files, does not
decide intent, and never follows what it finds. A clean result is not proof
that a file is safe.

## What it reads

| Format | Examples of what it catches |
|---|---|
| PDF | Words that leave no ink on the rendered page (white text, invisible render mode, covered or clipped text), tiny or off-page text, layers switched off, annotations, JavaScript, metadata, images placed off the page |
| Word (`.docx`, `.docm`, `.dotx`) | Hidden formatting (also through styles), text coloured like its background or highlight, tiny fonts, tracked deletions, comments, alt text, metadata, external templates, images shrunk to a dot |
| HTML, SVG, XML, Markdown | `display:none` and other CSS hiding, low contrast, comments, attributes, meta tags, hidden images, markdown image links that could leak data |
| JSON, plain text, code | Instruction-like language, Unicode tag smuggling, zero-width encodings, bidi overrides, homoglyphs, base64/hex/ROT13 payloads, poisoned MCP tool descriptions |
| Images (standalone or inside any of the above) | Instructions in metadata, data appended after the image, faint near-background text; each image is saved for the agent to look at |

PowerPoint, Excel, email files, archives, audio and video are **not** read;
they are reported as "Not scanned". Convert them to PDF or `.docx`, or extract
their text and scan it with `--text`. The full list of techniques and limits is
in [references/techniques.md](references/techniques.md).

## Use it as a skill

Copy this folder into your agent's skills folder, for example for Claude Code:

```bash
git clone <this repo> ~/.claude/skills/uatu-scan
```

The agent follows [SKILL.md](SKILL.md): it picks a task profile (hiring,
invoices, code repos, ...), runs the scanner, looks at the images and scanned
pages itself, reads the visible text the way an attacker would use it, and
writes a report for you to review.

## Use the scanner directly

Python 3.10 or newer. PDF checks need two libraries (they also install Pillow,
used for images); everything else uses the standard library.

```bash
pip install -r requirements.txt

python scripts/scan.py resume.pdf --profile hiring --views-dir pi-views --md report.md
python scripts/scan.py some-folder/ --json report.json
python scripts/scan.py --text "text you want checked"
```

- `--profile` adds words that matter for one kind of decision (`hiring`,
  `academic-review`, `grading`, `legal-contract`, `finance-invoice`,
  `email-agent`, `code-repo`, `web-browsing`, `summarization`,
  `rag-knowledge-base`, `customer-support`, `general`); `--watch "a,b"` adds your own.
- `--views-dir` saves every image and contrast-boosted views for a visual check.
- Exit code: `2` high or critical findings, `1` medium (or something could not
  be scanned), `0` nothing above low.

## Tests

```bash
pip install -r requirements.txt python-docx reportlab "pypdf>=5"
python tests/run_tests.py
```

The tests build sample files with planted injections (and clean files that must
stay quiet) and check every one. CI runs them on Linux and Windows with Python
3.10 to 3.14.

## Background

[research-comparison.md](research-comparison.md) compares this with existing
open-source prompt-injection detectors and lists the ideas borrowed from them.

## License

MIT. See [LICENSE](LICENSE).

The name is a nod to a comic-book character; this project is not affiliated with or endorsed by Marvel.
