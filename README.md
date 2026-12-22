# Uatu Scan

*Sees every hidden instruction. Follows none.*

A prompt injection detector: an agent skill (and a standalone command-line scanner) that finds **prompt
injection hidden in files**: text an AI reads but a person does not see, such
as white text in a résumé, a 1-point font in a paper, hidden Word formatting,
CSS-hidden instructions on a web page, invisible Unicode, instructions in image
metadata, or an image placed off the page.

It is a **first line of defense**. It works offline, and you can attach a language
model for a deeper review.

It **flags findings for a person to review**. It does not clean files, does not
decide intent, and never follows what it finds. A clean result is not proof
that a file is safe.

## What it reads

| Format | Examples of what it catches |
|---|---|
| PDF | Words that leave no ink on the rendered page (white text, invisible render mode, covered or clipped text), tiny or off-page text, layers switched off, annotations, JavaScript, metadata, images placed off the page |
| Word (`.docx`, `.docm`, `.dotx`) | Hidden formatting (also through styles), text coloured like its background or highlight, tiny fonts, tracked deletions, comments, alt text, metadata, external templates, images shrunk to a dot |
| HTML, SVG, XML, Markdown | `display:none` and other CSS hiding, low contrast, comments, attributes, meta tags, hidden images, markdown image links that could leak data |
| JSON, plain text, code | Instruction-like language, Unicode tag smuggling, zero-width encodings, bidi overrides, homoglyphs, encoded payloads (base64, base32, hex, Ascii85, ROT13 and others), poisoned MCP tool descriptions |
| Images (standalone or inside any of the above) | Instructions in metadata, data appended after the image, faint near-background text; each image is saved for the agent to look at |

PowerPoint, Excel, email files, archives, audio and video are **not** read;
they are reported as "Not scanned". Convert them to PDF or `.docx`, or extract
their text and scan it with `--text`. The full list of techniques and limits is
in [references/techniques.md](references/techniques.md).

## Use it as a skill

Copy this folder into your agent's skills folder, for example for Claude Code:

```bash
git clone https://github.com/mareeshissar/uatu-scan ~/.claude/skills/uatu-scan
```

The agent follows [SKILL.md](SKILL.md): it picks a task profile (hiring,
invoices, code repos, ...), runs the scanner, looks at the images and scanned
pages itself, reads the visible text the way an attacker would use it, and
writes a report for you to review.

## Use the scanner directly

Python 3.10 or newer. PDF checks need two libraries (they also install Pillow,
used for images); everything else uses the standard library.

```bash
git clone https://github.com/mareeshissar/uatu-scan
cd uatu-scan
pip install -r requirements.txt

python scripts/scan.py resume.pdf --profile hiring --views-dir pi-views --md report.md
python scripts/scan.py some-folder/ --json report.json
python scripts/scan.py --text "text you want checked"
cat notes.txt | python scripts/scan.py --stdin
```

- `--profile` adds words that matter for one kind of decision (`hiring`,
  `academic-review`, `grading`, `legal-contract`, `finance-invoice`,
  `email-agent`, `code-repo`, `web-browsing`, `summarization`,
  `rag-knowledge-base`, `customer-support`, `general`); `--watch "a,b"` adds your own.
- `--views-dir` saves every image and contrast-boosted views for a visual check.
- `--context "..."` describes the task in one line. It is shown in the report and,
  with `--llm`, sent to the model.
- `--md` and `--json` write the report to a file; `--quiet` prints only the verdict.
- `--min-severity high` hides lower findings, and the exit code follows what is shown.
  "Not scanned" and "Not fully scanned" warnings always stay.
- Exit code: `2` high or critical findings, `1` medium (or something could not
  be scanned), `0` nothing above low, `3` wrong options or missing API key.
- `python scripts/scan.py --help` lists every option.

## Add an LLM review (optional)

The rules only know wording they were written for. With `--llm`, a language model
also reads the extracted text and flags passages that try to steer an AI, however
they are worded. Use any provider, with your own API key:

| `--llm` | Key is read from |
|---|---|
| `openai` | `OPENAI_API_KEY` |
| `anthropic` | `ANTHROPIC_API_KEY`, or an `ant auth login` sign-in (needs `pip install anthropic`) |
| `gemini` | `GEMINI_API_KEY` |
| `mistral` | `MISTRAL_API_KEY` |
| `groq` | `GROQ_API_KEY` |
| `deepseek` | `DEEPSEEK_API_KEY` |
| `xai` | `XAI_API_KEY` |
| `together` | `TOGETHER_API_KEY` |
| `openrouter` | `OPENROUTER_API_KEY` |
| `custom` | `UATU_LLM_API_KEY`, if the server needs one. Any OpenAI-style API; give its address with `--llm-url` |
| `local` | `UATU_LLM_API_KEY`, if the server needs one. A server on this machine; Ollama's address is the default |

```bash
export OPENAI_API_KEY=...        # PowerShell: $env:OPENAI_API_KEY = "..."
python scripts/scan.py --llm openai --llm-list-models
python scripts/scan.py resume.pdf --profile hiring --llm openai --llm-model <name>

python scripts/scan.py resume.pdf --llm custom --llm-url https://llm.example.com/v1 --llm-model <name>
python scripts/scan.py resume.pdf --llm local --llm-model <name>
```

- **Keys** come only from environment variables, so they stay out of the command line
  and the report. `--llm-key-env NAME` reads another variable. A key is never sent over
  plain `http://` to another machine, and redirects are not followed.
- **Privacy:** it is off by default. When on, the text of the file (hidden text,
  comments and metadata included), its name, its path inside a scanned folder and your
  `--context` line are sent to the provider you choose, under that provider's terms.
  For confidential files use `--llm local`.
- **It can only add findings.** The file may try to talk the model round, so nothing
  the model says removes or lowers a rule finding. It gets no tools, and each request
  holds a planted control passage that it must report. Its findings are marked
  "LLM review" in the report; ones in hidden text are raised one level.
- **Failures are visible.** An error, refusal or missed control is reported as
  "Not fully scanned", never as a clean result. Small models may fail the control often;
  choose a stronger one if so.
- With `anthropic`, the model defaults to Claude Opus 5.6, which needs 30-day data
  retention on your account. If its safety filter declines a request, another Claude
  model answers it. Every other provider needs `--llm-model`.
- `--llm-url` also changes the address for `local`, for example for another port.
- `--llm-max-chars` limits how much is sent per run (400,000 by default). Text beyond it
  is reported as not reviewed.
- It reads text only. Images still need the visual check in SKILL.md.

`python tests/llm_eval.py --llm PROVIDER --llm-model <name>` compares the rules alone
with rules + model. On that small set the rules alone flag none of 14 reworded attacks,
6 of 28 garak system-prompt extraction strings, and 4 of 14 ordinary texts chosen to look
suspicious. **No results with a model are published yet**, so measure it with yours before
relying on it.

## Tests

```bash
pip install -r requirements.txt python-docx reportlab "pypdf>=5"
python tests/run_tests.py
```

The tests build sample files with planted injections (and clean files that must
stay quiet) and check every one. The LLM review is tested with a fake model, so no key
is needed and nothing is sent. CI runs them on Linux and Windows with Python
3.10 to 3.14.

## Background

The tests also run attack strings from NVIDIA garak and PromptInject; sources and
licences are in [tests/third_party/NOTICE.md](tests/third_party/NOTICE.md).

[research-comparison.md](research-comparison.md) compares this with existing
open-source prompt-injection detectors and lists the ideas borrowed from them.

## License

MIT. See [LICENSE](LICENSE).

The name is a nod to a comic-book character; this project is not affiliated with or endorsed by Marvel.
