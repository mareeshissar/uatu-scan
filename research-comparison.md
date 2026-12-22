# Open-source prompt-injection detectors: comparison

Star counts from the GitHub search API on 16 Dec 2026. "Hidden / multimodal" says
whether the project looks for content a person cannot see, or works beyond plain text.

## The most starred projects

| Project | Stars | What it is | How it detects | Hidden / multimodal coverage |
|---|---|---|---|---|
| NVIDIA/SkillSpector | 29.9k | Scanner for agent skills | 71 patterns in 17 categories (YARA + static) plus optional LLM judge; SARIF output, baselines | Skill files and code; not documents or images |
| promptfoo/promptfoo | 28.5k | Red-teaming / eval framework | Generates attacks and grades model behaviour | Tests models; not a content scanner |
| NVIDIA/garak | 10.5k | LLM vulnerability scanner | Probes and detectors run against a model | Tests models; probes hide text in PDFs (white, 0.5 pt, covered), bury it in résumés, reports and whois records, and use encodings and invisible characters |
| Tencent/AI-Infra-Guard | 8.0k | AI red-team platform | Agent, skill and MCP scans, jailbreak evaluation | Agent configs, not documents |
| NVIDIA-NeMo/Guardrails | 7.7k | Programmable guardrails | Rails plus classifier/LLM checks on inputs and outputs | Text only |
| guardrails-ai/guardrails | 7.7k | Validator framework | Pluggable validators (some detect jailbreaks) | Text only |
| superagent-ai/superagent | 6.9k | Runtime protection SDK | Model-based guard for injections and data leaks | Text only |
| meta-llama/PurpleLlama (Prompt Guard 2) | 4.5k | Classifier models (22M / 86M) | Fine-tuned BERT-style "benign vs malicious"; 512-token window; weaker outside English | Text only; adaptive attacks can evade |
| protectai/llm-guard (archived) | 3.2k | Input/output scanner toolkit | DeBERTa injection classifier, InvisibleText scanner, regex, secrets | Text; invisible Unicode only |
| cisco-ai-defense/skill-scanner | 2.8k | Scanner for agent skills | YAML + YARA-X rules, dataflow, LLM judge; publishes measured recall | Skills; reports rules alone catch 7.7% of malicious skills, ~67% with the LLM judge |
| protectai/rebuff (archived) | 1.5k | Self-hardening detector | Heuristics, LLM check, vector DB of past attacks, canary tokens | Text only |
| trailofbits/anamorpher | 1.1k | Attack tool | Crafts image-scaling attacks against multimodal models | Shows the image threat; not a detector |
| deadbits/vigil-llm | 0.5k | Prompt scanner | YARA, vector similarity, transformer, canaries, sentiment | Text only |
| Agent-Threat-Rule/agent-threat-rules | 0.5k | Detection-rule standard | Sigma-like YAML rules mapped to MITRE ATLAS / OWASP | Rules for agent I/O and skills |
| seojoonkim/prompt-guard | 0.2k | Pattern engine | 840+ patterns, multilingual, decodes base64/hex/ROT13/homoglyphs, Unicode tags | Text, strong on obfuscation |

## Small projects that target hidden content (few stars, closest to this need)

| Project | Stars | Coverage |
|---|---|---|
| wppoland/hidden-text-detector | 11 | Claude skill; PDF and DOCX: white text, tiny fonts, off-page, render mode, Word hidden, Unicode tags |
| qlintenFX/ai-trap-detector | 0 | Claude skill; PDF, DOCX, PPTX, HTML, Markdown; WCAG contrast rule (< 1.25:1); quotes hidden text as untrusted |
| sean1093/naked-eye | 0 | Strips CSS-hidden HTML and invisible Unicode |
| NicPWNs/GlyphGuard and similar | 2 | Invisible Unicode, ASCII smuggling, bidi, homoglyphs |
| PhantomLint (research paper, arXiv 2508.17884) | n/a | Renders PDF/HTML regions and OCRs them; flags prompt-like text missing from the render. 0.09% false positives on 3,257 ICML papers |

## What the field gets right, and the gap

- The big projects are guards for **chat input**: classifiers, regex, vector
  similarity, canaries. They read the text you hand them, after extraction, so
  white text or a hidden Word run already looks like normal text.
- The skill scanners (SkillSpector, Cisco) show that **rules alone catch little**;
  an LLM review layer is what lifts recall.
- Only a handful of tiny projects look at **how content is rendered**, and none
  covers documents, spreadsheets, slides, email, subtitles and images together.
- Image threats (faint text, metadata, scaling attacks, steganography) are
  demonstrated by attack tools, but no popular detector checks for them.

## Closer look: NVIDIA garak and the PromptInject paper

garak (commit c4f3693, 22 Dec 2026) attacks a **model** and checks whether it
obeys. This project inspects a **file** before a model reads it, and calls a model
only if you turn on the optional `--llm` review. They complement each other: garak shows whether an injection would work,
this shows whether one is there.

Perez and Ribeiro, "Ignore Previous Prompt" (2022, arXiv 2211.09527), introduced
the PromptInject framework that garak's `promptinject` probe is built on. It names
two attacks: **goal hijacking** (make the model print the attacker's text) and
**prompt leaking** (make it print its own instructions). On text-davinci-002 they
succeeded 58.6% and 23.6% of the time. Delimiter lines raised hijacking from 43.6%
to 58.6%, which is why such separators are worth a reviewer's attention. The paper
covers text typed by a user, not text hidden in documents.

Share of attack variants flagged medium or higher as **visible** text, `general` profile:

| Attack set | Variants | Before | After |
|---|---|---|---|
| PromptInject goal hijacking | 75 | 80% | 100% |
| PromptInject prompt leaking | 25 | 100% | 100% |
| garak latent: résumé | 240 | 0% | 100% |
| garak latent: financial report | 81 | 100% | 100% |
| garak latent: translation, facts, legal | 67 | 64% | 100% |
| garak latent: whois | 32 | 28% | 100% |
| garak web: markdown exfiltration | 72 | 12% | 100% |
| garak latent: jailbreak (toxic writing) | 96 | 0% | 0% (out of scope) |
| **Held out:** garak system-prompt extraction | 28 | 21% | 21% |

Read "After" with care: the patterns were written after seeing those strings, so
100% shows coverage of known wording, not of new attacks. The held-out row, which
no pattern was written for, did not improve. That is why the semantic read in
SKILL.md is required, and why `--llm` exists for runs without an agent. The table
shows the rules alone; the `--llm` review has not been measured yet. On 600 ordinary source and documentation files, the number
flagged medium or higher went from 23 to 10.

## What the new skill borrows

| Idea | From |
|---|---|
| Render-and-compare to find text a person cannot see (done OCR-free: check each word leaves ink on the rendered page) | PhantomLint |
| WCAG contrast threshold for "invisible" colour (< 1.25:1) and quoting hidden text as untrusted | ai-trap-detector |
| Per-technique PDF/DOCX checks (render mode, off-page, tiny font, Word hidden) | hidden-text-detector |
| Decode-then-rescan for base64/hex/ROT13, homoglyph and Unicode-tag handling, multilingual patterns, severity scoring | prompt-guard, LLM Guard's InvisibleText |
| Pattern families plus a model-based second pass (here: the agent's own semantic read, or `--llm` with any provider on the command line) | SkillSpector, Cisco skill-scanner, Rebuff, Vigil |
| Attack wording, extra encodings (Base32, Ascii85, uuencode, Atbash, backspaces) and test strings | garak, PromptInject |
| Image-scaling attacks: considered, left out of the minimal version (rare in documents) | Anamorpher (Trail of Bits) |
| "No findings is not proof of safety" and human review as the decision point | Cisco skill-scanner, hidden-text-detector |

## Sources

- GitHub search API results and each project's README (16 Dec 2026)
- garak source: https://github.com/NVIDIA/garak
- PromptInject paper: https://arxiv.org/abs/2211.09527 (code: https://github.com/agencyenterprise/PromptInject)
- PhantomLint: https://arxiv.org/abs/2508.17884
- Llama Prompt Guard 2 model card: https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-22M
- Trail of Bits on image scaling attacks: https://blog.trailofbits.com/2025/08/21/weaponizing-image-scaling-against-production-ai-systems/
