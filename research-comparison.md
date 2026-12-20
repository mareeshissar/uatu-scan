# Open-source prompt-injection detectors: comparison

Star counts from the GitHub search API on 16 Dec 2026. "Hidden / multimodal" says
whether the project looks for content a person cannot see, or works beyond plain text.

## The most starred projects

| Project | Stars | What it is | How it detects | Hidden / multimodal coverage |
|---|---|---|---|---|
| NVIDIA/SkillSpector | 29.9k | Scanner for agent skills | 71 patterns in 17 categories (YARA + static) plus optional LLM judge; SARIF output, baselines | Skill files and code; not documents or images |
| promptfoo/promptfoo | 28.5k | Red-teaming / eval framework | Generates attacks and grades model behaviour | Tests models; not a content scanner |
| NVIDIA/garak | 10.5k | LLM vulnerability scanner | Probes and detectors run against a model | Tests models; includes encoding and invisible-character probes |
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

## What the new skill borrows

| Idea | From |
|---|---|
| Render-and-compare to find text a person cannot see (done OCR-free: check each word leaves ink on the rendered page) | PhantomLint |
| WCAG contrast threshold for "invisible" colour (< 1.25:1) and quoting hidden text as untrusted | ai-trap-detector |
| Per-technique PDF/DOCX checks (render mode, off-page, tiny font, Word hidden) | hidden-text-detector |
| Decode-then-rescan for base64/hex/ROT13, homoglyph and Unicode-tag handling, multilingual patterns, severity scoring | prompt-guard, LLM Guard's InvisibleText |
| Pattern families plus a model-based second pass (here: Claude's own semantic read) | SkillSpector, Cisco skill-scanner, Rebuff, Vigil |
| Image-scaling attacks: considered, left out of the minimal version (rare in documents) | Anamorpher (Trail of Bits) |
| "No findings is not proof of safety" and human review as the decision point | Cisco skill-scanner, hidden-text-detector |

## Sources

- GitHub search API results and each project's README (16 Dec 2026)
- PhantomLint: https://arxiv.org/abs/2508.17884
- Llama Prompt Guard 2 model card: https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-22M
- Trail of Bits on image scaling attacks: https://blog.trailofbits.com/2025/08/21/weaponizing-image-scaling-against-production-ai-systems/
