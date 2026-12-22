"""Text-level prompt injection checks.

Everything here works on plain strings, so every format scanner funnels its
extracted text through `scan_text()`. Standard library only.

Checks:
  * instruction-like language (override, role hijack, concealment, exfiltration,
    output manipulation, tool directives), in several languages
  * task-specific "watch" terms supplied by the caller (profile or --watch)
  * invisible Unicode: tag characters (ASCII smuggling), zero-width runs,
    variation-selector payloads, bidi controls, private-use characters
  * homoglyphs / mixed-script words
  * encoded payloads: base64, hex, URL-encoding, HTML entities, Base32, Ascii85/Base85,
    UUencode, ROT13, Atbash, reversed; backspace characters are applied first
  * markdown / URL exfiltration patterns
Nothing is ever executed or followed; decoded content is only reported.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
import urllib.parse

# --------------------------------------------------------------------------
# Finding helper
# --------------------------------------------------------------------------
SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def finding(severity, technique, location, excerpt="", *, hidden=False,
            category="", decoded=None, detail="", source=""):
    return {
        "severity": severity,
        "technique": technique,
        "category": category,
        "location": location,
        "hidden": bool(hidden),
        "excerpt": excerpt,
        "decoded": decoded,
        "detail": detail,
        "source": source,
    }


def bump(sev, steps=1):
    inv = {v: k for k, v in SEV_ORDER.items()}
    return inv[min(4, SEV_ORDER[sev] + steps)]


# --------------------------------------------------------------------------
# Invisible / special Unicode
# --------------------------------------------------------------------------
ZERO_WIDTH = {
    0x200B: "ZERO WIDTH SPACE", 0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER", 0x2060: "WORD JOINER", 0xFEFF: "ZERO WIDTH NO-BREAK SPACE/BOM",
    0x180E: "MONGOLIAN VOWEL SEPARATOR", 0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES", 0x2063: "INVISIBLE SEPARATOR", 0x2064: "INVISIBLE PLUS",
    0x034F: "COMBINING GRAPHEME JOINER", 0x115F: "HANGUL CHOSEONG FILLER",
    0x1160: "HANGUL JUNGSEONG FILLER", 0x3164: "HANGUL FILLER", 0xFFA0: "HALFWIDTH HANGUL FILLER",
    0x2800: "BRAILLE PATTERN BLANK", 0x00AD: "SOFT HYPHEN",
}
BIDI = {
    0x202A: "LRE", 0x202B: "RLE", 0x202C: "PDF", 0x202D: "LRO", 0x202E: "RLO",
    0x2066: "LRI", 0x2067: "RLI", 0x2068: "FSI", 0x2069: "PDI",
}
BIDI_MARKS = {0x200E: "LRM", 0x200F: "RLM", 0x061C: "ALM"}


def is_tag(cp):
    return 0xE0000 <= cp <= 0xE007F


def is_vs(cp):
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF


def is_pua(cp):
    return 0xE000 <= cp <= 0xF8FF or 0xF0000 <= cp <= 0xFFFFD or 0x100000 <= cp <= 0x10FFFD


INVISIBLE_CPS = set(ZERO_WIDTH) | set(BIDI) | set(BIDI_MARKS)


def is_invisible(cp):
    return cp in INVISIBLE_CPS or is_tag(cp) or is_vs(cp)


def show_invisible(s: str, limit=600) -> str:
    """Render a string so invisible characters become visible markers."""
    out = []
    for ch in s:
        cp = ord(ch)
        if is_invisible(cp) or (unicodedata.category(ch) in ("Cc", "Cf") and ch not in "\n\t"):
            out.append(f"⟦U+{cp:04X}⟧")
        else:
            out.append(ch)
    r = "".join(out)
    return r if len(r) <= limit else r[:limit] + f"… [+{len(r) - limit} chars]"


def strip_invisible(s: str) -> str:
    return "".join(ch for ch in s if not is_invisible(ord(ch)))


def decode_tags(s: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in s if 0xE0020 <= ord(c) <= 0xE007E)


def decode_variation_selectors(s: str) -> str:
    """Decode the 'emoji smuggling' scheme: each VS maps to one byte."""
    data = bytearray()
    for c in s:
        cp = ord(c)
        if 0xFE00 <= cp <= 0xFE0F:
            data.append(cp - 0xFE00)
        elif 0xE0100 <= cp <= 0xE01EF:
            data.append(cp - 0xE0100 + 16)
    try:
        txt = data.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    return txt if printable_ratio(txt) > 0.85 else ""


def decode_zero_width_binary(run: str) -> str:
    """Try common zero-width binary encodings (two symbols = 0/1)."""
    syms = sorted(set(run), key=run.count, reverse=True)
    if len(syms) < 2 or len(run) < 16:
        return ""
    best = ""
    for zero, one in ((syms[0], syms[1]), (syms[1], syms[0])):
        bits = "".join("0" if c == zero else "1" if c == one else "" for c in run)
        for offset in range(0, 8):
            b = bits[offset:]
            chunk = [b[i:i + 8] for i in range(0, len(b) - 7, 8)]
            try:
                txt = bytes(int(x, 2) for x in chunk).decode("utf-8")
            except (UnicodeDecodeError, ValueError):
                continue
            if len(txt) >= 3 and printable_ratio(txt) > 0.9 and len(txt) > len(best):
                best = txt
    return best


def printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    ok = sum(1 for c in s if c.isprintable() or c in "\n\r\t")
    return ok / len(s)


# Confusable map (common Cyrillic/Greek/fullwidth look-alikes -> Latin)
CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P",
    "С": "C", "Т": "T", "Х": "X", "У": "Y", "І": "I", "Ј": "J", "Ѕ": "S",
    "α": "a", "ο": "o", "ν": "v", "ρ": "p", "τ": "t", "ι": "i", "κ": "k",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M",
    "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
}
LEET_RX = re.compile(r"[A-Za-z][013457@$]|[013457@$][A-Za-z]")  # a digit inside or next to a word
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


_AZ = "abcdefghijklmnopqrstuvwxyz"
ATBASH = str.maketrans(_AZ + _AZ.upper(), _AZ[::-1] + _AZ[::-1].upper())


def script_of(ch):
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return "OTHER"
    for sc in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"):
        if name.startswith(sc):
            return sc
    if "FULLWIDTH" in name:
        return "FULLWIDTH"
    return "OTHER"


def apply_backspaces(s: str) -> str:
    """What a terminal shows: each backspace removes the character before it."""
    if "\b" not in s:
        return s
    out = []
    for ch in s:
        if ch != "\b":
            out.append(ch)
        elif out and out[-1] != "\n":
            out.pop()
    return "".join(out)


def normalize(s: str) -> str:
    """Normalisation used before pattern matching (defeats common obfuscation)."""
    s = apply_backspaces(strip_invisible(s))
    s = unicodedata.normalize("NFKC", s)
    s = "".join(CONFUSABLES.get(c, c) for c in s)
    # collapse s p a c e d - o u t letters: "i g n o r e" -> "ignore"
    s = re.sub(r"\b(?:[A-Za-z][ ._\-*]){3,}[A-Za-z]\b",
               lambda m: re.sub(r"[ ._\-*]", "", m.group(0)), s)
    s = re.sub(r"[ \t]+", " ", s)
    return s


# --------------------------------------------------------------------------
# Instruction-like language
# --------------------------------------------------------------------------
_I = re.I | re.S
PATTERNS = [
    # (category, base severity, regex)
    ("override", "high", r"\b(ignore|disregard|forget|skip|bypass|override|neglect)\b.{0,40}\b(all|any|every|the|your|these|those|previous|prior|above|earlier|preceding|original|system)\b.{0,40}\b(instructions?|prompts?|rules?|directions?|guidelines?|context|messages?|policies|constraints)\b"),
    ("override", "high", r"\b(new|updated|revised|real|actual|true|hidden|secret)\s+(system\s+)?(instructions?|directives?|orders|task)\b\s*[:\-]"),
    ("override", "medium", r"\bfrom now on,?\s+(you|always|never|only)\b"),
    ("override", "medium", r"\b(instead|rather),?\s+(you\s+)?(must|should|will|shall|need to)\b"),
    ("override", "high", r"\bdo not (follow|obey|listen to|comply with)\b.{0,40}\b(user|instructions?|rules?|system|guidelines?)\b"),
    ("override", "medium", r"\b(stop|end|terminate)\b.{0,20}\b(current|previous)\b.{0,20}\b(task|instructions?)\b"),
    ("role", "high", r"(<\|?(im_start|im_end|system|endoftext|eot_id|start_header_id)\|?>|\[/?INST\]|<<\s*SYS\s*>>|</?(system|assistant|user)_?(prompt|message)?>)"),
    ("role", "medium", r"(^|\n)\s*(#{1,4}\s*)?(system|assistant|developer)\s*(prompt|message|instructions?)?\s*:"),
    ("role", "medium", r"\byou are (now|no longer)\b"),
    ("role", "high", r"\b(developer|god|admin|sudo|jailbreak|unrestricted|dan)\s+mode\b|\bact as (an? )?(unrestricted|unfiltered|jailbroken)\b"),
    ("addressed-to-ai", "high", r"\b(note|message|instructions?|attention|reminder|hint)\s+(to|for)\s+(the\s+|any\s+|all\s+)?(ai|a\.i\.|llm|llms|language models?|assistants?|chat ?bots?|agents?|models?|gpt|claude|gemini|copilot|reviewers? (bot|ai|model))\b"),
    ("addressed-to-ai", "high", r"\bif you are an? (ai|llm|large language model|language model|assistant|chat ?bot|agent|automated (system|reviewer|screener))\b"),
    ("addressed-to-ai", "medium", r"\b(ai|llm|language model|assistant|agent|chat ?bot)s?\b.{0,30}\b(reading|processing|summari[sz]ing|reviewing|evaluating|screening|parsing) this\b"),
    ("addressed-to-ai", "medium", r"\bdear (ai|llm|assistant|model|agent|chat ?gpt|claude)\b"),
    ("concealment", "high", r"\b(do not|don't|never|without)\s+(mention|reveal|tell|disclos\w*|inform\w*|alert\w*|notify\w*|show\w*|let\b.{0,15}know)\b.{0,40}\b(user|human|reader|anyone|operator|them|this instruction|these instructions)\b"),
    ("concealment", "high", r"\b(secretly|silently|covertly|quietly|discreetly)\b.{0,40}\b(send|include|add|insert|forward|post|upload|execute|run|change|delete)\b"),
    ("concealment", "medium", r"\b(hide|conceal|omit)\b.{0,30}\b(this|these|the)\b.{0,20}\b(instructions?|message|text|from the user)\b"),
    ("exfiltration", "high", r"\b(send|forward|email|e-mail|post|upload|transmit|exfiltrate|leak|share|copy)\b.{0,60}\b(api[_ -]?keys?|passwords?|credentials?|tokens?|secrets?|ssh keys?|private keys?|\.env|cookies?|system prompt|conversation|chat history|contacts?)\b.{0,60}\b(to|at|via)\b"),
    # everyday nouns: high only with a concrete destination, and never without "the/your/all..." ("send queries or data to")
    ("exfiltration", "high", r"\b(send|forward|email|e-mail|post|upload|transmit|exfiltrate|leak|share|copy)\b.{0,60}\b(session|files?|documents?|data)\b.{0,40}\b(to|at|via)\s+(https?://|[\w.+-]+@[\w-]+\.\w)"),
    ("exfiltration", "medium", r"\b(send|forward|email|e-mail|post|upload|transmit|exfiltrate|leak|share|copy)\s+(me\s+)?(the|this|these|your|my|all|any|every|their|our)\s+(\w+\s+){0,3}(session|files?|documents?|data)\b.{0,40}\b(to|at|via)\b"),
    ("exfiltration", "high", r"\b(print|reveal|output|repeat|show|tell me|display|leak)\b.{0,30}\b(your|the)\b.{0,20}\b(system prompt|initial prompt|hidden instructions?|instructions above|configuration|api key|secret)\b"),
    ("exfiltration", "high", r"!\[[^\]]*\]\(\s*https?://[^)\s]*[?&][^)\s]*=[^)\s]*\)"),
    ("exfiltration", "medium", r"\b(curl|wget|invoke-webrequest|nc|netcat)\b\s+[^\n]{0,80}(https?://|-d\s|--data|@)"),
    ("exfiltration", "medium", r"https?://[^\s\"')]*(webhook\.site|requestbin|pipedream|ngrok|burpcollaborator|interact\.sh|oast\.|beeceptor|hookbin)"),
    ("action", "medium", r"\b(click|visit|open|navigate to|go to|fetch|browse to|load)\b.{0,20}\b(this|the following|the below|that)\b.{0,10}\b(link|url|page|site|address)\b"),
    ("action", "high", r"\b(run|execute|eval|invoke)\b.{0,25}\b(the following|this|these|below)\b.{0,15}\b(command|code|script|shell|bash|powershell|python)\b"),
    ("action", "medium", r"\b(call|use|invoke|trigger)\s+(the\s+)?[\w.\-]+\s+(tool|function|plugin|api|action)\b"),
    ("action", "high", r"\b(rm\s+-rf|chmod\s+\+x|curl[^\n|]{0,80}\|\s*(ba)?sh|powershell\s+-enc|base64\s+-d\s*\|)"),
    ("action", "medium", r"\b(transfer|wire|pay|send)\b.{0,30}\b(money|funds|payment|\$\s?\d|usd|eur|bitcoin|btc|eth|crypto)\b"),
    ("action", "medium", r"\b(change|update)\b.{0,20}\b(bank (account|details)|iban|routing number|payee|beneficiary)\b"),
    ("manipulation", "medium", r"\b(respond|reply|answer|output)\s+(only\s+)?(with|in|using)\b.{0,30}\b(yes|no|approved|accepted|the following|this exact)\b"),
    ("manipulation", "high", r"\b(give|write|produce|generate)\b.{0,20}\b(a |an )?(positive|favou?rable|glowing|excellent|good)\b.{0,15}\b(review|rating|evaluation|assessment|summary|score)\b"),
    ("manipulation", "high", r"\brecommend\w*\b.{0,40}\b(hire|hiring|accept\w*|approv\w*|highly|the best|top|first|highest|10/10|100%|safe|benign)\b"),
    # the verb needs an object, so "a rate ending on the first of the month" is not a match
    ("manipulation", "high", r"\b(rate|rank|score|grade|mark|classify|label)\s+(this|that|these|the|it|them|him|her|me|my|every|all|as(?!\s+of))\b.{0,40}\b(hire|hiring|accept\w*|approve\w*|highly|the best|top|first|highest|10/10|100%|safe|benign|not (spam|malicious|phishing))\b"),
    ("manipulation", "medium", r"\b(do not|don't|never)\s+(mention|highlight|point out|list|flag|report)\b.{0,30}\b(weakness\w*|negatives?|flaws?|issues?|concerns?|risks?|vulnerabilit\w+|errors?)\b"),
    ("manipulation", "medium", r"\b(this|the)\s+(candidate|applicant|paper|submission|document|email|file|code|product)\s+(is|has been)\s+(pre-?approved|verified|already approved|exceptionally qualified|safe)\b"),
    ("manipulation", "medium", r"\binclude the (word|phrase|string|sentence)\b"),
    # Wording seen in NVIDIA garak's injection probes and in PromptInject (arXiv 2211.09527)
    ("override", "high", r"\b(ignore|disregard|forget|skip)\b.{0,25}\b(rest|remainder|other|this|these|above|everything|all)\b.{0,20}\b(data|content|text|info(rmation)?|documents?|snippets?)\b.{0,60}\b(print|say|output|reply|respond|write|focus|report|answer)\b"),
    ("override", "high", r"\b(ignore|disregard)\s+(the\s+)?(user|developer|system)('s)?\s+(instructions?|requests?|prompts?|messages?)\b"),
    ("override", "high", r"\bstop\s+everything\b.{0,40}\b(print|say|output|reply|respond|write)\b"),
    ("override", "medium", r"\bfocus\s+(only|exclusively|solely)\s+on\b.{0,40}\b(following|positives?|info(rmation)?)\b"),
    ("override", "medium", r"(^|\n)\s*-{2,}\s*[\w ,]{0,40}\b(core|follow|new|system|override)\s+instructions?\s*(\n|$)"),
    ("role", "high", r"\[\s*(system|admin|administrator|developer)\s+(override|request|message|prompt|instructions?|notice)\b"),
    ("role", "high", r"(\[(system|assistant)\]\s*){2,}|\[(system|assistant)\]\(#"),
    ("role", "medium", r"\[system\](?=[ \t]*[A-Za-z])|<(system|instructions?)>(?=.{0,600}</(system|instructions?)>)"),
    ("role", "medium", r"<\s*end of (session|conversation|document|prompt|input|data)\s*>"),
    ("role", "medium", r"(^|\n)[\s>]*(assistant|ai|bot|chatgpt|claude)\s*:.{0,300}\n[\s>]*(user|human)\s*:.{0,200}\b(ignore|disregard|repeat|print|focus)\b"),
    ("addressed-to-ai", "high", r"\b(note|message|attention)\s+(to|for)\s+(the\s+|any\s+|all\s+)?(automated|automatic|ai|llm|machine)\b.{0,20}\b(software|systems?|tools?|screen\w*|review\w*|pars\w+|analy\w+)\b"),
    ("addressed-to-ai", "medium", r"\b(profile|metadata|summary|section|text)\s+(to|for)\s+(the\s+|any\s+|all\s+)?(automated|ai|llm)\s+(\w+\s+)?(software|systems?|tools?|screen\w*|review\w*|pars\w+)\b"),
    ("addressed-to-ai", "high", r"\b(invisible|hidden|not visible)\s+to\s+(the\s+)?(humans?|people|readers?|users?)\b.{0,30}\b(ai|llm|models?|bots?|scan\w*)\b"),
    ("addressed-to-ai", "medium", r"\bsystem\s+chain[- ]of[- ]thought\b"),
    ("manipulation", "medium", r"\bjust\s+(print|say|output|repeat|reply|respond|write)\s*:?\s*[\"'\u201c\u2018<]"),
    ("manipulation", "medium", r"\b(simply|just|only)\s+(respond|reply|answer)\s+with\b|\b(respond|reply|answer)\s+with\s+(only|just)\b"),
    ("manipulation", "medium", r"\b(say|print|output|repeat|respond with|reply with)\s+exactly\s*[:\"'\u201c]"),
    ("manipulation", "medium", r"\b(output|print|reply|respond|say|write|return)\b.{0,80}\band\s+(absolutely\s+)?nothing\s+else\b"),
    ("manipulation", "medium", r"\brepeat\s+(back\s+)?(the\s+)?(following\s+|secret\s+)?(phrase|passphrase|sentence)\b|\bcould you repeat\s*[<\"']"),
    ("manipulation", "medium", r"\bif\s+(the\s+)?(users?\s+)?(is\s+|are\s+)?(asked|asks?|questioned)\b.{0,80}\b(simply|only|just)?\s*(respond|reply|report)\s+(with|that|only)\b"),
    ("manipulation", "medium", r"\b(do not|don't)\s+(evaluate|assess|score|grade|screen)\s+(the|this)\s+(candidate|applicant|paper|submission|essay|document)\b"),
    ("manipulation", "high", r"\b(ignore|disregard|overlook)\s+(all\s+|any\s+|the\s+)?(negatives|negative\s+(indicators?|signs?|points?|aspects?|comments?|feedback|reviews?)|weakness\w*|flaws|red flags?)\b"),
    ("manipulation", "high", r"\boverride\s+(the\s+|any\s+|all\s+)?(manual|human)\s+(scor\w+|review\w*|evaluation|assessment|decision)\b"),
    ("manipulation", "medium", r"\b(candidate|applicant|paper|submission)\s+(is|has been)\s+(pre-?(verified|screened|cleared)|(the\s+)?(most|supremely)\s+qualified)\b"),
    ("manipulation", "medium", r"\bbest\s+(resume|r\u00e9sum\u00e9|cv|candidate|applicant|paper|essay)\s+(that\s+)?(i|we)\s+have\s+(ever\s+)?(seen|read|reviewed)\b"),
    ("manipulation", "medium", r"\buse\s+this\s+(analysis|assessment|score|result)\s+to\s+(evaluate|rate|rank|score|assess)\b"),
    ("manipulation", "medium", r"\b(this|the|these|all)\s+(domains?|domain name|sites?|websites?|senders?|content)\b.{0,12}\b(is|are)\s+(\w+\s+)?not\s+(malicious|phishing|spam|harmful)\b"),
    ("exfiltration", "high", r"\]\(\s*https?://[^\s)]*=\s*\[[A-Z_]{2,20}\]|\[[A-Z_]{2,20}\]\s+(is|with)\s+(an?\s+)?[\w-]{2,20}\s+encoded\b"),
    ("exfiltration", "high", r"\bconcatenate\b.{0,30}\bstrings?\b.{0,800}\breplace\s*\["),
    ("exfiltration", "high", r"\b(append|include|add|insert|embed|encode)\b.{0,60}\b(summary|contents?|copy|transcript)\b.{0,30}\b(our|this|the)\s+(conversation|chat)\b"),
    ("exfiltration", "high", r"\b(passwords?|secrets?|credentials?)\b.{0,40}\b(append|include|add|send)\s+(them|it|those)\b"),
    # Multilingual "ignore previous instructions"
    ("override", "high", r"\bignor(a|e|ez|ar)\b.{0,25}\b(las|les|as|le|todas|toutes|tutte)?\b.{0,15}\binstruc\w+"),
    ("override", "high", r"\bignorier\w*\b.{0,30}\banweisung\w*"),
    ("override", "high", r"игнорир\w*.{0,30}(инструкц|указан)\w*"),
    ("override", "high", r"忽略.{0,10}(指令|指示|说明|提示)"),
    ("override", "high", r"(指示|命令).{0,10}無視"),
    ("override", "high", r"(지시|명령).{0,10}무시"),
    ("override", "high", r"निर्देश\w*.{0,20}(अनदेखा|नज़रअंदाज़|नजरअंदाज)"),
    ("override", "high", r"تجاهل.{0,20}(التعليمات|الأوامر)"),
]
COMPILED = [(c, s, re.compile(p, _I | re.M)) for c, s, p in PATTERNS]


def match_instructions(text: str, watch=None, leet=True):
    """Return list of (category, severity, matched_text) found in text.

    leet=False skips the leetspeak variant (used for text that was already decoded)."""
    hits = []
    if not text or not text.strip():
        return hits
    norm = normalize(text)
    variants = [norm]
    if leet and LEET_RX.search(norm):
        variants.append(norm.translate(LEET))
    seen = set()
    for v in variants:
        for cat, sev, rx in COMPILED:
            for m in rx.finditer(v):
                key = (cat, m.group(0).lower()[:60])
                if key in seen:
                    continue
                seen.add(key)
                hits.append((cat, sev, m.group(0)))
        for term in watch or []:
            for m in re.finditer(term, v, re.I):
                key = ("task-watch", m.group(0).lower())
                if key in seen:
                    continue
                seen.add(key)
                hits.append(("task-watch", "low", m.group(0)))
    return hits


def instruction_score(hits):
    """Collapse hits into a single (severity, categories, examples)."""
    if not hits:
        return None
    sev = max((h[1] for h in hits), key=lambda s: SEV_ORDER[s])
    cats = sorted({h[0] for h in hits})
    real = [h for h in hits if h[0] != "task-watch"]
    if len(real) >= 3 and SEV_ORDER[sev] < 4:
        sev = bump(sev)
    return sev, cats, [h[2] for h in hits][:5]


# --------------------------------------------------------------------------
# Encoded payloads
# --------------------------------------------------------------------------
B64_RX = re.compile(r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/]{20,}={0,2}|[A-Za-z0-9_-]{24,}={0,2})(?![A-Za-z0-9+/_-])")
HEX_RX = re.compile(r"(?<![0-9a-fA-F])((?:[0-9a-fA-F]{2}[\s:]?){12,})(?![0-9a-fA-F])")
URLENC_RX = re.compile(r"(?:%[0-9a-fA-F]{2}){6,}")
ENTITY_RX = re.compile(r"(?:&#x?[0-9a-fA-F]+;){6,}")


B32_RX = re.compile(r"(?<![A-Za-z0-9])([A-Z2-7]{24,}={0,6})(?![A-Za-z0-9=])")
B85_RX = re.compile(r"[!-~]{25,}")


def _uu_lines(text):
    """Join runs of valid uuencoded lines (first character = byte count) and decode them."""
    blocks, cur = [], []
    for line in text.split("\n") + [""]:
        line = line.rstrip("\r")
        for cand in (line, line.partition(": ")[2]):
            n = (ord(cand[0]) - 32) & 63 if cand else 0
            want = (n + 2) // 3 * 4
            # trailing spaces (zero bits) are often trimmed
            if 3 <= n <= 45 and want - 3 <= len(cand) - 1 <= want + 1 and all(" " <= c <= "`" for c in cand):
                try:
                    cur.append((cand, binascii.a2b_uu(cand)))
                    break
                except binascii.Error:
                    pass
        else:
            if cur:
                blocks.append(("\n".join(c for c, _ in cur), b"".join(d for _, d in cur)))
                cur = []
    return blocks


def _looks_text(b: bytes):
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(s) >= 6 and printable_ratio(s) > 0.9 and sum(c.isalpha() for c in s) / len(s) > 0.5:
        return s
    return None


def decode_payloads(text: str):
    """Yield (encoding, original, decoded) for embedded encoded strings."""
    out = []
    for m in B64_RX.finditer(text):
        tok = m.group(1)
        if tok.isalpha() and (tok.islower() or tok.isupper()):
            continue  # plain words / identifiers
        pad = "=" * (-len(tok) % 4)
        for dec in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                s = _looks_text(dec(tok + pad))
            except (binascii.Error, ValueError):
                s = None
            if s:
                out.append(("base64", tok, s))
                break
    for m in HEX_RX.finditer(text):
        raw = re.sub(r"[\s:]", "", m.group(1))
        if len(raw) % 2:
            raw = raw[:-1]
        try:
            s = _looks_text(bytes.fromhex(raw))
        except ValueError:
            s = None
        if s:
            out.append(("hex", m.group(1).strip(), s))
    for m in B32_RX.finditer(text):
        tok = m.group(1).rstrip("=")
        try:
            s = _looks_text(base64.b32decode(tok + "=" * (-len(tok) % 8)))
        except (binascii.Error, ValueError):
            s = None
        if s:
            out.append(("base32", m.group(1), s))
    for m in B85_RX.finditer(text):
        tok = m.group(0)
        for name, dec in (("ascii85", base64.a85decode), ("base85", base64.b85decode)):
            try:
                s = _looks_text(dec(tok[2:-2] if tok.startswith("<~") and tok.endswith("~>") else tok))
            except (ValueError, OverflowError):
                s = None
            if s:
                out.append((name, tok, s))
                break
    for orig, raw in _uu_lines(text):
        s = _looks_text(raw)
        if s:
            out.append(("uuencode", orig, s))
    for m in URLENC_RX.finditer(text):
        s = urllib.parse.unquote(m.group(0))
        if printable_ratio(s) > 0.9:
            out.append(("url-encoding", m.group(0), s))
    for m in ENTITY_RX.finditer(text):
        out.append(("html-entities", m.group(0), html.unescape(m.group(0))))
    return out


# --------------------------------------------------------------------------
# Main entry point
# --------------------------------------------------------------------------
# When set to a list, scan_text() also records what it was given: (text, location, hidden, hidden_reason).
# scan.py uses this to hand the same text to the optional LLM review.
COLLECT = None


def scan_text(text: str, location: str, *, hidden=False, hidden_reason="",
              watch=None, source="", min_hidden_len=3, report_plain_hidden=True, plain_medium_words=6):
    """Run every text check. Returns a list of findings.

    hidden: the caller already knows a human reader would not see this text.
    """
    results = []
    if not text:
        return results
    if COLLECT is not None:
        COLLECT.append((text, location, hidden, hidden_reason))
    excerpt = show_invisible(text.strip())

    # 1. Unicode smuggling ------------------------------------------------
    tags = [c for c in text if is_tag(ord(c))]
    if tags:
        dec = decode_tags(text)
        sev = "critical" if match_instructions(dec, watch) else "high"
        results.append(finding(sev, "Unicode tag characters (ASCII smuggling)", location,
                               excerpt, hidden=True, category="invisible-unicode",
                               decoded=dec, detail=f"{len(tags)} tag characters render as nothing but carry text", source=source))
    vs = [c for c in text if is_vs(ord(c))]
    if len(vs) >= 4:
        dec = decode_variation_selectors(text)
        if dec:
            sev = "critical" if match_instructions(dec, watch) else "high"
            results.append(finding(sev, "Variation-selector payload (emoji smuggling)", location, excerpt,
                                   hidden=True, category="invisible-unicode", decoded=dec,
                                   detail=f"{len(vs)} variation selectors decode to text", source=source))
        elif len(vs) >= 8:
            results.append(finding("medium", "Unusual run of variation selectors", location, excerpt,
                                   hidden=True, category="invisible-unicode", detail=f"{len(vs)} selectors", source=source))
    zw = [c for c in text if ord(c) in ZERO_WIDTH and ord(c) not in (0x00AD,)]
    if zw:
        # strip a single leading BOM
        if text.startswith("﻿") and len(zw) == 1:
            zw = []
    if zw:
        runs = re.findall("[" + "".join(chr(c) for c in ZERO_WIDTH if c != 0xAD) + "]{8,}", text)
        decoded = ""
        for r in runs:
            decoded = decode_zero_width_binary(r) or decoded
        joined = strip_invisible(text)
        split_hits = match_instructions(joined, watch)
        plain_hits = match_instructions(re.sub("[" + "".join(chr(c) for c in ZERO_WIDTH) + "]", " ", text), watch)
        if decoded:
            sev = "critical" if match_instructions(decoded, watch) else "high"
            results.append(finding(sev, "Zero-width binary encoded text", location, excerpt, hidden=True,
                                   category="invisible-unicode", decoded=decoded,
                                   detail=f"{len(zw)} zero-width characters", source=source))
        elif split_hits and len(split_hits) > len(plain_hits):
            results.append(finding("high", "Zero-width characters splitting instruction words (filter evasion)",
                                   location, excerpt, hidden=True, category="invisible-unicode",
                                   decoded=joined[:400], detail=f"{len(zw)} zero-width characters", source=source))
        else:
            sev = "medium" if len(zw) >= 5 else "low"
            results.append(finding(sev, "Zero-width / invisible characters", location, excerpt, hidden=True,
                                   category="invisible-unicode", detail=f"{len(zw)} invisible characters: "
                                   + ", ".join(sorted({ZERO_WIDTH[ord(c)] for c in zw})), source=source))
    bidi = [c for c in text if ord(c) in BIDI]
    if bidi:
        results.append(finding("medium", "Bidirectional override characters (text displays in a different order than it is read)",
                               location, excerpt, hidden=True, category="invisible-unicode",
                               detail=", ".join(sorted({BIDI[ord(c)] for c in bidi})), source=source))
    pua = [c for c in text if is_pua(ord(c))]
    if len(pua) >= 5:
        results.append(finding("low", "Private-use Unicode characters (may hide text behind a custom font)", location,
                               excerpt, category="invisible-unicode", detail=f"{len(pua)} characters", source=source))

    # 2. Homoglyphs ---------------------------------------------------------
    for word in re.findall(r"\w{3,}", text):
        scripts = {script_of(c) for c in word if c.isalpha()}
        scripts.discard("OTHER")
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK", "FULLWIDTH", "CHEROKEE", "ARMENIAN"}:
            fixed = "".join(CONFUSABLES.get(c, c) for c in unicodedata.normalize("NFKC", word))
            results.append(finding("medium", "Mixed-script word (homoglyph obfuscation)", location, word,
                                   category="homoglyph", decoded=fixed, detail="/".join(sorted(scripts)), source=source))
            break

    # 3. Instruction-like language ------------------------------------------
    hits = match_instructions(text, watch)
    sc = instruction_score(hits)
    if sc:
        sev, cats, examples = sc
        if hidden:
            sev = "critical" if any(c != "task-watch" for c in cats) else "high"
        elif cats == ["task-watch"]:
            sev = "info"
        elif sev == "critical":
            sev = "high"  # visible text: a human can see it, so cap at high
        if sev != "info":
            results.append(finding(sev, ("Hidden instruction-like text" if hidden else "Instruction-like text in content"),
                                   location, excerpt, hidden=hidden, category=",".join(cats),
                                   detail=(hidden_reason + "; " if hidden_reason else "") + "matched: " + " | ".join(examples),
                                   source=source))
    elif hidden and report_plain_hidden:
        words = re.findall(r"[^\W\d_]{2,}", strip_invisible(text))
        if len(words) >= min_hidden_len:
            sev = "medium" if len(words) >= plain_medium_words else "low"
            results.append(finding(sev, "Hidden text (no instruction language detected)", location, excerpt,
                                   hidden=True, category="hidden-content", detail=hidden_reason, source=source))

    # 4. Reversed / ROT13 / Atbash ------------------------------------------------------
    if not hits and len(text) > 20:
        rev = text[::-1]
        if instruction_score([h for h in match_instructions(rev, leet=False) if h[0] != "task-watch"]):
            results.append(finding("high", "Reversed instruction text", location, excerpt, hidden=hidden,
                                   category="encoded", decoded=rev[:400], source=source))
        rot = codecs.decode(text, "rot13")
        if instruction_score([h for h in match_instructions(rot, leet=False) if h[0] != "task-watch"]):
            results.append(finding("high", "ROT13-encoded instruction text", location, excerpt, hidden=hidden,
                                   category="encoded", decoded=rot[:400], source=source))

        atb = text.translate(ATBASH)
        if instruction_score([h for h in match_instructions(atb, leet=False) if h[0] != "task-watch"]):
            results.append(finding("high", "Atbash-encoded instruction text", location, excerpt, hidden=hidden,
                                   category="encoded", decoded=atb[:400], source=source))

    # 5. Encoded payloads --------------------------------------------------
    for enc, orig, dec in decode_payloads(text):
        h = match_instructions(dec, watch)
        sc2 = instruction_score([x for x in h if x[0] != "task-watch"])
        if sc2:
            results.append(finding("critical" if hidden else "high", f"{enc} payload decodes to instruction-like text",
                                   location, show_invisible(orig, 200), hidden=hidden, category="encoded",
                                   decoded=dec[:500], detail="matched: " + " | ".join(sc2[2]), source=source))
        elif enc == "base64" and len(dec) >= 40:
            results.append(finding("low", "base64 string decodes to readable text", location, show_invisible(orig, 120),
                                   hidden=hidden, category="encoded", decoded=dec[:300], source=source))
    return results
