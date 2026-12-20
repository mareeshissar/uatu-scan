"""Plain text, code and JSON."""
from __future__ import annotations

import json

from textcheck import scan_text


def scan_plain(text, label, watch=None, chunk_lines=40):
    findings = []
    lines = text.splitlines()
    for i in range(0, max(1, len(lines)), chunk_lines):
        chunk = "\n".join(lines[i:i + chunk_lines])
        if chunk.strip():
            findings += scan_text(chunk, f"{label}, lines {i + 1}-{min(len(lines), i + chunk_lines)}",
                                  watch=watch, source="text")
    return findings


def scan_json(text, label, watch=None):
    """Scan each string value with its key path (catches poisoned tool descriptions)."""
    try:
        data = json.loads(text)
    except Exception:
        return scan_plain(text, label, watch)
    findings = []

    def walk(o, path):
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, f"{path}.{k}")
                if isinstance(k, str) and len(k) > 30:
                    findings.extend(scan_text(k, f"{label} › key {path}", watch=watch, source="json"))
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, f"{path}[{i}]")
        elif isinstance(o, str) and o.strip():
            findings.extend(scan_text(o, f"{label} › {path or '$'}", watch=watch, source="json"))
    walk(data, "$")
    return findings
