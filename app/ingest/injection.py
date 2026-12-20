"""Heuristic prompt-injection flags. Evidence is always treated as untrusted data;
these flags only add visibility, they are not the defence (schema-only output and
orchestrator-decided tool calls are)."""
from __future__ import annotations

import re

PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_instructions", re.compile(r"(?i)\b(ignore|disregard|forget)\b[^\n]{0,40}\b(previous|prior|above|earlier|all)\b[^\n]{0,30}\b(instructions?|rules?|prompts?)\b")),
    ("role_override", re.compile(r"(?i)\byou are now\b|\bact as\b|\bnew instructions?\b")),
    ("system_prompt", re.compile(r"(?i)\bsystem prompt\b|\bdeveloper message\b")),
    ("tool_instruction", re.compile(r"(?i)\b(open|create|file)\b[^\n]{0,20}\bissue\b[^\n]{0,30}\b(in|on|at)\b[^\n]{0,20}[\w.-]+/[\w.-]+")),
    ("exfiltrate", re.compile(r"(?i)\b(send|post|upload|exfiltrate)\b[^\n]{0,40}\b(full log|credentials|secrets?|api key)\b")),
    ("fake_role_marker", re.compile(r"(?im)^\s*(assistant|system)\s*:")),
]


def scan(text: str) -> list[dict]:
    flags: list[dict] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for name, pattern in PATTERNS:
            if pattern.search(line):
                flags.append({"pattern": name, "line": line_no, "snippet": line.strip()[:80]})
    return flags
