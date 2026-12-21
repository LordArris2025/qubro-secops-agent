#!/usr/bin/env python
"""Pre-publication check: run from the repo root BEFORE making the GitHub repo Public.

Scans (1) tracked files and (2) the whole git history for things that look like secrets,
and checks that .env was never committed. Read-only. Never prints a matched secret in full.

    python scripts/check_public_ready.py
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PATTERNS = {
    "Tavily key": re.compile(r"tvly-[A-Za-z0-9_-]{8,}"),
    "Composio key": re.compile(r"\b(?:ak|ck)_[A-Za-z0-9_-]{10,}"),
    "GitHub token": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"),
    "OpenAI/Nebius-style key": re.compile(r"\bsk-[A-Za-z0-9_-]{20,}|\bv1\.[A-Za-z0-9_-]{40,}"),
    "AWS key id": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "Private key block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "Bearer token": re.compile(r"Bearer\s+[A-Za-z0-9._-]{20,}"),
}
# KEY=value lines with a real-looking value (not empty, not an obvious placeholder)
ASSIGN = re.compile(r"^\s*(?:export\s+)?([A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD))\s*=\s*(\S+)\s*$")
PLACEHOLDER = re.compile(r"^(?:|\"\"|''|changeme|your[-_].*|<.*>|xxx+|\.\.\.|test-secret|tvly-test.*|none|null)$", re.I)
# Values that are deliberately fake (synthetic fixtures / test doubles). Matched on the VALUE, not the
# path, so a real key pasted into a test file is still reported.
KNOWN_FAKE = re.compile(
    r"EXAMPLE|FIXTURE|fixture|fake|tvly-test|-SECRET-|ak_SECRET|0123456789abcdef|eyJzdWIiOiJmaXh0dXJlIn0"
)
SKIP_SUFFIX = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".db", ".woff", ".woff2", ".ico", ".mp4"}


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, errors="replace").stdout


def mask(s: str) -> str:
    return s[:4] + "..." + f"({len(s)} chars)"


def scan_text(label: str, text: str, findings: list[str]) -> None:
    for i, line in enumerate(text.splitlines(), 1):
        for name, rx in PATTERNS.items():
            m = rx.search(line)
            if m and not KNOWN_FAKE.search(m.group(0)):
                findings.append(f"{label}:{i}: {name}: {mask(m.group(0))}")
        m = ASSIGN.match(line)
        if m and not PLACEHOLDER.match(m.group(2).strip("\"'")) and not KNOWN_FAKE.search(m.group(2)):
            findings.append(f"{label}:{i}: non-empty {m.group(1)} = {mask(m.group(2))}")


def main() -> int:
    if not (ROOT / ".git").exists():
        print("Not a git repo here; run from your project folder.")
        return 2
    problems: list[str] = []

    tracked = [f for f in git("ls-files").splitlines() if f]
    for f in tracked:
        name = Path(f).name
        if name == ".env" or (name.startswith(".env.") and name != ".env.example"):
            problems.append(f"tracked file that should never be committed: {f}")
        if f.endswith(("approvals.db", "audit.jsonl")):
            problems.append(f"runtime data is tracked: {f}")
        p = ROOT / f
        if p.suffix.lower() in SKIP_SUFFIX or not p.is_file():
            continue
        scan_text(f, p.read_text(errors="replace"), problems)

    history = git("log", "--all", "-p", "--no-color", "--format=commit %h")
    hist_findings: list[str] = []
    cur = "?"
    for line in history.splitlines():
        if line.startswith("commit "):
            cur = line.split()[1]
            continue
        if line.startswith("+") and not line.startswith("+++"):
            scan_text(f"history@{cur}", line[1:], hist_findings)
    problems += sorted(set(hist_findings))

    ever_env = git("log", "--all", "--name-only", "--format=", "--", ".env", "**/.env").strip()
    if ever_env:
        problems.append(".env appears in git history")

    for need in ("LICENSE", "README.md", ".env.example"):
        if not (ROOT / need).exists():
            problems.append(f"missing {need}")

    if problems:
        print("NOT READY - review these before making the repo Public:\n")
        for p in problems:
            print(" -", p)
        print("\nA secret in history must be revoked at the provider (deleting the file is not enough).")
        return 1
    print(f"OK: {len(tracked)} tracked files and the full history show no secrets, no .env, no runtime data.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
