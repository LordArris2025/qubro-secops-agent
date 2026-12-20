"""Live smoke test for the Composio Tool Router client. Uses YOUR key from .env (never printed).

    pip install -r requirements-live.txt
    python scripts/smoke_composio.py --discover            # read-only: does the Tool Router offer GITHUB_CREATE_AN_ISSUE?
    python scripts/smoke_composio.py --connect             # prints a link to authorise a TEST GitHub account
    python scripts/smoke_composio.py --create-test-issue   # WRITES one issue to the first repo in ALLOWED_REPOS

Use a throw-away GitHub account and repo. --create-test-issue asks you to type the repo name first.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.clients.composio_gh import (  # noqa: E402
    ComposioError,
    ComposioGitHub,
    ComposioNotWired,
    ComposioRefused,
)
from app.config import load_settings  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--discover", action="store_true")
    g.add_argument("--connect", action="store_true")
    g.add_argument("--create-test-issue", action="store_true")
    a = ap.parse_args()
    s = load_settings()
    if not s.composio_api_key:
        print("COMPOSIO_API_KEY is empty. Put your key in .env (it is gitignored) and run again.")
        return 1
    gh = ComposioGitHub(s)
    try:
        if a.connect:
            req = gh._get_session().authorize("github")
            print("Open this link and authorise the TEST GitHub account:\n", req.redirect_url)
            req.wait_for_connection(timeout=120)
            print("connected")
            return 0
        if a.create_test_issue:
            if not s.allowed_repos:
                print("Set ALLOWED_REPOS in .env to your test repo first (owner/name).")
                return 1
            repo = s.allowed_repos[0]
            if input(f"This will create a REAL issue in {repo}. Type the repo name to continue: ").strip() != repo:
                print("aborted")
                return 1
            payload = {"toolkit": "github", "action": "create_issue", "repo": repo, "title": "[Qubro smoke test] safe to close",
                       "body_md": "Created by scripts/smoke_composio.py to check the Composio Tool Router wiring.", "labels": []}
            print(gh.create_issue(payload, dry_run=False))
            return 0
        d = gh.discover()
        print(d)
        return 0 if d.get("live") and d.get("create_issue_available") else 1
    except (ComposioNotWired, ComposioRefused, ComposioError) as exc:
        print(f"FAIL: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
