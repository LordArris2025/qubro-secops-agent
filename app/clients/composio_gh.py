"""GitHub actions through Composio.

STATUS (v1): DRY-RUN ONLY. The live Composio Tool Router call is NOT wired yet. Until it is,
this project must not claim a functional Composio runtime call. Wire `discover()` and
`_create_issue_live()` against the current Composio SDK/docs on Day 4 and record the result
in CHANGELOG.md.
"""
from __future__ import annotations

from app.config import Settings


class ComposioNotWired(Exception):
    pass


class ComposioGitHub:
    def __init__(self, settings: Settings):
        self.s = settings

    def discover(self) -> dict:
        """Live tool discovery would run here (also in dry-run). Not wired in v1."""
        return {"live": False, "note": "Composio live discovery not wired in v1"}

    def create_issue(self, payload: dict, dry_run: bool) -> dict:
        if dry_run:
            return {
                "dry_run": True,
                "live_composio_call": False,
                "validated": True,
                "would_create": {k: payload[k] for k in ("repo", "title", "labels")},
            }
        return self._create_issue_live(payload)

    def _create_issue_live(self, payload: dict) -> dict:
        raise ComposioNotWired("live Composio execution is not wired in v1; keep DRY_RUN=true")
