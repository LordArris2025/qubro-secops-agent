"""GitHub actions through the Composio Tool Router.

How it maps to the Composio Python SDK (composio 0.37, signatures checked by introspection):

    composio = Composio(api_key=...)
    session  = composio.create(user_id=..., toolkits=["github"])        # Tool Router session
    session.search(query="create a github issue")                        # tool discovery
    session.execute("GITHUB_CREATE_AN_ISSUE", arguments={...})           # execution

`GITHUB_CREATE_AN_ISSUE` requires owner, repo and title; body and labels are optional
(per Composio's GitHub toolkit docs). Execution returns a model whose `result_type` is
"completed" on success; anything else is treated as a failure here.

STATUS: wired, mocked in tests, NOT yet run against the live Composio service from this
project. Run `python scripts/smoke_composio.py` with your own key first (docs/live-integration-notes.md).

Safety (enforced HERE, in addition to the approval gate in the API):
  * dry-run is the default and never touches the network or the SDK;
  * a live call needs DRY_RUN=false, a Composio key, a non-empty ALLOWED_REPOS and the repo in it;
  * only toolkit=github / action=create_issue is accepted, with length caps;
  * the body is re-scanned for secrets and public IPs and refused if anything would be redacted.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from app.config import Settings
from app.ingest.redactor import redact_text

TOOL_SLUG = "GITHUB_CREATE_AN_ISSUE"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
SLUG_RE = re.compile(r"\bGITHUB_[A-Z0-9_]{3,80}\b")
MAX_TITLE, MAX_BODY, MAX_LABELS = 256, 60_000, 5


class ComposioNotWired(Exception):
    """Kept for compatibility: raised when live execution is requested without the SDK installed."""


class ComposioRefused(Exception):
    """The request was refused by a local safety rule. Nothing was sent."""


class ComposioError(Exception):
    """The live call was attempted and failed."""


def _find(obj: Any, keys: tuple[str, ...]) -> Any:
    """First value for any of `keys` anywhere in a nested dict/list (response shapes vary by tool version)."""
    if isinstance(obj, dict):
        for k in keys:
            if k in obj and obj[k] not in (None, ""):
                return obj[k]
        for v in obj.values():
            hit = _find(v, keys)
            if hit is not None:
                return hit
    elif isinstance(obj, list):
        for v in obj:
            hit = _find(v, keys)
            if hit is not None:
                return hit
    return None


def _slugs(obj: Any, out: list[str] | None = None) -> list[str]:
    out = [] if out is None else out
    if isinstance(obj, str):
        for m in SLUG_RE.findall(obj):
            if m not in out:
                out.append(m)
    elif isinstance(obj, dict):
        for v in obj.values():
            _slugs(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _slugs(v, out)
    return out


class ComposioGitHub:
    def __init__(self, settings: Settings, composio_factory: Callable[[str], Any] | None = None):
        self.s = settings
        self._factory = composio_factory
        self._session: Any = None

    # -- SDK access (lazy: replay/dry-run never imports the SDK) ---------------------------
    def _make_composio(self):
        if self._factory is not None:
            return self._factory(self.s.composio_api_key)
        try:
            from composio import Composio
        except ImportError as exc:
            raise ComposioNotWired("the 'composio' package is not installed (pip install -r requirements-live.txt)") from exc
        return Composio(api_key=self.s.composio_api_key)

    def _get_session(self):
        if self._session is None:
            if not self.s.composio_api_key:
                raise ComposioRefused("COMPOSIO_API_KEY is not set")
            try:
                self._session = self._make_composio().create(user_id=self.s.composio_user_id, toolkits=["github"])
            except (ComposioNotWired, ComposioRefused):
                raise
            except Exception as exc:  # SDK/network error: report the type only, never the message (may echo credentials)
                raise ComposioError(f"could not open a Tool Router session: {type(exc).__name__}") from exc
        return self._session

    # -- discovery --------------------------------------------------------------------------
    def discover(self) -> dict:
        """Ask the Tool Router which GitHub tools match the task. No side effects."""
        if not self.s.composio_api_key:
            return {"live": False, "note": "COMPOSIO_API_KEY not set; discovery skipped"}
        try:
            res = self._get_session().search(query="create a GitHub issue")
        except (ComposioNotWired, ComposioRefused, ComposioError) as exc:
            return {"live": False, "note": str(exc)}
        except Exception as exc:
            return {"live": False, "note": f"discovery failed: {type(exc).__name__}"}
        dump = res.model_dump(mode="json") if hasattr(res, "model_dump") else res
        slugs = _slugs(dump)
        return {"live": True, "tool_slugs": slugs, "create_issue_available": TOOL_SLUG in slugs}

    # -- execution --------------------------------------------------------------------------
    def check_payload(self, payload: dict) -> tuple[str, str]:
        """Local safety rules. Returns (owner, repo) or raises ComposioRefused."""
        if payload.get("toolkit") != "github" or payload.get("action") != "create_issue":
            raise ComposioRefused("only github/create_issue is allowed")
        if not self.s.composio_api_key:
            raise ComposioRefused("COMPOSIO_API_KEY is not set")
        repo = str(payload.get("repo") or "")
        if not REPO_RE.match(repo):
            raise ComposioRefused("repo must look like owner/name")
        if not self.s.allowed_repos:
            raise ComposioRefused("ALLOWED_REPOS is empty: set it to your test repo before any live write")
        if repo not in self.s.allowed_repos:
            raise ComposioRefused("repo is not in ALLOWED_REPOS")
        title, body, labels = str(payload.get("title") or ""), str(payload.get("body_md") or ""), payload.get("labels") or []
        if not title.strip() or len(title) > MAX_TITLE:
            raise ComposioRefused(f"title must be 1-{MAX_TITLE} characters")
        if len(body) > MAX_BODY:
            raise ComposioRefused(f"body exceeds {MAX_BODY} characters")
        if not isinstance(labels, list) or len(labels) > MAX_LABELS or not all(isinstance(x, str) and 0 < len(x) <= 50 for x in labels):
            raise ComposioRefused("labels must be up to 5 short strings")
        scrubbed = redact_text(title + "\n" + body, self.s.redact_ips, {})
        if scrubbed.counts or scrubbed.text != title + "\n" + body:
            raise ComposioRefused("payload still contains secrets or public IPs; refusing to publish it")
        owner, name = repo.split("/", 1)
        return owner, name

    def create_issue(self, payload: dict, dry_run: bool) -> dict:
        if dry_run:
            return {
                "dry_run": True,
                "live_composio_call": False,
                "validated": True,
                "would_create": {k: payload[k] for k in ("repo", "title", "labels")},
            }
        owner, name = self.check_payload(payload)
        return self._create_issue_live(owner, name, payload)

    def _create_issue_live(self, owner: str, name: str, payload: dict) -> dict:
        session = self._get_session()
        args = {"owner": owner, "repo": name, "title": payload["title"], "body": payload["body_md"], "labels": list(payload.get("labels") or [])}
        try:
            res = session.execute(TOOL_SLUG, arguments=args)
        except Exception as exc:
            raise ComposioError(f"{TOOL_SLUG} call failed: {type(exc).__name__}") from exc
        dump = res.model_dump(mode="json") if hasattr(res, "model_dump") else dict(res)
        result_type = dump.get("result_type")
        if result_type != "completed":
            raise ComposioError(f"{TOOL_SLUG} did not complete (result_type={result_type!r})")
        url = _find(dump, ("html_url", "url"))
        number = _find(dump, ("number", "issue_number"))
        return {
            "dry_run": False, "live_composio_call": True, "tool": TOOL_SLUG, "result_type": result_type,
            "repo": f"{owner}/{name}", "issue_url": url if isinstance(url, str) else None,
            "issue_number": number if isinstance(number, int) else None,
        }
