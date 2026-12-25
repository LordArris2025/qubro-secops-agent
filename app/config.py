"""Settings loaded from environment variables (and an optional local .env file)."""
from __future__ import annotations

import os
import secrets
from pathlib import Path

from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent.parent

# Entries are domains (subdomains and any path allowed) or domain + path prefix. github.com is limited to
# its advisory pages: an ordinary repository, issue or gist must never count as a verified citation.
DEFAULT_CITATION_DOMAINS = [
    "nvd.nist.gov", "cisa.gov", "cve.org", "mitre.org",
    "github.com/advisories/", "github.com/*/*/security/advisories/",
]


def _bool(value: str | None, default: bool) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _load_dotenv(path: Path) -> None:
    if os.environ.get("QUBRO_NO_DOTENV"):  # set by the test suite so a real .env never leaks into tests
        return
    """Tiny .env reader. Existing environment variables always win."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


DRY_RUN_EXAMPLE_REPO = "example-owner/example-repo"


class Settings(BaseModel):
    nebius_api_key: str = Field(default="", repr=False)
    nebius_base_url: str = ""
    nebius_model: str = ""
    tavily_api_key: str = Field(default="", repr=False)
    composio_api_key: str = Field(default="", repr=False)
    toloka_api_key: str = Field(default="", repr=False)
    toloka_pipeline_id: str = ""
    composio_user_id: str = "qubro-secops-demo"  # Tool Router user id (scopes the connected GitHub account)
    allowed_repos: list[str] = Field(default_factory=list)
    dry_run: bool = True
    replay_mode: bool = True
    replay_record: bool = False
    allow_unredacted_images: bool = False
    public_demo: bool = False  # login-free hosted demo: fixtures only, no GitHub writes, daily live cap
    demo_daily_limit: int = 20
    redact_ips: str = "public"  # public | all | none
    approval_secret: str = Field(default_factory=lambda: secrets.token_hex(32), repr=False)
    approval_ttl_seconds: int = 600
    data_dir: Path = ROOT / "data"
    fixtures_dir: Path = ROOT / "fixtures"
    replay_dir: Path = ROOT / "fixtures" / "replay_cache"
    citation_domains: list[str] = Field(default_factory=lambda: list(DEFAULT_CITATION_DOMAINS))
    max_tavily_calls: int = 5
    blast_hops: int = 2
    asset_criticality: str = "medium"  # low | medium | high
    # Tiling fallback for large screenshots (live mode only)
    tile_max_side: int = 2048   # longest side above this triggers tiling
    tile_size: int = 1280
    tile_overlap: float = 0.15
    tile_max: int = 6           # cap on full-resolution tile calls per image

    def effective_citation_domains(self) -> list[str]:
        domains = list(self.citation_domains)
        if self.replay_mode:
            # Synthetic placeholder advisories use this reserved, non-resolvable TLD.
            domains.append("replay.invalid")
        return domains


def load_settings(use_dotenv: bool = True) -> Settings:
    if use_dotenv:
        _load_dotenv(ROOT / ".env")
    env = os.environ.get
    repos = [r.strip() for r in (env("ALLOWED_REPOS") or "").split(",") if r.strip()]
    # So a fresh clone can try Approve and Execute: in dry-run only, an empty allowlist gets an example name.
    # Nothing is sent in dry-run. With DRY_RUN=false the list stays empty and every write is refused.
    public_demo = _bool(env("PUBLIC_DEMO"), False)
    dry_run = public_demo or _bool(env("DRY_RUN"), True)
    if not repos and dry_run:
        repos = [DRY_RUN_EXAMPLE_REPO]
    kwargs: dict = dict(
        nebius_api_key=env("NEBIUS_API_KEY", ""),
        nebius_base_url=env("NEBIUS_BASE_URL", ""),
        nebius_model=env("NEBIUS_MODEL", ""),
        tavily_api_key=env("TAVILY_API_KEY", ""),
        composio_api_key=env("COMPOSIO_API_KEY", ""),
        toloka_api_key=env("TOLOKA_API_KEY", ""),
        toloka_pipeline_id=env("TOLOKA_PIPELINE_ID", ""),
        composio_user_id=env("COMPOSIO_USER_ID") or "qubro-secops-demo",
        allowed_repos=repos,
        dry_run=dry_run,
        public_demo=public_demo,
        demo_daily_limit=int(env("DEMO_DAILY_LIMIT") or 20),
        replay_mode=_bool(env("REPLAY_MODE"), True),
        replay_record=_bool(env("REPLAY_RECORD"), False),
        allow_unredacted_images=_bool(env("ALLOW_UNREDACTED_IMAGES"), False),
        redact_ips=(env("REDACT_IPS") or "public").lower(),
        approval_ttl_seconds=int(env("APPROVAL_TTL_SECONDS") or 600),
        tile_max_side=int(env("TILE_MAX_SIDE") or 2048),
        tile_size=int(env("TILE_SIZE") or 1280),
        tile_overlap=float(env("TILE_OVERLAP") or 0.15),
        tile_max=int(env("TILE_MAX") or 6),
    )
    if env("APPROVAL_SECRET"):
        kwargs["approval_secret"] = env("APPROVAL_SECRET")
    data_dir = env("DATA_DIR")
    if data_dir:
        kwargs["data_dir"] = Path(data_dir)
    return Settings(**kwargs)
