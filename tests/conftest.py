import json
import os
import sys
from pathlib import Path

import pytest

# Must happen before any `app` import: app.main builds an app at import time, which would
# otherwise load the developer's real .env (live keys) into the test process.
os.environ["QUBRO_NO_DOTENV"] = "1"

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import load_settings  # noqa: E402
from app.core.audit import AuditLog  # noqa: E402
from app.ingest.validator import validate_upload  # noqa: E402

TEST_REPO = "demo-owner/qubro-test-repo"
CASES = ROOT / "fixtures" / "cases"


_ENV_KEYS = ("NEBIUS_API_KEY", "NEBIUS_BASE_URL", "NEBIUS_MODEL", "TAVILY_API_KEY", "COMPOSIO_API_KEY",
             "COMPOSIO_USER_ID", "ALLOWED_REPOS", "DRY_RUN", "REPLAY_MODE", "REPLAY_RECORD",
             "ALLOW_UNREDACTED_IMAGES", "REDACT_IPS", "APPROVAL_SECRET", "DATA_DIR",
             "TOLOKA_API_KEY", "TOLOKA_PIPELINE_ID")


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in _ENV_KEYS:
        monkeypatch.delenv(k, raising=False)


@pytest.fixture()
def settings(tmp_path):
    s = load_settings(use_dotenv=False)
    return s.model_copy(update={
        "replay_mode": True, "dry_run": True, "allowed_repos": [TEST_REPO],
        "data_dir": tmp_path, "approval_secret": "test-secret", "redact_ips": "public",
    })


@pytest.fixture()
def audit(tmp_path):
    return AuditLog(tmp_path / "audit.jsonl")


def load_case(case_id: str):
    d = CASES / case_id
    raw = [(p.name, p.read_bytes()) for p in sorted(d.iterdir()) if p.name != "truth.json"]
    evidence = [validate_upload(n, b) for n, b in raw]
    truth = json.loads((d / "truth.json").read_text())
    return evidence, raw, truth
