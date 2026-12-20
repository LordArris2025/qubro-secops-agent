import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import load_settings  # noqa: E402
from app.core.audit import AuditLog  # noqa: E402
from app.ingest.validator import validate_upload  # noqa: E402

TEST_REPO = "demo-owner/qubro-test-repo"
CASES = ROOT / "fixtures" / "cases"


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
