from app.config import DRY_RUN_EXAMPLE_REPO, load_settings


def test_empty_allowlist_in_dry_run_uses_example_repo(monkeypatch):
    monkeypatch.delenv("ALLOWED_REPOS", raising=False)
    monkeypatch.setenv("DRY_RUN", "true")
    assert load_settings(use_dotenv=False).allowed_repos == [DRY_RUN_EXAMPLE_REPO]


def test_empty_allowlist_stays_empty_for_live_writes(monkeypatch):
    monkeypatch.delenv("ALLOWED_REPOS", raising=False)
    monkeypatch.setenv("DRY_RUN", "false")
    assert load_settings(use_dotenv=False).allowed_repos == []
