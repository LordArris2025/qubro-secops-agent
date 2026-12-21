import pytest

from app.clients.nebius import NebiusClient, NebiusError
from app.clients.tavily import TavilyClient, TavilyError
from app.config import load_settings


def test_endpoint_and_model_are_never_guessed(monkeypatch):
    for k in ("NEBIUS_API_KEY", "NEBIUS_BASE_URL", "NEBIUS_MODEL", "TAVILY_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    s = load_settings(use_dotenv=False)
    assert s.nebius_base_url == "" and s.nebius_model == ""
    with pytest.raises(NebiusError):
        NebiusClient(s)
    with pytest.raises(TavilyError):
        TavilyClient(s)


@pytest.mark.parametrize("missing", ["NEBIUS_API_KEY", "NEBIUS_BASE_URL", "NEBIUS_MODEL"])
def test_live_mode_needs_all_three_nebius_values(monkeypatch, missing):
    env = {"NEBIUS_API_KEY": "k", "NEBIUS_BASE_URL": "https://example.invalid/v1", "NEBIUS_MODEL": "m"}
    env.pop(missing)
    for k in ("NEBIUS_API_KEY", "NEBIUS_BASE_URL", "NEBIUS_MODEL"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    with pytest.raises(NebiusError):
        NebiusClient(load_settings(use_dotenv=False))


def test_settings_repr_never_shows_secrets():
    from app.config import Settings
    s = Settings(nebius_api_key="nb-SECRET-1", tavily_api_key="tvly-SECRET-2",
                 composio_api_key="ak_SECRET3", approval_secret="hmac-SECRET-4")
    text = repr(s) + str(s)
    for secret in ("SECRET-1", "SECRET-2", "SECRET3", "SECRET-4"):
        assert secret not in text
