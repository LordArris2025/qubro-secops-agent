from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app.main as main
from app.clients.nebius import NebiusError
from app.clients.tavily import TavilyError
from app.config import load_settings
from app.demo import CachedSources, DemoGuard


@pytest.fixture
def demo(settings, monkeypatch):
    """Public demo in live mode with fake services. Returns (client factory, call counters)."""
    calls = {"nebius": 0, "tavily": 0, "fail_nebius": False, "fail_tavily": False}
    real_player = main.run_pipeline.__globals__["ReplayPlayer"](settings.replay_dir)

    class FakeNebius:
        def __init__(self, s, **_):
            pass

        def triage(self, text_blocks, image):
            calls["nebius"] += 1
            if calls["fail_nebius"]:
                raise NebiusError("quota")
            return real_player.triage(calls["fp"])[0], {"model": "fake"}

    class FakeTavily:
        def __init__(self, s, **_):
            pass

        def ground(self, needle, text):
            calls["tavily"] += 1
            if calls["fail_tavily"]:
                raise TavilyError("limit")
            return []

    original = main.fingerprint

    def remember(raw):
        calls["fp"] = original(raw)
        return calls["fp"]

    monkeypatch.setattr(main, "NebiusClient", FakeNebius)
    monkeypatch.setattr(main, "TavilyClient", FakeTavily)
    monkeypatch.setattr(main, "fingerprint", remember)
    monkeypatch.setattr(main.run_pipeline.__globals__["tiling"], "triage_with_tiling",
                        lambda client, text, image, **_: client.triage(text, image))

    def make(**update):
        base = {"public_demo": True, "replay_mode": False, "dry_run": False, "composio_api_key": "x",
                "nebius_api_key": "x", "nebius_base_url": "https://x.invalid", "nebius_model": "m",
                "tavily_api_key": "x", "allow_unredacted_images": True}
        return TestClient(main.create_app(settings.model_copy(update=base | update)))

    return make, calls


def run(client, fixture="f01-gateway-beacon"):
    return client.post("/api/v1/incidents", data={"fixture": fixture}).json()


def test_uploads_are_refused_and_github_writes_are_off(demo):
    make, _ = demo
    client = make()
    r = client.post("/api/v1/incidents", files=[("files", ("a.log", b"hello", "text/plain"))])
    assert r.status_code == 403
    health = client.get("/healthz").json()
    assert health["public_demo"] and health["dry_run"] and not health["composio_configured"]


def test_daily_limit_falls_back_to_labelled_replay(demo):
    make, calls = demo
    client = make(demo_daily_limit=1)
    assert run(client)["mode"] == "live"
    second = run(client)
    assert second["mode"] == "replay" and "limit" in second["demo_fallback"]
    assert calls["nebius"] == 1
    assert client.get("/healthz").json()["live_available"] is False


@pytest.mark.parametrize("broken", ["fail_nebius", "fail_tavily"])
def test_service_failure_falls_back_and_recovers(demo, broken):
    make, calls = demo
    client = make()
    calls[broken] = True
    first = run(client)
    assert first["mode"] == "replay" and first["demo_fallback"]
    assert client.get("/healthz").json()["live_available"] is False
    calls[broken] = False
    assert run(client)["mode"] == "live"
    assert client.get("/healthz").json()["live_available"] is True


def test_sources_are_looked_up_once_per_fixture(demo):
    make, calls = demo
    client = make()
    run(client)
    used = calls["tavily"]
    run(client)
    assert used > 0 and calls["tavily"] == used


def test_counter_resets_next_day_and_cache_skips_errors():
    day = ["2027-03-12"]
    guard = DemoGuard(1, today=lambda: day[0])
    assert guard.reserve() and not guard.reserve()
    day[0] = "2027-03-13"
    assert guard.reserve()

    class Broken:
        def ground(self, needle, text):
            raise TavilyError("x")

    cache: dict = {}
    sources = CachedSources(Broken(), cache, "fp")
    with pytest.raises(TavilyError):
        sources.ground("CVE-1", "t")
    assert sources.failed and not cache


def test_head_healthz_and_env_forces_dry_run(demo, monkeypatch):
    make, _ = demo
    assert make().head("/healthz").status_code == 200
    monkeypatch.setenv("PUBLIC_DEMO", "true")
    monkeypatch.setenv("DRY_RUN", "false")
    assert load_settings(use_dotenv=False).dry_run is True


def test_render_blueprint_holds_no_secret():
    text = (Path(__file__).resolve().parent.parent / "render.yaml").read_text()
    for name in ("NEBIUS_API_KEY", "TAVILY_API_KEY", "TOLOKA_API_KEY"):
        assert f"- key: {name}\n        sync: false" in text
