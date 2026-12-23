import sys

import pytest
from conftest import TEST_REPO
from fastapi.testclient import TestClient

from app.clients import composio_gh
from app.clients.composio_gh import ComposioError, ComposioGitHub, ComposioNotWired, ComposioRefused
from app.main import create_app

KEY = "cmp-test-key-0123456789abcdef"


class Resp:
    def __init__(self, d):
        self.d = d

    def model_dump(self, mode=None):
        return self.d


class FakeSession:
    def __init__(self, result=None, boom=None):
        self.calls, self.result, self.boom = [], result, boom

    def execute(self, slug, arguments=None, **kw):
        self.calls.append((slug, arguments))
        if self.boom:
            raise self.boom
        return Resp(self.result or {"result_type": "completed", "data": {"details": {"html_url": f"https://github.com/{TEST_REPO}/issues/7", "number": 7}}})

    def search(self, query):
        return Resp({"results": [{"tool_slug": "GITHUB_CREATE_AN_ISSUE"}, {"tool_slug": "GITHUB_LIST_REPOS"}]})


class FakeComposio:
    def __init__(self, session):
        self.session, self.created = session, None

    def create(self, **kw):
        self.created = kw
        return self.session


def payload(**over):
    p = {"toolkit": "github", "action": "create_issue", "repo": TEST_REPO, "title": "[Qubro draft] HIGH incident inc_1",
         "body_md": "## Incident\n- `ip`: `IP_1`", "labels": ["security", "qubro-draft"], "claim_ids": []}
    p.update(over)
    return p


def make(settings, session=None, **upd):
    fc = FakeComposio(session or FakeSession())
    s = settings.model_copy(update={"composio_api_key": KEY, "dry_run": False, **upd})
    return ComposioGitHub(s, composio_factory=lambda key: fc), fc


def test_dry_run_never_touches_the_sdk(settings):
    def boom(key):
        raise AssertionError("SDK must not be created in dry-run")
    out = ComposioGitHub(settings.model_copy(update={"composio_api_key": KEY}), composio_factory=boom).create_issue(payload(), True)
    assert out["dry_run"] is True and out["live_composio_call"] is False


def test_live_call_sends_exact_arguments_and_parses_result(settings):
    gh, fc = make(settings)
    out = gh.create_issue(payload(), False)
    assert fc.created == {"user_id": settings.composio_user_id, "toolkits": ["github"]}
    slug, args = fc.session.calls[0]
    assert slug == "GITHUB_CREATE_AN_ISSUE"
    assert args == {"owner": "demo-owner", "repo": "qubro-test-repo", "title": "[Qubro draft] HIGH incident inc_1",
                    "body": "## Incident\n- `ip`: `IP_1`", "labels": ["security", "qubro-draft"]}
    assert out["live_composio_call"] is True and out["issue_number"] == 7 and out["issue_url"].endswith("/issues/7")


@pytest.mark.parametrize("over,needle", [
    ({"action": "delete_repo"}, "create_issue"), ({"toolkit": "slack"}, "create_issue"),
    ({"repo": "evil-org/target"}, "ALLOWED_REPOS"), ({"repo": "../../x"}, "owner/name"), ({"repo": ""}, "owner/name"),
    ({"title": ""}, "title"), ({"title": "x" * 300}, "title"), ({"body_md": "x" * 60_001}, "body"),
    ({"labels": ["a"] * 6}, "labels"), ({"labels": "security"}, "labels"),
    ({"body_md": "token sk-FIXTUREfake0123456789abcdef"}, "secrets"), ({"body_md": "from 203.0.113.58"}, "secrets"),
    ({"body_md": "mail ops@example.org"}, "secrets"),
])
def test_local_safety_rules_refuse_before_any_call(settings, over, needle):
    gh, fc = make(settings)
    with pytest.raises(ComposioRefused, match=needle):
        gh.create_issue(payload(**over), False)
    assert fc.created is None  # nothing was even opened


def test_empty_allowlist_and_missing_key_are_refused(settings):
    gh, _ = make(settings, allowed_repos=[])
    with pytest.raises(ComposioRefused, match="ALLOWED_REPOS is empty"):
        gh.create_issue(payload(), False)
    gh, _ = make(settings, composio_api_key="")
    with pytest.raises(ComposioRefused, match="COMPOSIO_API_KEY"):
        gh.create_issue(payload(), False)


def test_failures_report_the_type_only_never_the_message(settings):
    gh, _ = make(settings, FakeSession(boom=RuntimeError(f"401 for key {KEY}")))
    with pytest.raises(ComposioError) as e:
        gh.create_issue(payload(), False)
    assert KEY not in str(e.value) and "RuntimeError" in str(e.value)

    def factory(key):
        raise ConnectionError(f"cannot reach host with {key}")
    gh = ComposioGitHub(settings.model_copy(update={"composio_api_key": KEY, "dry_run": False}), composio_factory=factory)
    with pytest.raises(ComposioError) as e:
        gh.create_issue(payload(), False)
    assert KEY not in str(e.value)


def test_non_completed_result_is_a_failure(settings):
    gh, _ = make(settings, FakeSession(result={"result_type": "needs_input", "data": {}}))
    with pytest.raises(ComposioError, match="needs_input"):
        gh.create_issue(payload(), False)


def test_missing_sdk_is_reported_clearly(settings, monkeypatch):
    monkeypatch.setitem(sys.modules, "composio", None)  # makes `from composio import Composio` raise ImportError
    gh = ComposioGitHub(settings.model_copy(update={"composio_api_key": KEY, "dry_run": False}))
    with pytest.raises(ComposioNotWired, match="requirements-live"):
        gh.create_issue(payload(), False)


def test_discovery_lists_slugs_and_degrades_without_a_key(settings):
    gh, _ = make(settings)
    d = gh.discover()
    assert d["live"] and d["create_issue_available"] and "GITHUB_LIST_REPOS" in d["tool_slugs"]
    assert ComposioGitHub(settings).discover()["live"] is False


def test_find_helpers_cope_with_nested_shapes():
    assert composio_gh._find({"a": [{"b": {"html_url": "u"}}]}, ("html_url",)) == "u"
    assert composio_gh._find({"a": 1}, ("html_url",)) is None


# ---- through the API --------------------------------------------------------------------------
def api(settings, gh):
    c = TestClient(create_app(gh.s, composio=gh))
    r = c.post("/api/v1/incidents", data={"fixture": "f01-gateway-beacon"}).json()
    iid = r["incident_id"]
    assert c.post(f"/api/v1/incidents/{iid}/approve", json={"payload_sha256": r["payload_sha256"], "approver": "analyst"}).status_code == 200
    return c, iid


def test_api_live_execute_success_is_audited_and_single_use(settings):
    gh, fc = make(settings)
    c, iid = api(settings, gh)
    out = c.post(f"/api/v1/incidents/{iid}/execute").json()
    assert out["live_composio_call"] is True and out["issue_number"] == 7
    assert c.post(f"/api/v1/incidents/{iid}/execute").status_code == 409
    assert len(fc.session.calls) == 1
    ex = [e for e in c.get(f"/api/v1/audit/{iid}").json()["entries"] if e["event"] == "executed"][0]
    assert ex["data"]["issue_url"].endswith("/issues/7")


def test_api_refusal_does_not_spend_the_token_so_it_can_be_fixed_and_retried(settings):
    gh, fc = make(settings, composio_api_key="")
    c, iid = api(settings, gh)
    assert c.post(f"/api/v1/incidents/{iid}/execute").status_code == 422
    gh.s = gh.s.model_copy(update={"composio_api_key": KEY})  # operator fixes the config
    assert c.post(f"/api/v1/incidents/{iid}/execute").status_code == 200


def test_api_failed_live_call_spends_the_token(settings):
    gh, _ = make(settings, FakeSession(boom=RuntimeError("down")))
    c, iid = api(settings, gh)
    assert c.post(f"/api/v1/incidents/{iid}/execute").status_code == 502
    assert c.post(f"/api/v1/incidents/{iid}/execute").status_code == 409  # must be re-approved, never silently retried


def test_api_published_incident_cannot_be_approved_and_published_again(settings):
    gh, fc = make(settings)
    c, iid = api(settings, gh)
    sha = c.get(f"/api/v1/incidents/{iid}").json()["payload_sha256"]
    assert c.post(f"/api/v1/incidents/{iid}/execute").status_code == 200
    again = c.post(f"/api/v1/incidents/{iid}/approve", json={"payload_sha256": sha, "approver": "analyst"})
    assert again.status_code == 409 and "already published" in again.json()["error"]
    assert c.post(f"/api/v1/incidents/{iid}/execute").status_code == 409
    assert len(fc.session.calls) == 1
