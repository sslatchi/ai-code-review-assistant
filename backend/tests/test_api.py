import httpx
import pytest
from fastapi.testclient import TestClient

from app.cli import main as cli_main
from app.config import get_reviewer
from app.main import create_app
from app.models import Finding, Severity

SAMPLE = """import pickle
from flask import request

def load():
    return pickle.loads(request.data)
"""


class FakeReviewer:
    model = "fake-model"

    def __init__(self, fail: bool = False):
        self.fail = fail
        self.calls = 0

    def review(self, files, static):
        self.calls += 1
        if self.fail:
            raise httpx.ConnectError("no network")
        return [
            Finding(
                rule_id="AI",
                source="llm",
                severity=Severity.medium,
                title="Untrusted input",
                message="request.data is not size-limited",
                file=files[0].path,
                line=5,
            )
        ]


@pytest.fixture()
def make_client():
    def _make(reviewer):
        app = create_app()
        app.dependency_overrides[get_reviewer] = lambda: reviewer
        return TestClient(app)

    return _make


def test_review_code_merges_rule_and_llm_findings(make_client):
    reviewer = FakeReviewer()
    r = make_client(reviewer).post("/api/review", json={"code": SAMPLE, "filename": "loader.py"})
    assert r.status_code == 200
    body = r.json()
    assert body["llm"] == {"enabled": True, "status": "ok", "model": "fake-model", "detail": None}
    assert [(f["source"], f["rule_id"], f["line"]) for f in body["findings"]] == [
        ("rule", "PY004", 5),
        ("llm", "AI", 5),
    ]
    assert body["summary"] == {"total": 2, "high": 1, "medium": 1, "low": 0, "files": 1}


def test_llm_can_be_turned_off(make_client):
    reviewer = FakeReviewer()
    body = make_client(reviewer).post("/api/review", json={"code": SAMPLE, "llm": False}).json()
    assert body["llm"]["status"] == "skipped"
    assert reviewer.calls == 0


def test_without_api_key_static_results_still_return(make_client):
    body = make_client(None).post("/api/review", json={"code": SAMPLE}).json()
    assert body["llm"]["status"] == "not_configured"
    assert body["summary"]["high"] == 1


def test_llm_failure_degrades_gracefully(make_client):
    body = make_client(FakeReviewer(fail=True)).post("/api/review", json={"code": SAMPLE}).json()
    assert body["llm"]["status"] == "error"
    assert [f["rule_id"] for f in body["findings"]] == ["PY004"]


def test_review_diff(make_client):
    diff = "--- a/a.py\n+++ b/a.py\n@@ -1,1 +1,2 @@\n x = 1\n+y = eval(x)\n"
    body = make_client(None).post("/api/review", json={"diff": diff}).json()
    assert [(f["file"], f["line"], f["rule_id"]) for f in body["findings"]] == [("a.py", 2, "PY002")]


@pytest.mark.parametrize("payload", [{}, {"code": "x", "diff": "y"}, {"code": "   "}, {"code": "x" * 200_001}])
def test_request_validation(make_client, payload):
    assert make_client(None).post("/api/review", json=payload).status_code == 422


def test_rules_endpoint(make_client):
    rules = make_client(None).get("/api/rules").json()
    assert {"PY001", "JS001", "SEC001"} <= {r["id"] for r in rules}


def test_cli_exit_codes(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("app.cli.get_reviewer", lambda: None)
    bad = tmp_path / "bad.py"
    bad.write_text(SAMPLE)
    assert cli_main(["--file", str(bad), "--no-llm"]) == 1
    assert "PY004" in capsys.readouterr().out
    good = tmp_path / "good.py"
    good.write_text("print('hello')\n")
    assert cli_main(["--file", str(good), "--no-llm"]) == 0
    assert cli_main(["--file", str(bad), "--no-llm", "--fail-on", "none"]) == 0
