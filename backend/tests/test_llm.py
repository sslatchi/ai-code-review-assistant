import json

import httpx
import pytest

from app.llm import AnthropicReviewer, OpenAICompatibleReviewer, _ranges, build_prompt, merge, parse_llm_findings
from app.models import Finding, Severity
from app.rules.engine import SourceFile

FILE = SourceFile(
    path="app/jobs.py",
    language="python",
    lines={1: "def run(job):", 2: "    lock.acquire()", 3: "    job.do()", 4: "    lock.release()"},
    reviewable={2, 3, 4},
)

REPLY = {
    "findings": [
        {
            "file": "app/jobs.py",
            "line": 2,
            "severity": "medium",
            "title": "Lock not released on error",
            "explanation": "If job.do() raises, the lock stays held and every other worker blocks.",
            "suggestion": "with lock:\n    job.do()",
        },
        {"file": "app/jobs.py", "line": 1, "severity": "low", "title": "Not reviewable", "explanation": "x"},
        {"file": "app/jobs.py", "line": 99, "severity": "high", "title": "Made-up line", "explanation": "x"},
        {"file": "app/jobs.py", "line": 3, "severity": "urgent", "title": "Bad severity", "explanation": "x"},
        {"line": 3, "severity": "low"},
    ]
}


def static(line=3, severity=Severity.high):
    return Finding(
        rule_id="PY002", source="rule", severity=severity, title="eval", message="m", file="app/jobs.py", line=line
    )


def test_parse_keeps_only_valid_findings_on_reviewable_lines():
    [f] = parse_llm_findings(json.dumps(REPLY), [FILE])
    assert f.source == "llm"
    assert f.line == 2
    assert f.severity == Severity.medium
    assert f.snippet == "lock.acquire()"
    assert f.fix.startswith("with lock")


def test_parse_tolerates_code_fences_and_prose():
    text = "Here is my review:\n```json\n" + json.dumps(REPLY) + "\n```"
    assert len(parse_llm_findings(text, [FILE])) == 1


@pytest.mark.parametrize("text", ["", "no json here", "{not valid json}", '{"findings": "nope"}'])
def test_parse_garbage_returns_nothing(text):
    assert parse_llm_findings(text, [FILE]) == []


def test_prompt_numbers_lines_and_lists_static_findings():
    prompt = build_prompt([FILE], [static()])
    assert "    2 |     lock.acquire()" in prompt
    assert "Reviewable lines: 2-4" in prompt
    assert "app/jobs.py:3 PY002 eval" in prompt


def test_ranges():
    assert _ranges({1, 2, 3, 7, 9, 10}) == "1-3, 7, 9-10"
    assert _ranges({5}) == "5"
    assert _ranges(set()) == ""


def test_merge_prefers_static_and_sorts_by_severity():
    llm_dup = Finding(
        rule_id="AI", source="llm", severity=Severity.high, title="eval again", message="m", file="app/jobs.py", line=3
    )
    llm_new = Finding(
        rule_id="AI", source="llm", severity=Severity.low, title="new", message="m", file="app/jobs.py", line=2
    )
    merged = merge([static()], [llm_new, llm_dup])
    assert [(f.source, f.line) for f in merged] == [("rule", 3), ("llm", 2)]


def test_anthropic_reviewer_sends_messages_request():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["headers"] = request.headers
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"content": [{"type": "text", "text": json.dumps(REPLY)}]})

    reviewer = AnthropicReviewer("test-key", "claude-test", client=httpx.Client(transport=httpx.MockTransport(handler)))
    findings = reviewer.review([FILE], [])
    assert seen["url"] == "https://api.anthropic.com/v1/messages"
    assert seen["headers"]["x-api-key"] == "test-key"
    assert seen["body"]["model"] == "claude-test"
    assert "untrusted data" in seen["body"]["system"]
    assert len(findings) == 1


def test_openai_compatible_reviewer():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == "Bearer k"
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(REPLY)}}]})

    reviewer = OpenAICompatibleReviewer("k", "gpt-test", client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert len(reviewer.review([FILE], [])) == 1


def test_reviewer_raises_on_http_error():
    reviewer = AnthropicReviewer(
        "k", "m", client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(529)))
    )
    with pytest.raises(httpx.HTTPStatusError):
        reviewer.review([FILE], [])
