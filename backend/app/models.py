from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field, model_validator

MAX_INPUT_CHARS = 200_000


class Severity(StrEnum):
    high = "high"
    medium = "medium"
    low = "low"

    @property
    def rank(self) -> int:
        return {"high": 0, "medium": 1, "low": 2}[self.value]


Language = Literal["auto", "python", "javascript", "typescript"]


class ReviewRequest(BaseModel):
    """Send either a whole file as `code`, or a unified diff as `diff` (from `git diff`)."""

    code: str | None = Field(default=None, max_length=MAX_INPUT_CHARS)
    diff: str | None = Field(default=None, max_length=MAX_INPUT_CHARS)
    filename: str | None = Field(default=None, max_length=300)
    language: Language = "auto"
    llm: bool = Field(default=True, description="Also run the LLM review pass, if an API key is configured")

    @model_validator(mode="after")
    def exactly_one_input(self):
        if bool(self.code and self.code.strip()) == bool(self.diff and self.diff.strip()):
            raise ValueError("Send exactly one of 'code' or 'diff'")
        return self


class Finding(BaseModel):
    rule_id: str
    source: Literal["rule", "llm"]
    severity: Severity
    title: str
    message: str
    fix: str | None = None
    cwe: str | None = None
    file: str
    line: int
    snippet: str = ""


class Summary(BaseModel):
    total: int
    high: int
    medium: int
    low: int
    files: int


class LLMStatus(BaseModel):
    enabled: bool
    status: Literal["ok", "skipped", "not_configured", "error"]
    model: str | None = None
    detail: str | None = None


class ReviewReport(BaseModel):
    summary: Summary
    findings: list[Finding]
    llm: LLMStatus


class RuleInfo(BaseModel):
    id: str
    title: str
    severity: Severity
    languages: list[str]
    cwe: str | None
