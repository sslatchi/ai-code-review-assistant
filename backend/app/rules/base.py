import re
from collections.abc import Callable
from dataclasses import dataclass, field

from ..models import Severity


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    message: str
    languages: tuple[str, ...]
    fix: str | None = None
    cwe: str | None = None
    # Line-level regex. For Python, used only when the code can't be parsed into an AST
    # (for example a diff hunk that starts mid-function); the AST check is preferred.
    pattern: re.Pattern | None = None
    # Extra test on a matching line, to cut false positives.
    line_filter: Callable[[str], bool] | None = field(default=None, compare=False)


@dataclass(frozen=True)
class Hit:
    rule: Rule
    line: int
    detail: str | None = None
