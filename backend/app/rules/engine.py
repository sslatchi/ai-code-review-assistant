"""Runs the static rules over whole files or over the added lines of a diff."""

import ast
import textwrap
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from ..diff import parse_unified_diff
from ..models import Finding
from .base import Hit
from .catalog import RULES
from .python_ast import scan_python_ast

EXTENSIONS = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
}


@dataclass
class SourceFile:
    """A file (or the changed part of one) to review, with real file line numbers."""

    path: str
    language: str
    lines: dict[int, str]
    reviewable: set[int] = field(default_factory=set)  # lines findings may point at


def detect_language(filename: str | None, code: str, requested: str = "auto") -> str:
    if requested != "auto":
        return requested
    if filename:
        lang = EXTENSIONS.get(PurePosixPath(filename).suffix.lower())
        if lang:
            return lang
    try:
        ast.parse(code)
        return "python"
    except SyntaxError:
        return "javascript"


def _is_comment(line: str, language: str) -> bool:
    s = line.lstrip()
    return s.startswith("#") if language == "python" else s.startswith(("//", "/*", "*"))


def _regex_hits(lines: dict[int, str], language: str, include_python_fallback: bool) -> list[Hit]:
    hits = []
    for rule in RULES.values():
        if rule.pattern is None or language not in rule.languages:
            continue
        is_python_rule = rule.id.startswith("PY")
        if is_python_rule and not include_python_fallback:
            continue
        for n, text in lines.items():
            if _is_comment(text, language):
                continue
            if rule.pattern.search(text) and (rule.line_filter is None or rule.line_filter(text)):
                hits.append(Hit(rule, n))
    return hits


def _scan_block(text: str, first_line: int, language: str) -> list[Hit]:
    """Scan one block of code whose first line is file line `first_line`."""
    numbered = {first_line + i: line for i, line in enumerate(text.split("\n"))}
    if language != "python":
        return _regex_hits(numbered, language, include_python_fallback=False)
    try:
        tree = ast.parse(textwrap.dedent(text))
    except SyntaxError:
        # A fragment that doesn't parse on its own (common in diffs): fall back to line patterns.
        return _regex_hits(numbered, language, include_python_fallback=True)
    ast_hits = [Hit(h.rule, h.line + first_line - 1) for h in scan_python_ast(tree)]
    return ast_hits + _regex_hits(numbered, language, include_python_fallback=False)


def _to_findings(hits: list[Hit], source: SourceFile) -> list[Finding]:
    seen: set[tuple[str, int]] = set()
    findings = []
    for h in hits:
        if h.line not in source.reviewable or (h.rule.id, h.line) in seen:
            continue
        seen.add((h.rule.id, h.line))
        findings.append(
            Finding(
                rule_id=h.rule.id,
                source="rule",
                severity=h.rule.severity,
                title=h.rule.title,
                message=h.rule.message,
                fix=h.rule.fix,
                cwe=h.rule.cwe,
                file=source.path,
                line=h.line,
                snippet=source.lines.get(h.line, "").strip()[:240],
            )
        )
    return findings


def sources_from_code(code: str, filename: str | None, language: str) -> list[SourceFile]:
    lang = detect_language(filename, code, language)
    lines = {i + 1: line for i, line in enumerate(code.split("\n"))}
    return [
        SourceFile(
            path=filename or f"snippet.{'py' if lang == 'python' else 'js'}",
            language=lang,
            lines=lines,
            reviewable=set(lines),
        )
    ]


def sources_from_diff(diff: str, language: str) -> list[SourceFile]:
    sources = []
    for change in parse_unified_diff(diff):
        lang = language if language != "auto" else EXTENSIONS.get(PurePosixPath(change.path).suffix.lower())
        if lang is None:
            continue  # not a language we review (images, markdown, lockfiles...)
        sources.append(
            SourceFile(path=change.path, language=lang, lines=change.new_lines, reviewable=change.added_lines)
        )
    return sources


def scan_code(code: str, filename: str | None = None, language: str = "auto") -> list[Finding]:
    source = sources_from_code(code, filename, language)[0]
    return _to_findings(_scan_block(code, 1, source.language), source)


def scan_diff(diff: str, language: str = "auto") -> tuple[list[SourceFile], list[Finding]]:
    """Reviews only the lines a diff adds. Returns the files seen and the findings."""
    sources = sources_from_diff(diff, language)
    findings = []
    for source in sources:
        change = next(c for c in parse_unified_diff(diff) if c.path == source.path)
        hits = []
        for hunk in change.hunks:
            text, first = hunk.text_and_offset()
            hits += _scan_block(text, first, source.language)
        findings += _to_findings(hits, source)
    return sources, findings
