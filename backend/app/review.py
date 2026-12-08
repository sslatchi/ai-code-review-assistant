import logging

import httpx

from .llm import Reviewer, merge
from .models import LLMStatus, ReviewReport, ReviewRequest, Summary
from .rules.engine import scan_code, scan_diff, sources_from_code

log = logging.getLogger(__name__)


def run_review(req: ReviewRequest, reviewer: Reviewer | None) -> ReviewReport:
    if req.diff:
        sources, static = scan_diff(req.diff, req.language)
    else:
        sources = sources_from_code(req.code, req.filename, req.language)
        static = scan_code(req.code, req.filename, req.language)

    llm_findings = []
    if not req.llm:
        status = LLMStatus(enabled=False, status="skipped")
    elif reviewer is None:
        status = LLMStatus(
            enabled=False,
            status="not_configured",
            detail="Set ANTHROPIC_API_KEY (or OPENAI_API_KEY) to add the AI review pass.",
        )
    elif not any(s.reviewable for s in sources):
        status = LLMStatus(enabled=True, status="skipped", model=reviewer.model, detail="No reviewable lines.")
    else:
        try:
            llm_findings = reviewer.review(sources, static)
            status = LLMStatus(enabled=True, status="ok", model=reviewer.model)
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            # The static report is still useful when the model call fails.
            log.warning("LLM review failed: %s", exc)
            status = LLMStatus(
                enabled=True,
                status="error",
                model=reviewer.model,
                detail=f"AI review unavailable: {type(exc).__name__}",
            )

    findings = merge(static, llm_findings)
    counts = {s: sum(1 for f in findings if f.severity == s) for s in ("high", "medium", "low")}
    return ReviewReport(
        summary=Summary(total=len(findings), files=len(sources), **counts),
        findings=findings,
        llm=status,
    )
