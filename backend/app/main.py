from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from .config import get_reviewer, get_settings
from .llm import Reviewer
from .models import ReviewReport, ReviewRequest, RuleInfo
from .review import run_review
from .rules.catalog import RULES


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="AI Code Review and Security Assistant",
        version="1.0.0",
        description="Static security rules plus an LLM review pass, merged into one report.",
    )
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware, allow_origins=settings.cors_origins, allow_methods=["*"], allow_headers=["*"]
        )

    @app.post("/api/review", response_model=ReviewReport)
    def review(req: ReviewRequest, reviewer: Annotated[Reviewer | None, Depends(get_reviewer)]) -> ReviewReport:
        return run_review(req, reviewer)

    @app.get("/api/rules", response_model=list[RuleInfo])
    def rules() -> list[RuleInfo]:
        return [
            RuleInfo(id=r.id, title=r.title, severity=r.severity, languages=list(r.languages), cwe=r.cwe)
            for r in RULES.values()
        ]

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "llm_configured": get_reviewer() is not None}

    static = Path(settings.static_dir)
    if static.is_dir():
        app.mount("/", StaticFiles(directory=static, html=True), name="web")

    return app


app = create_app()
