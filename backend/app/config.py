from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

from .llm import AnthropicReviewer, OpenAICompatibleReviewer, Reviewer


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    llm_provider: str = "anthropic"  # anthropic, openai, or none
    llm_model: str = "claude-sonnet-5-5"
    anthropic_api_key: str | None = None
    openai_api_key: str | None = None
    openai_base_url: str = "https://api.openai.com"
    llm_timeout_seconds: float = 60.0
    static_dir: str = "static"  # built React app, served at / when present
    cors_origins: list[str] = []


@lru_cache
def get_settings() -> Settings:
    return Settings()


@lru_cache
def get_reviewer() -> Reviewer | None:
    """The configured LLM reviewer, or None when no provider or key is set."""
    s = get_settings()
    if s.llm_provider == "anthropic" and s.anthropic_api_key:
        return AnthropicReviewer(s.anthropic_api_key, s.llm_model, timeout=s.llm_timeout_seconds)
    if s.llm_provider == "openai" and s.openai_api_key:
        return OpenAICompatibleReviewer(s.openai_api_key, s.llm_model, s.openai_base_url, timeout=s.llm_timeout_seconds)
    return None
