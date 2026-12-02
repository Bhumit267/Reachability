"""Application configuration management using Pydantic Settings."""

from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings schema backed by environment variables."""

    neo4j_uri: str = Field(default="bolt://localhost:7687", alias="NEO4J_URI")
    neo4j_username: str = Field(default="neo4j", alias="NEO4J_USERNAME")
    neo4j_password: str = Field(default="reachability123", alias="NEO4J_PASSWORD")
    neo4j_database: str = Field(default="neo4j", alias="NEO4J_DATABASE")

    llm_provider: str = Field(default="ollama_cloud", alias="LLM_PROVIDER")
    llm_model: str = Field(default="gemma4:31b", alias="LLM_MODEL")
    llm_api_key: str = Field(default="", alias="LLM_API_KEY")
    llm_base_url: str = Field(default="https://ollama.com/v1", alias="LLM_BASE_URL")

    # Configurable data freshness thresholds (in hours)
    freshness_stale_hours: float = Field(default=24.0, ge=0.0, alias="FRESHNESS_STALE_HOURS")
    freshness_observed_ttl_hours: float = Field(default=168.0, ge=0.0, alias="FRESHNESS_OBSERVED_TTL_HOURS")
    freshness_verified_ttl_hours: float = Field(default=72.0, ge=0.0, alias="FRESHNESS_VERIFIED_TTL_HOURS")

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache()
def get_settings() -> Settings:
    """Load and cache typed application settings from the environment or .env file."""
    return Settings()
