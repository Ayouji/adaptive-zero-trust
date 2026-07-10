from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    ENVIRONMENT: str = "production" # development, testing, production
    OPA_URL: str = "http://opa:8181"
    DATABASE_URL: str = "postgresql+asyncpg://aztsl:aztsl_dev_password@postgres:5432/aztsl"
    OPENSEARCH_URL: str = "http://opensearch:9200"
    OPENSEARCH_INDEX: str = "adaptive-trust-decisions"
    OPENSEARCH_USERNAME: str = ""
    OPENSEARCH_PASSWORD: str = ""
    LOG_LEVEL: str = "INFO"
    
    @property
    def opa_decision_url(self) -> str:
        return f"{self.OPA_URL}/v1/data/aztsl/decision"

    @property
    def is_development(self) -> bool:
        return self.ENVIRONMENT == "development"

    @property
    def is_testing(self) -> bool:
        return self.ENVIRONMENT == "testing"

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

settings = Settings()
