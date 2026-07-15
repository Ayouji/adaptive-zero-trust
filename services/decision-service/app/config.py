from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    keycloak_url: str = "http://keycloak:8080"
    keycloak_realm: str = "aztsl"
    keycloak_client_id: str = "aztsl-gateway"

    opa_url: str = "http://opa:8181"
    redis_url: str = "redis://redis:6379/0"
    database_url: str = "postgresql+asyncpg://aztsl:aztsl_secure_password@postgres:5432/aztsl"
    opensearch_url: str = "http://opensearch:9200"
    opensearch_index: str = "adaptive-trust-decisions"

    log_level: str = "INFO"
    decision_cache_ttl_seconds: int = 60

    risk_threshold_low: int = 25
    risk_threshold_medium: int = 50
    risk_threshold_high: int = 75

    @property
    def keycloak_jwks_url(self) -> str:
        return (
            f"{self.keycloak_url}/realms/{self.keycloak_realm}"
            "/protocol/openid-connect/certs"
        )

    @property
    def keycloak_issuer(self) -> str:
        return f"{self.keycloak_url}/realms/{self.keycloak_realm}"


settings = Settings()