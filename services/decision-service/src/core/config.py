from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    OPA_URL: str = "http://opa:8181"
    
    @property
    def opa_decision_url(self) -> str:
        return f"{self.OPA_URL}/v1/data/aztsl/decision"

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

settings = Settings()
