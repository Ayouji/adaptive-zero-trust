from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    OPA_URL: str = "http://opa:8181/v1/data/aztsl/decision"
    # Additional settings can be added here

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

settings = Settings()
