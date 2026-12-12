from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    APP_NAME: str = "PhishGuard AI"
    DATABASE_PATH: str = "./data/phishguard.db"
    SECRET_KEY: str = "development-secret-change-this"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    MODEL_PATH: str = "./app/ml/artifacts/phishing_pipeline.joblib"
    ADMIN_EMAIL: str = ""
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

settings = Settings()
def db_path():
    return Path(settings.DATABASE_PATH).resolve()
def model_path():
    return Path(settings.MODEL_PATH).resolve()
