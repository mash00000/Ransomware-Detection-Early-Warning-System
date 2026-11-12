import os
from pathlib import Path
from sqlalchemy.pool import StaticPool

BASE_DIR = Path(__file__).parent.resolve()

class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-key-change-in-production")
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", f"sqlite:///{BASE_DIR / 'instance' / 'ransomware_warning.db'}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # Monitoring
    ALLOWED_MONITORING_ROOT = Path(os.environ.get(
        "ALLOWED_MONITORING_ROOT",
        str(Path.home() / "Desktop" / "try")
    )).resolve()
    
    # Detection engine config
    DETECTION_WINDOW_SECONDS = int(os.environ.get("DETECTION_WINDOW_SECONDS", "10"))
    DEBOUNCE_SECONDS = float(os.environ.get("DEBOUNCE_SECONDS", "1.0"))
    ALERT_COOLDOWN_SECONDS = int(os.environ.get("ALERT_COOLDOWN_SECONDS", "30"))
    
    # Scoring thresholds
    SCORE_MODIFIED_THRESHOLD = int(os.environ.get("SCORE_MODIFIED_THRESHOLD", "20"))
    SCORE_MODIFIED_POINTS = int(os.environ.get("SCORE_MODIFIED_POINTS", "25"))
    SCORE_DELETED_THRESHOLD = int(os.environ.get("SCORE_DELETED_THRESHOLD", "10"))
    SCORE_DELETED_POINTS = int(os.environ.get("SCORE_DELETED_POINTS", "30"))
    SCORE_MOVED_THRESHOLD = int(os.environ.get("SCORE_MOVED_THRESHOLD", "10"))
    SCORE_MOVED_POINTS = int(os.environ.get("SCORE_MOVED_POINTS", "20"))
    SCORE_EXT_THRESHOLD = int(os.environ.get("SCORE_EXT_THRESHOLD", "5"))
    SCORE_EXT_POINTS = int(os.environ.get("SCORE_EXT_POINTS", "30"))
    SCORE_TOTAL_THRESHOLD = int(os.environ.get("SCORE_TOTAL_THRESHOLD", "40"))
    SCORE_TOTAL_POINTS = int(os.environ.get("SCORE_TOTAL_POINTS", "15"))
    
    SUSPICIOUS_EXTENSIONS = [".locked", ".encrypted", ".enc", ".crypt", ".crypto", ".crypted", ".rnsmwr"]
    
    # Risk levels
    LEVEL_NORMAL_MAX = 29
    LEVEL_SUSPICIOUS_MAX = 59
    
    # Pagination
    DEFAULT_PAGE_SIZE = 20
    MAX_PAGE_SIZE = 100
    
    # Server
    HOST = "127.0.0.1"
    PORT = int(os.environ.get("PORT", "5050"))
    DEBUG = os.environ.get("DEBUG", "false").lower() == "true"

class TestConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_ENGINE_OPTIONS = {
        "connect_args": {"check_same_thread": False},
        "poolclass": StaticPool,
    }
    WTF_CSRF_ENABLED = False
    DETECTION_WINDOW_SECONDS = 10
    ALERT_COOLDOWN_SECONDS = 30
    ALLOWED_MONITORING_ROOT = Path("/tmp").resolve()
