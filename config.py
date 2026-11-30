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
    
    # Feature A: Configurable Monitoring Target Policy
    # In Local Mode (default), any explicitly selected accessible path on macOS is permitted.
    ALLOW_ANY_LOCAL_PATH = os.environ.get("ALLOW_ANY_LOCAL_PATH", "true").lower() == "true"
    DEFAULT_MONITORING_TARGET = os.environ.get(
        "DEFAULT_MONITORING_TARGET",
        str(Path.home() / "Desktop" / "try" / "demo_monitor")
    )
    # Optional administrative boundary: if set and ALLOW_ANY_LOCAL_PATH is False, targets must reside within this root.
    _allowed_root_env = os.environ.get("ALLOWED_MONITORING_ROOT", "")
    ALLOWED_MONITORING_ROOT = Path(_allowed_root_env).resolve() if _allowed_root_env else None
    
    # Feature B: Multi-Window Sliding Detection Configuration
    # Short window: fast burst detection (default 10s)
    WINDOW_SHORT_SECONDS = int(os.environ.get("WINDOW_SHORT_SECONDS", "10"))
    # Medium window: sustained low-rate detection (default 5 min / 300s)
    WINDOW_MEDIUM_SECONDS = int(os.environ.get("WINDOW_MEDIUM_SECONDS", "300"))
    # Long window: slow encryption detection (default 30 min / 1800s)
    WINDOW_LONG_SECONDS = int(os.environ.get("WINDOW_LONG_SECONDS", "1800"))
    # Backward compatibility alias
    DETECTION_WINDOW_SECONDS = WINDOW_SHORT_SECONDS
    
    DEBOUNCE_SECONDS = float(os.environ.get("DEBOUNCE_SECONDS", "1.0"))
    ALERT_COOLDOWN_SECONDS = int(os.environ.get("ALERT_COOLDOWN_SECONDS", "30"))
    
    # Short Window Burst Thresholds (Uncalibrated prototype defaults)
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
    
    # Feature B: Medium Window (5m / 300s) Sustained Low-Rate Thresholds
    # Prototype rules: multi-signal correlation and sustained distinct-file changes
    MED_SCORE_EXT_THRESHOLD = int(os.environ.get("MED_SCORE_EXT_THRESHOLD", "5"))
    MED_SCORE_EXT_POINTS = int(os.environ.get("MED_SCORE_EXT_POINTS", "35"))
    MED_SCORE_CORRELATED_MOD_THRESHOLD = int(os.environ.get("MED_SCORE_CORRELATED_MOD_THRESHOLD", "15"))
    MED_SCORE_CORRELATED_POINTS = int(os.environ.get("MED_SCORE_CORRELATED_POINTS", "30"))
    MED_SCORE_MASS_DELETION_THRESHOLD = int(os.environ.get("MED_SCORE_MASS_DELETION_THRESHOLD", "15"))
    MED_SCORE_MASS_DELETION_POINTS = int(os.environ.get("MED_SCORE_MASS_DELETION_POINTS", "30"))
    MED_SCORE_HIGH_RISK_EXT_THRESHOLD = int(os.environ.get("MED_SCORE_HIGH_RISK_EXT_THRESHOLD", "10"))
    MED_SCORE_HIGH_RISK_POINTS = int(os.environ.get("MED_SCORE_HIGH_RISK_POINTS", "60"))
    
    # Feature B: Long Window (30m / 1800s) Slow-Attack Thresholds
    LONG_SCORE_EXT_THRESHOLD = int(os.environ.get("LONG_SCORE_EXT_THRESHOLD", "8"))
    LONG_SCORE_EXT_POINTS = int(os.environ.get("LONG_SCORE_EXT_POINTS", "35"))
    LONG_SCORE_SUSTAINED_MOD_EXT_MOD = int(os.environ.get("LONG_SCORE_SUSTAINED_MOD_EXT_MOD", "25"))
    LONG_SCORE_SUSTAINED_MOD_EXT_EXT = int(os.environ.get("LONG_SCORE_SUSTAINED_MOD_EXT_EXT", "5"))
    LONG_SCORE_SUSTAINED_MOD_EXT_POINTS = int(os.environ.get("LONG_SCORE_SUSTAINED_MOD_EXT_POINTS", "60"))
    LONG_SCORE_SLOW_WIPE_DEL = int(os.environ.get("LONG_SCORE_SLOW_WIPE_DEL", "20"))
    LONG_SCORE_SLOW_WIPE_MOD = int(os.environ.get("LONG_SCORE_SLOW_WIPE_MOD", "10"))
    LONG_SCORE_SLOW_WIPE_POINTS = int(os.environ.get("LONG_SCORE_SLOW_WIPE_POINTS", "40"))
    LONG_SCORE_HIGH_RISK_EXT_THRESHOLD = int(os.environ.get("LONG_SCORE_HIGH_RISK_EXT_THRESHOLD", "15"))
    LONG_SCORE_HIGH_RISK_POINTS = int(os.environ.get("LONG_SCORE_HIGH_RISK_POINTS", "65"))

    # Bounded Memory Limits
    MAX_WINDOW_EVENTS = int(os.environ.get("MAX_WINDOW_EVENTS", "10000"))
    MAX_RENAME_CHAINS = int(os.environ.get("MAX_RENAME_CHAINS", "5000"))
    MAX_QUEUE_SIZE = int(os.environ.get("MAX_QUEUE_SIZE", "5000"))
    
    SUSPICIOUS_EXTENSIONS = [
        ".locked", ".encrypted", ".enc", ".crypt", ".crypto", ".crypted", ".rnsmwr"
    ]
    
    # Exclusions (Visible & Configurable)
    EXCLUDED_NAMES = [
        ".venv", "venv", "__pycache__", ".git", ".mypy_cache",
        "instance", "node_modules", ".pytest_cache", ".DS_Store"
    ]
    EXCLUDED_EXTENSIONS = [".db", ".db-journal", ".db-wal", ".db-shm", ".pyc", ".log"]
    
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

    # Module 3: Authentication, Path Redaction & Native macOS Helper Settings
    AUTH_ENABLED = os.environ.get("RD_AUTH_ENABLED", "true").lower() == "true"
    ADMIN_USERNAME = os.environ.get("RD_ADMIN_USERNAME", "admin")
    REDACT_PATHS = os.environ.get("REDACT_PATHS", "true").lower() == "true"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

class TestConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_ENGINE_OPTIONS = {
        "connect_args": {"check_same_thread": False},
        "poolclass": StaticPool,
    }
    WTF_CSRF_ENABLED = False
    AUTH_ENABLED = False
    REDACT_PATHS = False
    
    # In tests by default, enforce allowed root /tmp for testing boundary rejections
    ALLOW_ANY_LOCAL_PATH = False
    ALLOWED_MONITORING_ROOT = Path("/tmp").resolve()
    
    WINDOW_SHORT_SECONDS = 10
    WINDOW_MEDIUM_SECONDS = 300
    WINDOW_LONG_SECONDS = 1800
    DETECTION_WINDOW_SECONDS = 10
    ALERT_COOLDOWN_SECONDS = 30
