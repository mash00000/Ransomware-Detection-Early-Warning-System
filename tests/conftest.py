import pytest
import tempfile
from pathlib import Path
from app import create_app, db as _db
from config import TestConfig

@pytest.fixture(scope="function")
def app():
    with tempfile.TemporaryDirectory(dir="/tmp") as inst_dir:
        app = create_app(TestConfig, instance_path=inst_dir)
        with app.app_context():
            _db.create_all()
            yield app
            _db.session.remove()
            _db.drop_all()

@pytest.fixture
def client(app):
    return app.test_client()

@pytest.fixture
def db(app):
    return _db

@pytest.fixture
def tmp_dir():
    with tempfile.TemporaryDirectory(dir="/tmp") as d:
        yield Path(d).resolve()

@pytest.fixture
def detection_config():
    return {
        "DETECTION_WINDOW_SECONDS": 10,
        "DEBOUNCE_SECONDS": 1.0,
        "ALERT_COOLDOWN_SECONDS": 30,
        "SCORE_MODIFIED_THRESHOLD": 20,
        "SCORE_MODIFIED_POINTS": 25,
        "SCORE_DELETED_THRESHOLD": 10,
        "SCORE_DELETED_POINTS": 30,
        "SCORE_MOVED_THRESHOLD": 10,
        "SCORE_MOVED_POINTS": 20,
        "SCORE_EXT_THRESHOLD": 5,
        "SCORE_EXT_POINTS": 30,
        "SCORE_TOTAL_THRESHOLD": 40,
        "SCORE_TOTAL_POINTS": 15,
        "SUSPICIOUS_EXTENSIONS": [".locked", ".encrypted", ".enc", ".crypt", ".crypto", ".crypted", ".rnsmwr"],
        "LEVEL_NORMAL_MAX": 29,
        "LEVEL_SUSPICIOUS_MAX": 59,
    }
