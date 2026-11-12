import os
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import event
from sqlalchemy.engine import Engine
import sqlite3
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

db = SQLAlchemy()

def generate_csrf_token(secret_key: str) -> str:
    s = URLSafeTimedSerializer(secret_key, salt="rd-ews-csrf")
    return s.dumps("csrf_valid")

def validate_csrf_token(token: str, secret_key: str, max_age: int = 86400) -> bool:
    if not token:
        return False
    s = URLSafeTimedSerializer(secret_key, salt="rd-ews-csrf")
    try:
        val = s.loads(token, max_age=max_age)
        return val == "csrf_valid"
    except (BadSignature, SignatureExpired):
        return False

def create_app(config_object=None):
    app = Flask(__name__, instance_relative_config=True)
    
    if config_object is None:
        from config import Config
        app.config.from_object(Config)
    else:
        app.config.from_object(config_object)
    
    # Ensure instance folder exists
    os.makedirs(app.instance_path, exist_ok=True)
    
    # Enable SQLite foreign keys
    @event.listens_for(Engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        if isinstance(dbapi_connection, sqlite3.Connection):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()
    
    db.init_app(app)
    
    # Context processor to provide csrf_token() to Jinja templates
    @app.context_processor
    def inject_csrf_token():
        return {
            "csrf_token": lambda: generate_csrf_token(app.config["SECRET_KEY"])
        }
    
    from app.api import api_bp
    from app.views import views_bp
    app.register_blueprint(api_bp)
    app.register_blueprint(views_bp)
    
    return app
