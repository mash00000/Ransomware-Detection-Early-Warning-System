"""
Module 3: Authentication, Secret Management, and Local Helper Token Service.
- No hard-coded passwords or committed secrets.
- Uses PBKDF2/scrypt salted hashes via Werkzeug.
- Manages instance/.secret_key, instance/.auth_config.json, and instance/.helper_token
  with strict 0600 permissions when environment variables are not provided.
"""
import hmac
import json
import os
import platform
import secrets
from functools import wraps
from pathlib import Path
from typing import Optional
from flask import current_app, jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

_first_run_generated_password: Optional[str] = None


def _write_secure_file(path: Path, content: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)


def ensure_secret_key(instance_path: str, configured_key: str, testing: bool = False) -> str:
    """
    Return SECRET_KEY from environment/config or auto-generate & persist a
    local cryptographically random key in instance/.secret_key.
    """
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    if testing:
        return configured_key

    secret_file = Path(instance_path) / ".secret_key"
    if secret_file.exists():
        existing = secret_file.read_text(encoding="utf-8").strip()
        if existing:
            return existing

    new_key = secrets.token_hex(32)
    _write_secure_file(secret_file, new_key)
    return new_key


def ensure_local_credentials(instance_path: str, username: str = "admin") -> tuple[str, str, Optional[str]]:
    """
    Ensure salted credentials exist without hard-coding passwords in source code.
    Priority:
      1. RD_ADMIN_PASSWORD_HASH env var
      2. RD_ADMIN_PASSWORD env var (hashed in memory)
      3. instance/.auth_config.json
      4. First-run randomly generated 16-char password (only hash saved to disk)
    Returns (username, password_hash, first_run_plaintext_or_none).
    """
    global _first_run_generated_password

    env_hash = os.environ.get("RD_ADMIN_PASSWORD_HASH", "").strip()
    if env_hash:
        return username, env_hash, None

    env_pw = os.environ.get("RD_ADMIN_PASSWORD", "").strip()
    if env_pw:
        return username, generate_password_hash(env_pw), None

    auth_file = Path(instance_path) / ".auth_config.json"
    if auth_file.exists():
        try:
            data = json.loads(auth_file.read_text(encoding="utf-8"))
            if data.get("password_hash"):
                return data.get("username", username), data["password_hash"], _first_run_generated_password
        except Exception:
            pass

    generated_pw = secrets.token_urlsafe(12)
    pw_hash = generate_password_hash(generated_pw)
    _write_secure_file(auth_file, json.dumps({"username": username, "password_hash": pw_hash}, indent=2))
    _first_run_generated_password = generated_pw
    return username, pw_hash, generated_pw


def reset_local_password(instance_path: str, username: str = "admin", new_password: Optional[str] = None) -> str:
    """Generate or apply a new password and persist ONLY its salted hash."""
    global _first_run_generated_password
    pw = new_password or secrets.token_urlsafe(12)
    pw_hash = generate_password_hash(pw)
    auth_file = Path(instance_path) / ".auth_config.json"
    _write_secure_file(auth_file, json.dumps({"username": username, "password_hash": pw_hash}, indent=2))
    _first_run_generated_password = pw
    return pw


def verify_login_credentials(username: str, password: str, instance_path: str, expected_username: str) -> bool:
    cfg_user, pw_hash, _ = ensure_local_credentials(instance_path, expected_username)
    if not username or not password:
        return False
    return hmac.compare_digest(username.strip(), cfg_user) and check_password_hash(pw_hash, password)


def ensure_helper_token(instance_path: str) -> str:
    """Return Bearer token for local Swift helper IPC (stored 0600 in instance/.helper_token)."""
    env_tok = os.environ.get("RD_HELPER_TOKEN", "").strip()
    if env_tok:
        return env_tok
    token_file = Path(instance_path) / ".helper_token"
    if token_file.exists():
        existing = token_file.read_text(encoding="utf-8").strip()
        if existing:
            return existing
    new_tok = secrets.token_urlsafe(32)
    _write_secure_file(token_file, new_tok)
    return new_tok


def verify_helper_token(auth_header: Optional[str], instance_path: str) -> bool:
    if not auth_header or not auth_header.startswith("Bearer "):
        return False
    provided = auth_header[7:].strip()
    if not provided:
        return False
    expected = ensure_helper_token(instance_path)
    return hmac.compare_digest(provided, expected)


def is_authenticated() -> bool:
    if not current_app.config.get("AUTH_ENABLED", True):
        return True
    return bool(session.get("rd_authenticated"))


def login_required(view_fn):
    """Protect dashboard pages and API endpoints when AUTH_ENABLED is True."""
    @wraps(view_fn)
    def wrapped(*args, **kwargs):
        if is_authenticated():
            return view_fn(*args, **kwargs)
        if request.path.startswith("/api/"):
            return jsonify({"error": "Authentication required"}), 401
        return redirect(url_for("views.login", next=request.path))
    return wrapped


def helper_auth_required(view_fn):
    """Authenticate local Mac helper calls using Bearer token or logged-in session."""
    @wraps(view_fn)
    def wrapped(*args, **kwargs):
        auth_header = request.headers.get("Authorization")
        if verify_helper_token(auth_header, current_app.instance_path):
            return view_fn(*args, **kwargs)
        if not current_app.config.get("AUTH_ENABLED", True) or session.get("rd_authenticated"):
            return view_fn(*args, **kwargs)
        return jsonify({"error": "Valid helper Bearer token or login session required"}), 401
    return wrapped


def get_device_label() -> str:
    """Return human-readable local Mac/agent descriptor for alert history."""
    node = platform.node() or "local-mac"
    arch = platform.machine() or "arm64"
    return f"{node} ({arch}) · Local Watchdog Agent"


def write_helper_config(instance_path: str, backend_url: str):
    """Persist local backend URL for RDEWSHelper.app discovery (no secrets stored here)."""
    cfg_file = Path(instance_path) / ".helper_config.json"
    _write_secure_file(cfg_file, json.dumps({"backend_url": backend_url}, indent=2))
