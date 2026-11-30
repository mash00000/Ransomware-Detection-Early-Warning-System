#!/usr/bin/env python3
"""
Reset or set the local RD-EWS dashboard login password.
Stores only a salted hash in instance/.auth_config.json (0600 permissions).
Usage: python scripts/reset_password.py [optional_password]
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.services.auth import reset_local_password
from config import Config


def main():
    instance_dir = PROJECT_ROOT / "instance"
    instance_dir.mkdir(parents=True, exist_ok=True)
    custom_pw = sys.argv[1] if len(sys.argv) > 1 else None
    pw = reset_local_password(str(instance_dir), Config.ADMIN_USERNAME, new_password=custom_pw)
    print(f"Password updated for user '{Config.ADMIN_USERNAME}'.")
    print(f"New password: {pw}")


if __name__ == "__main__":
    main()
