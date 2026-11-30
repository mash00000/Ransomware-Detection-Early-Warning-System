"""
Module 3 database migration script.
Adds acknowledgement, notification tracking, idempotency, and device info
columns to the existing alert table without rewriting Module 1/2 schemas.
Run once: python scripts/migrate_module3.py
Idempotent — safe to run multiple times.
"""
import sys
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent.parent / "instance" / "ransomware_warning.db"

COLUMNS = [
    ("acknowledged",        "INTEGER NOT NULL DEFAULT 0"),
    ("ack_status",          "TEXT NOT NULL DEFAULT 'unacknowledged'"),
    ("ack_timestamp",       "TEXT"),
    ("ack_method",          "TEXT"),
    ("ack_detail",          "TEXT"),
    ("notification_sent",   "INTEGER NOT NULL DEFAULT 0"),
    ("notification_status", "TEXT NOT NULL DEFAULT 'pending'"),
    ("notification_error",  "TEXT"),
    ("source_event_id",     "INTEGER"),
    ("device_info",         "TEXT"),
]


def migrate(db_path: Path):
    if not db_path.exists():
        print(f"Database not found at {db_path}. Run the app once first to create it.")
        sys.exit(1)

    conn = sqlite3.connect(db_path)
    cur = conn.cursor()

    cur.execute("PRAGMA table_info(alert)")
    existing = {row[1] for row in cur.fetchall()}

    added = []
    for col_name, col_def in COLUMNS:
        if col_name not in existing:
            cur.execute(f"ALTER TABLE alert ADD COLUMN {col_name} {col_def}")
            added.append(col_name)
            print(f"  + Added column: alert.{col_name}")
        else:
            print(f"  ~ Already exists: alert.{col_name}")

    # Create unique partial index for idempotent alert creation per source_event_id
    cur.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_alert_source_event_id "
        "ON alert (source_event_id) WHERE source_event_id IS NOT NULL"
    )

    conn.commit()
    conn.close()

    if added:
        print(f"\nMigration complete. Added {len(added)} column(s): {', '.join(added)}")
    else:
        print("\nNo column additions needed — database is up to date.")


if __name__ == "__main__":
    print(f"Migrating: {DB_PATH}")
    migrate(DB_PATH)
