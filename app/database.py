"""
Kingdom Keychain - Database Layer
Handles SQLite connection and schema initialization.
"""

import sqlite3
import os
from pathlib import Path

DATABASE_PATH = os.getenv("DATABASE_PATH", "/app/data/kingdom_keychain.db")

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA busy_timeout=5000;

-- Users (multi-user v2)
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    master_key_hash TEXT NOT NULL,
    argon2_params TEXT,
    encrypted_master_key TEXT,                  -- master key encrypted with server secret, for key re-wrapping
    master_password_hint TEXT,
    webauthn_credential TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP
);

-- Folders
CREATE TABLE IF NOT EXISTS folders (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    parent_id TEXT REFERENCES folders(id),
    user_id TEXT REFERENCES users(id),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Items (unified) - multi-user with user_id
CREATE TABLE IF NOT EXISTS items (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id),
    type TEXT NOT NULL CHECK(type IN ('login','card','identity','secure_note','totp','ssh_key','custom')),
    name TEXT NOT NULL,
    folder_id TEXT REFERENCES folders(id),
    favorite INTEGER DEFAULT 0,
    notes TEXT,
    custom_fields TEXT,
    encrypted_payload TEXT,                    -- AES-256-GCM encrypted sensitive data
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP,
    deleted_at TIMESTAMP
);

-- Per-item encryption keys
CREATE TABLE IF NOT EXISTS item_keys (
    item_id TEXT PRIMARY KEY REFERENCES items(id),
    encrypted_key TEXT NOT NULL                -- wrapped with owner's master key
);

-- TOTP secrets
CREATE TABLE IF NOT EXISTS totp_seeds (
    item_id TEXT PRIMARY KEY REFERENCES items(id),
    encrypted_secret TEXT NOT NULL,
    algorithm TEXT DEFAULT 'SHA1',
    digits INTEGER DEFAULT 6,
    period INTEGER DEFAULT 30
);

-- Shared items (multi-user)
CREATE TABLE IF NOT EXISTS shared_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id TEXT NOT NULL REFERENCES items(id),
    owner_user_id TEXT NOT NULL REFERENCES users(id),
    recipient_user_id TEXT NOT NULL REFERENCES users(id),
    re_wrapped_key TEXT NOT NULL,              -- item key re-wrapped with recipient's master key
    permissions TEXT DEFAULT 'view',           -- 'view' or 'edit'
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP,
    UNIQUE(item_id, recipient_user_id)
);

-- Version history
CREATE TABLE IF NOT EXISTS item_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id TEXT REFERENCES items(id),
    user_id TEXT REFERENCES users(id),
    snapshot TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Immutable audit log
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL,
    item_id TEXT,
    user_id TEXT,
    details TEXT,
    ip_address TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_items_user ON items(user_id);
CREATE INDEX IF NOT EXISTS idx_items_name ON items(name);
CREATE INDEX IF NOT EXISTS idx_items_type ON items(type);
CREATE INDEX IF NOT EXISTS idx_items_folder ON items(folder_id);
CREATE INDEX IF NOT EXISTS idx_shared_recipient ON shared_items(recipient_user_id);
CREATE INDEX IF NOT EXISTS idx_shared_item ON shared_items(item_id);
"""


def get_db_connection():
    """Get a SQLite connection with WAL mode and busy timeout."""
    conn = sqlite3.connect(DATABASE_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


MIGRATIONS = [
    # (table, column, type, references)
    ("item_history", "user_id", "TEXT", "REFERENCES users(id)"),
    ("audit_log", "user_id", "TEXT", None),
]


def migrate_schema():
    """Apply schema migrations to existing databases (add columns that may be missing)."""
    conn = get_db_connection()
    c = conn.cursor()
    for table, column, col_type, ref in MIGRATIONS:
        existing = [r[1] for r in c.execute(f"PRAGMA table_info({table})").fetchall()]
        if column not in existing:
            ref_clause = f" {ref}" if ref else ""
            c.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_type}{ref_clause}")
            print(f"Migrated: added {column} to {table}")
    conn.commit()
    conn.close()


def init_database():
    """Initialize the database with the full schema."""
    Path(DATABASE_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = get_db_connection()
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()
    migrate_schema()
    print(f"Database initialized at {DATABASE_PATH}")


if __name__ == "__main__":
    init_database()