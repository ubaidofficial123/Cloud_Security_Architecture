"""
database.py
------------
Handles SQLite database setup and connections for the
Cloud Security Architecture Simulator.

Tables:
    users          -> IAM user records (username, password hash, salt, role)
    logs           -> general activity / audit log
    failed_logins  -> tracks failed login attempts (used by the IDS module)
"""

import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cloud_security.db")


def get_connection():
    """Return a new SQLite connection with foreign keys enabled."""
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create all required tables if they do not already exist."""
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'user')),
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
            username TEXT,
            event TEXT NOT NULL,
            details TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS failed_logins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
            username TEXT,
            source_ip TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
            alert_type TEXT NOT NULL,
            description TEXT NOT NULL,
            severity TEXT DEFAULT 'medium'
        )
    """)

    conn.commit()
    conn.close()


def log_event(username, event, details=""):
    """Insert a row into the audit log table."""
    conn = get_connection()
    conn.execute(
        "INSERT INTO logs (username, event, details) VALUES (?, ?, ?)",
        (username, event, details),
    )
    conn.commit()
    conn.close()


def add_alert(alert_type, description, severity="medium"):
    conn = get_connection()
    conn.execute(
        "INSERT INTO alerts (alert_type, description, severity) VALUES (?, ?, ?)",
        (alert_type, description, severity),
    )
    conn.commit()
    conn.close()


if __name__ == "__main__":
    init_db()
    print(f"Database initialized at: {DB_PATH}")
