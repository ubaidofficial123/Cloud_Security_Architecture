"""
auth.py
--------
IAM (Identity & Access Management) module.

Features:
    - User registration
    - Login system
    - Role-based access control (admin / user)
    - Salted SHA-256 password hashing

Note: For a real production system you'd want a slower KDF like
bcrypt/argon2 instead of raw SHA-256, since SHA-256 is fast and
therefore weaker against brute-force/GPU attacks. Salting is
included here to at least defeat rainbow-table attacks and to
demonstrate the concept for this simulator.
"""

import hashlib
import os
import getpass

from database import get_connection, log_event, add_alert

MAX_FAILED_ATTEMPTS = 3  # threshold used by the IDS module too


def hash_password(password: str, salt: str = None):
    """Return (hash_hex, salt_hex) using SHA-256(salt + password)."""
    if salt is None:
        salt = os.urandom(16).hex()
    digest = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
    return digest, salt


def register_user(username: str, password: str, role: str = "user"):
    """Create a new user. role must be 'admin' or 'user'."""
    if role not in ("admin", "user"):
        raise ValueError("role must be 'admin' or 'user'")

    conn = get_connection()
    existing = conn.execute(
        "SELECT id FROM users WHERE username = ?", (username,)
    ).fetchone()
    if existing:
        conn.close()
        return False, "Username already exists."

    pw_hash, salt = hash_password(password)
    conn.execute(
        "INSERT INTO users (username, password_hash, salt, role) VALUES (?, ?, ?, ?)",
        (username, pw_hash, salt, role),
    )
    conn.commit()
    conn.close()

    log_event(username, "REGISTER", f"role={role}")
    return True, "User registered successfully."


def login_user(username: str, password: str, source_ip: str = "127.0.0.1"):
    """
    Verify credentials. Returns (success: bool, role_or_message).
    Failed attempts are recorded for the IDS module to analyze.
    """
    conn = get_connection()
    row = conn.execute(
        "SELECT password_hash, salt, role FROM users WHERE username = ?", (username,)
    ).fetchone()
    conn.close()

    if row is None:
        _record_failed_login(username, source_ip)
        return False, "Invalid username or password."

    pw_hash, _ = hash_password(password, row["salt"])
    if pw_hash != row["password_hash"]:
        _record_failed_login(username, source_ip)
        return False, "Invalid username or password."

    log_event(username, "LOGIN_SUCCESS", f"ip={source_ip}")
    return True, row["role"]


def _record_failed_login(username, source_ip):
    conn = get_connection()
    conn.execute(
        "INSERT INTO failed_logins (username, source_ip) VALUES (?, ?)",
        (username, source_ip),
    )
    conn.commit()

    # quick threshold check -> raise an alert (also re-checked by ids_module.py)
    count = conn.execute(
        "SELECT COUNT(*) as c FROM failed_logins WHERE username = ?", (username,)
    ).fetchone()["c"]
    conn.close()

    log_event(username, "LOGIN_FAILED", f"ip={source_ip}")

    if count >= MAX_FAILED_ATTEMPTS:
        add_alert(
            "BRUTE_FORCE_SUSPECTED",
            f"{count} failed login attempts for user '{username}' from {source_ip}",
            severity="high",
        )


# --- Role-based access control -------------------------------------------

ROLE_PERMISSIONS = {
    "admin": ["view_logs", "scan_system", "manage_users", "access_files", "view_data"],
    "user": ["access_files", "view_data"],
}


def has_permission(role: str, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, [])


def require_permission(role: str, permission: str):
    """Raise PermissionError if role lacks permission."""
    if not has_permission(role, permission):
        raise PermissionError(f"Role '{role}' is not allowed to '{permission}'.")


# --- Simple CLI helpers -----------------------------------------------

def prompt_register():
    username = input("Choose a username: ").strip()
    password = getpass.getpass("Choose a password: ")
    role = input("Role (admin/user) [user]: ").strip().lower() or "user"
    ok, msg = register_user(username, password, role)
    print(msg)
    return ok


def prompt_login():
    username = input("Username: ").strip()
    password = getpass.getpass("Password: ")
    ok, result = login_user(username, password)
    if ok:
        print(f"Login successful. Role: {result}")
        return username, result
    else:
        print(result)
        return None, None
