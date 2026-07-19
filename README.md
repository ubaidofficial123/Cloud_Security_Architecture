# Python-Based Cloud Security Architecture Simulator

A modular Python project that simulates the core building blocks of a
cloud security architecture: identity & access management, data
encryption, intrusion detection, vulnerability scanning, and a live
monitoring dashboard.

## Project Structure

```
cloud_security_simulator/
├── main.py                   # CLI entry point (menu-driven)
├── database.py                # SQLite schema + helpers
├── auth.py                    # IAM: registration, login, RBAC, hashing
├── encryption.py               # File encryption/decryption (Fernet/AES)
├── ids_module.py               # Intrusion Detection System
├── vulnerability_scanner.py    # Port scanner + weak password checks
├── gui_app.py                  # Full Tkinter GUI (login + all features)
├── dashboard.py                # Standalone Tkinter monitoring dashboard
└── requirements.txt
```

## 1. Setup

```bash
pip install -r requirements.txt
```

Everything else (`sqlite3`, `hashlib`, `socket`, `tkinter`) is part of
the Python standard library. Tkinter ships with most desktop Python
installs; on some Linux distros you may need `sudo apt install python3-tk`.

## 2. Running the CLI

```bash
python main.py
```

You'll be prompted to **Register** or **Login**:

- **Admin role** menu: View Logs, Scan System, Manage Users (register
  new accounts), Run IDS Scan, Encrypt/Decrypt files, Launch Dashboard.
- **User role** menu: Access Files (decrypt), View Data (own activity log).

The very first account you create can be given the `admin` role so you
have somewhere to start.

## 3. Running the Full GUI (recommended)

```bash
python gui_app.py
```

This opens a single windowed app with:
- A **Login / Register** screen (tab-switchable, role picker on registration).
- After login, a **sidebar workspace** that adapts to your role:
  - **Admin**: Dashboard, View Logs, Scan System, Manage Users, Run IDS Scan,
    Encrypt File, Decrypt File.
  - **User**: Access Files (decrypt), View My Data (personal activity log).
- File encryption/decryption use native file-picker dialogs.
- The Dashboard tab shows the same live stats/alerts as `dashboard.py`,
  embedded directly in the workspace.

This is the same underlying `auth.py` / `encryption.py` / `ids_module.py` /
`vulnerability_scanner.py` logic as the CLI — `main.py`, `gui_app.py`, and
`dashboard.py` are just three different front-ends over one shared backend
and one shared `cloud_security.db`.

## 4. Module Overview

### IAM (`auth.py`)
- Passwords are salted and hashed with SHA-256 before storage — the
  plaintext password is never saved.
- `register_user()`, `login_user()`, and a simple `ROLE_PERMISSIONS`
  map implement role-based access control (admin vs. user).
- Failed login attempts are written to a `failed_logins` table, which
  the IDS module consumes.

### Data Encryption (`encryption.py`)
- Uses the `cryptography` library's `Fernet` recipe (AES-128 +
  HMAC authentication) to encrypt files before they land in the
  simulated `cloud_storage/` folder.
- `encrypt_file()` / `decrypt_file()` mirror a real "upload to
  encrypted cloud storage" flow.

### Intrusion Detection System (`ids_module.py`)
- Log-based detection (rather than raw packet sniffing, which needs
  root/network access): flags usernames with repeated failed logins
  and IPs responsible for many failures across accounts.
- Generates rows in the `alerts` table that the dashboard displays.

### Vulnerability Scanner (`vulnerability_scanner.py`)
- Multi-threaded TCP port scan (pure `socket`, no external `nmap`
  dependency) against a target host — defaults to `127.0.0.1`.
- Flags commonly-risky open services (FTP, Telnet, MySQL, Redis, RDP,
  etc.) as "potentially unsecured."
- `check_password_strength()` flags common/weak passwords by length,
  character variety, and a top-weak-password list.

> Only scan hosts you own or have explicit permission to test — the
> same rule that applies to any real scanning tool.

### Security Dashboard (`dashboard.py`)
A Tkinter GUI that shows:
```
Cloud Security Dashboard
Users: 25          Threats Detected: 5
Failed Logins: 12  System Status: Secure
```
plus a live-updating table of recent alerts. Run it directly:
```bash
python dashboard.py
```
It auto-refreshes every 5 seconds and reads from the same SQLite
database as the CLI, so activity from `main.py` shows up here too.

## 5. Data Storage

A single SQLite file, `cloud_security.db`, is created automatically on
first run in the project folder, with four tables: `users`, `logs`,
`failed_logins`, and `alerts`. Encrypted files are written to a
`cloud_storage/` folder, and the Fernet key is stored in `secret.key`
(keep this file safe — losing it means encrypted files can't be
recovered; in a real system this key would live in a proper key
management service, not a flat file).

## 6. Notes & Honest Limitations

This is a learning/demo project, not production security software:
- SHA-256 password hashing is fast, which makes it weaker against
  brute-force cracking than a slow KDF like bcrypt/argon2. It's used
  here to keep the `hashlib` dependency simple and match the original
  spec; swap in `bcrypt` for anything real.
- The IDS is log-based, not live packet inspection.
- The port scanner only checks TCP connect success — it doesn't
  fingerprint versions or check for actual CVEs the way `nmap -sV`
  or a real vulnerability database would.
