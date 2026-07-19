"""
ids_module.py
--------------
A simple, beginner-friendly Intrusion Detection System (IDS).

This simulator focuses on LOG-BASED detection (reading the
'failed_logins' table populated by auth.py) rather than live raw
packet sniffing, since that requires elevated OS privileges and
real network hardware. The detection logic itself (thresholding,
suspicious-IP tracking, alerting) is the same idea used by real
IDS/SIEM tools.

Features:
    - Detect users/IPs with repeated failed login attempts
    - Maintain a simple "suspicious IP" watch list
    - Generate alerts into the alerts table
"""

from collections import Counter
from database import get_connection, add_alert

FAILED_LOGIN_THRESHOLD = 3
SUSPICIOUS_IP_THRESHOLD = 5  # failed attempts from one IP across any users


def detect_brute_force(minutes: int = None):
    """
    Scan failed_logins and flag usernames with >= FAILED_LOGIN_THRESHOLD
    attempts. Optionally restrict to the last `minutes` (uses SQLite's
    timestamp comparisons if provided).
    """
    conn = get_connection()
    if minutes:
        query = """
            SELECT username, COUNT(*) as attempts
            FROM failed_logins
            WHERE timestamp >= datetime('now', ?)
            GROUP BY username
            HAVING attempts >= ?
        """
        rows = conn.execute(query, (f"-{minutes} minutes", FAILED_LOGIN_THRESHOLD)).fetchall()
    else:
        query = """
            SELECT username, COUNT(*) as attempts
            FROM failed_logins
            GROUP BY username
            HAVING attempts >= ?
        """
        rows = conn.execute(query, (FAILED_LOGIN_THRESHOLD,)).fetchall()
    conn.close()

    findings = []
    for row in rows:
        findings.append({"username": row["username"], "attempts": row["attempts"]})
        add_alert(
            "BRUTE_FORCE_SUSPECTED",
            f"User '{row['username']}' had {row['attempts']} failed login attempts.",
            severity="high",
        )
    return findings


def detect_suspicious_ips():
    """
    Flag source IPs responsible for many failed logins (possibly
    across different usernames — a sign of credential stuffing).
    """
    conn = get_connection()
    rows = conn.execute("SELECT source_ip FROM failed_logins").fetchall()
    conn.close()

    ip_counts = Counter(r["source_ip"] for r in rows if r["source_ip"])
    suspicious = {ip: c for ip, c in ip_counts.items() if c >= SUSPICIOUS_IP_THRESHOLD}

    for ip, count in suspicious.items():
        add_alert(
            "SUSPICIOUS_IP",
            f"IP {ip} generated {count} failed login attempts across the system.",
            severity="high",
        )

    return suspicious


def get_recent_alerts(limit: int = 20):
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def run_ids_scan():
    """Run all detection routines and return a summary dict."""
    brute_force = detect_brute_force()
    suspicious_ips = detect_suspicious_ips()
    return {
        "brute_force_users": brute_force,
        "suspicious_ips": suspicious_ips,
        "total_alerts_generated": len(brute_force) + len(suspicious_ips),
    }


if __name__ == "__main__":
    summary = run_ids_scan()
    print("IDS Scan Summary:")
    print(summary)
