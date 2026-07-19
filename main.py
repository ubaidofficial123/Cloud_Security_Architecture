"""
main.py
--------
Python-Based Cloud Security Architecture Simulator
Entry point / CLI menu.

Ties together:
    1. IAM (auth.py)                    - register / login / RBAC
    2. Data Encryption (encryption.py)  - encrypt / decrypt files
    3. IDS (ids_module.py)              - brute-force & suspicious IP detection
    4. Vulnerability Scanner            - open ports & weak passwords
    5. Security Dashboard (dashboard.py)- Tkinter GUI (launched separately)

Run:  python main.py
"""

import os
import sys

from database import init_db
import auth
import encryption
import ids_module
import vulnerability_scanner as vscan


def pause():
    input("\nPress Enter to continue...")


def admin_menu(username):
    while True:
        print(f"\n=== Admin Menu ({username}) ===")
        print("1. View Logs")
        print("2. Scan System (Vulnerability Scan)")
        print("3. Manage Users (Register New User)")
        print("4. Run IDS Scan")
        print("5. Encrypt a File")
        print("6. Decrypt a File")
        print("7. Launch Dashboard (GUI)")
        print("8. Logout")
        choice = input("Choose an option: ").strip()

        if choice == "1":
            view_logs()
        elif choice == "2":
            run_scan()
        elif choice == "3":
            auth.prompt_register()
        elif choice == "4":
            run_ids()
        elif choice == "5":
            do_encrypt(username)
        elif choice == "6":
            do_decrypt(username)
        elif choice == "7":
            launch_dashboard()
        elif choice == "8":
            break
        else:
            print("Invalid option.")
        pause()


def user_menu(username):
    while True:
        print(f"\n=== User Menu ({username}) ===")
        print("1. Access Files (Decrypt a File)")
        print("2. View Data (View My Recent Activity)")
        print("3. Logout")
        choice = input("Choose an option: ").strip()

        if choice == "1":
            auth.require_permission("user", "access_files")
            do_decrypt(username)
        elif choice == "2":
            view_my_activity(username)
        elif choice == "3":
            break
        else:
            print("Invalid option.")
        pause()


def view_logs():
    from database import get_connection
    conn = get_connection()
    rows = conn.execute(
        "SELECT timestamp, username, event, details FROM logs ORDER BY timestamp DESC LIMIT 30"
    ).fetchall()
    conn.close()
    print("\n--- Recent Logs ---")
    for r in rows:
        print(f"[{r['timestamp']}] {r['username']} :: {r['event']} :: {r['details']}")


def view_my_activity(username):
    from database import get_connection
    conn = get_connection()
    rows = conn.execute(
        "SELECT timestamp, event, details FROM logs WHERE username = ? "
        "ORDER BY timestamp DESC LIMIT 15",
        (username,),
    ).fetchall()
    conn.close()
    print(f"\n--- Activity for {username} ---")
    for r in rows:
        print(f"[{r['timestamp']}] {r['event']} :: {r['details']}")


def run_scan():
    print("\nScanning localhost for open ports (this may take a moment)...")
    results = vscan.run_vulnerability_scan()
    print(f"Host: {results['host']}")
    if results["open_ports"]:
        for p in results["open_ports"]:
            flag = " (potentially unsecured)" if p["port"] in vscan.UNSECURED_BY_DEFAULT else ""
            print(f"  Port {p['port']} OPEN - {p['service']}{flag}")
    else:
        print("  No common ports found open.")


def run_ids():
    print("\nRunning IDS scan...")
    summary = ids_module.run_ids_scan()
    print(f"Brute-force suspects: {summary['brute_force_users']}")
    print(f"Suspicious IPs: {summary['suspicious_ips']}")
    print(f"Total alerts generated this scan: {summary['total_alerts_generated']}")


def do_encrypt(username):
    path = input("Path of file to encrypt: ").strip()
    if not os.path.isfile(path):
        print("File not found.")
        return
    out = encryption.encrypt_file(path, username)
    print(f"Encrypted file saved to: {out}")


def do_decrypt(username):
    path = input("Path of encrypted (.enc) file: ").strip()
    if not os.path.isfile(path):
        print("File not found.")
        return
    out_path = input("Output path for decrypted file: ").strip()
    try:
        encryption.decrypt_file(path, out_path, username)
        print(f"Decrypted file saved to: {out_path}")
    except ValueError as e:
        print(str(e))


def launch_dashboard():
    print("Launching dashboard in a new process...")
    os.system(f'"{sys.executable}" dashboard.py &')


def main():
    init_db()
    print("=== Python-Based Cloud Security Architecture Simulator ===")

    while True:
        print("\n1. Register\n2. Login\n3. Exit")
        choice = input("Choose an option: ").strip()

        if choice == "1":
            auth.prompt_register()
        elif choice == "2":
            username, role = auth.prompt_login()
            if username:
                if role == "admin":
                    admin_menu(username)
                else:
                    user_menu(username)
        elif choice == "3":
            print("Goodbye.")
            break
        else:
            print("Invalid option.")


if __name__ == "__main__":
    main()
