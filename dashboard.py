"""
dashboard.py
-------------
Security Monitoring Dashboard (Tkinter GUI).

Shows:
    - Total users
    - Threats detected (alerts)
    - Failed logins
    - Overall system status (Secure / Warning / Critical)
    - A live table of recent alerts

Run directly:  python dashboard.py
"""

import tkinter as tk
from tkinter import ttk

from database import get_connection, init_db

REFRESH_INTERVAL_MS = 5000


class SecurityDashboard(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Cloud Security Dashboard")
        self.geometry("640x480")
        self.configure(bg="#0f172a")

        self._build_header()
        self._build_stat_cards()
        self._build_alert_table()

        self.refresh()

    # ---------- UI construction ----------

    def _build_header(self):
        header = tk.Label(
            self,
            text="☁ Cloud Security Dashboard",
            font=("Segoe UI", 18, "bold"),
            bg="#0f172a",
            fg="#e2e8f0",
            pady=15,
        )
        header.pack(fill="x")

    def _build_stat_cards(self):
        frame = tk.Frame(self, bg="#0f172a")
        frame.pack(fill="x", padx=20, pady=10)

        self.stat_vars = {
            "users": tk.StringVar(value="Users: --"),
            "threats": tk.StringVar(value="Threats Detected: --"),
            "failed_logins": tk.StringVar(value="Failed Logins: --"),
            "status": tk.StringVar(value="System Status: --"),
        }

        colors = {
            "users": "#2563eb",
            "threats": "#dc2626",
            "failed_logins": "#d97706",
            "status": "#16a34a",
        }

        for i, key in enumerate(self.stat_vars):
            card = tk.Label(
                frame,
                textvariable=self.stat_vars[key],
                font=("Segoe UI", 13, "bold"),
                bg=colors[key],
                fg="white",
                width=22,
                height=3,
                relief="flat",
            )
            card.grid(row=0, column=i, padx=8, sticky="nsew")
            frame.grid_columnconfigure(i, weight=1)

        self.status_card_ref = frame.grid_slaves(row=0, column=3)[0]

    def _build_alert_table(self):
        label = tk.Label(
            self, text="Recent Alerts", font=("Segoe UI", 12, "bold"),
            bg="#0f172a", fg="#e2e8f0",
        )
        label.pack(anchor="w", padx=20, pady=(15, 5))

        columns = ("timestamp", "alert_type", "description", "severity")
        self.tree = ttk.Treeview(self, columns=columns, show="headings", height=10)
        for col, width in zip(columns, (150, 150, 300, 80)):
            self.tree.heading(col, text=col.replace("_", " ").title())
            self.tree.column(col, width=width, anchor="w")
        self.tree.pack(fill="both", expand=True, padx=20, pady=(0, 15))

        refresh_btn = tk.Button(
            self, text="Refresh Now", command=self.refresh,
            bg="#334155", fg="white", relief="flat", padx=10, pady=5,
        )
        refresh_btn.pack(pady=(0, 15))

    # ---------- Data ----------

    def _fetch_stats(self):
        conn = get_connection()
        users = conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
        threats = conn.execute("SELECT COUNT(*) c FROM alerts").fetchone()["c"]
        failed_logins = conn.execute("SELECT COUNT(*) c FROM failed_logins").fetchone()["c"]
        alerts = conn.execute(
            "SELECT timestamp, alert_type, description, severity "
            "FROM alerts ORDER BY timestamp DESC LIMIT 25"
        ).fetchall()
        conn.close()

        if threats == 0:
            status = "Secure"
        elif threats < 5:
            status = "Warning"
        else:
            status = "Critical"

        return users, threats, failed_logins, status, alerts

    def refresh(self):
        users, threats, failed_logins, status, alerts = self._fetch_stats()

        self.stat_vars["users"].set(f"Users: {users}")
        self.stat_vars["threats"].set(f"Threats Detected: {threats}")
        self.stat_vars["failed_logins"].set(f"Failed Logins: {failed_logins}")
        self.stat_vars["status"].set(f"System Status: {status}")

        status_colors = {"Secure": "#16a34a", "Warning": "#d97706", "Critical": "#dc2626"}
        self.status_card_ref.configure(bg=status_colors.get(status, "#16a34a"))

        for row in self.tree.get_children():
            self.tree.delete(row)
        for alert in alerts:
            self.tree.insert("", "end", values=(
                alert["timestamp"], alert["alert_type"], alert["description"], alert["severity"]
            ))

        self.after(REFRESH_INTERVAL_MS, self.refresh)


if __name__ == "__main__":
    init_db()
    app = SecurityDashboard()
    app.mainloop()
