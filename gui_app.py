"""
gui_app.py
-----------
Full GUI for the Python-Based Cloud Security Architecture Simulator.

Unlike dashboard.py (which is a read-only monitoring view), this is
the complete graphical front-end: login/registration, then a
role-based workspace (admin vs. user) covering every feature that
main.py exposes on the command line:

    - IAM: register, login, RBAC-driven navigation
    - Data Encryption: encrypt / decrypt files via file dialogs
    - IDS: run brute-force / suspicious-IP scans
    - Vulnerability Scanner: port scan + weak password check
    - Dashboard: live stats + alerts table
    - Logs: full audit log (admin) / personal activity (user)

Run:  python gui_app.py
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from database import init_db, get_connection, log_event
import auth
import encryption
import ids_module
import vulnerability_scanner as vscan

# ---------------------------------------------------------------- theme --

BG = "#0f172a"
PANEL = "#1e293b"
SIDEBAR = "#111827"
ACCENT = "#2563eb"
TEXT = "#e2e8f0"
MUTED = "#94a3b8"
GOOD = "#16a34a"
WARN = "#d97706"
BAD = "#dc2626"

FONT_TITLE = ("Segoe UI", 18, "bold")
FONT_HEAD = ("Segoe UI", 13, "bold")
FONT_BODY = ("Segoe UI", 10)


def styled_treeview():
    style = ttk.Style()
    style.theme_use("clam")
    style.configure("Dark.Treeview", background=PANEL, fieldbackground=PANEL,
                     foreground=TEXT, rowheight=26, borderwidth=0)
    style.configure("Dark.Treeview.Heading", background=SIDEBAR, foreground=TEXT,
                     font=FONT_BODY, relief="flat")
    style.map("Dark.Treeview", background=[("selected", ACCENT)])


class RoundedButton(tk.Button):
    """A simple flat, colored button consistent with the app theme."""
    def __init__(self, master, text, command=None, color=ACCENT, **kwargs):
        super().__init__(
            master, text=text, command=command, bg=color, fg="white",
            activebackground=color, activeforeground="white",
            relief="flat", font=FONT_BODY, padx=14, pady=8, bd=0,
            cursor="hand2", **kwargs
        )


# ------------------------------------------------------------ main app --

class SecurityApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Cloud Security Architecture Simulator")
        self.geometry("980x640")
        self.configure(bg=BG)
        self.minsize(860, 560)
        styled_treeview()

        self.current_user = None
        self.current_role = None

        self.container = tk.Frame(self, bg=BG)
        self.container.pack(fill="both", expand=True)

        init_db()
        self.show_auth_screen()

    # ---- screen switching ----

    def clear_container(self):
        for widget in self.container.winfo_children():
            widget.destroy()

    def show_auth_screen(self):
        self.current_user = None
        self.current_role = None
        self.clear_container()
        AuthScreen(self.container, self).pack(fill="both", expand=True)

    def show_workspace(self, username, role):
        self.current_user = username
        self.current_role = role
        self.clear_container()
        Workspace(self.container, self).pack(fill="both", expand=True)

    def logout(self):
        log_event(self.current_user, "LOGOUT", "")
        self.show_auth_screen()


# ------------------------------------------------------------ auth UI --

class AuthScreen(tk.Frame):
    def __init__(self, master, app: SecurityApp):
        super().__init__(master, bg=BG)
        self.app = app

        wrapper = tk.Frame(self, bg=BG)
        wrapper.place(relx=0.5, rely=0.5, anchor="center")

        tk.Label(wrapper, text="☁ Cloud Security Simulator", font=FONT_TITLE,
                  bg=BG, fg=TEXT).pack(pady=(0, 20))

        card = tk.Frame(wrapper, bg=PANEL, padx=30, pady=25)
        card.pack()

        self.mode = tk.StringVar(value="login")

        tab_row = tk.Frame(card, bg=PANEL)
        tab_row.pack(fill="x", pady=(0, 15))
        self.login_tab = tk.Button(tab_row, text="Login", relief="flat",
                                    command=lambda: self.switch_mode("login"),
                                    font=FONT_HEAD, bd=0, padx=10, pady=6)
        self.register_tab = tk.Button(tab_row, text="Register", relief="flat",
                                       command=lambda: self.switch_mode("register"),
                                       font=FONT_HEAD, bd=0, padx=10, pady=6)
        self.login_tab.pack(side="left", expand=True, fill="x")
        self.register_tab.pack(side="left", expand=True, fill="x")

        self.username_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.role_var = tk.StringVar(value="user")

        tk.Label(card, text="Username", bg=PANEL, fg=MUTED, font=FONT_BODY,
                 anchor="w").pack(fill="x")
        tk.Entry(card, textvariable=self.username_var, font=FONT_BODY,
                  bg="#0b1220", fg=TEXT, insertbackground=TEXT, relief="flat",
                  width=28).pack(fill="x", pady=(2, 12), ipady=6)

        tk.Label(card, text="Password", bg=PANEL, fg=MUTED, font=FONT_BODY,
                 anchor="w").pack(fill="x")
        tk.Entry(card, textvariable=self.password_var, show="•", font=FONT_BODY,
                  bg="#0b1220", fg=TEXT, insertbackground=TEXT, relief="flat",
                  width=28).pack(fill="x", pady=(2, 12), ipady=6)

        self.role_frame = tk.Frame(card, bg=PANEL)
        tk.Label(self.role_frame, text="Role", bg=PANEL, fg=MUTED, font=FONT_BODY,
                 anchor="w").pack(fill="x")
        role_row = tk.Frame(self.role_frame, bg=PANEL)
        role_row.pack(fill="x", pady=(2, 12))
        tk.Radiobutton(role_row, text="User", variable=self.role_var, value="user",
                        bg=PANEL, fg=TEXT, selectcolor=PANEL, activebackground=PANEL,
                        activeforeground=TEXT, font=FONT_BODY).pack(side="left")
        tk.Radiobutton(role_row, text="Admin", variable=self.role_var, value="admin",
                        bg=PANEL, fg=TEXT, selectcolor=PANEL, activebackground=PANEL,
                        activeforeground=TEXT, font=FONT_BODY).pack(side="left", padx=10)

        self.status_label = tk.Label(card, text="", bg=PANEL, fg=BAD, font=FONT_BODY,
                                      wraplength=260, justify="left")
        self.status_label.pack(fill="x", pady=(0, 8))

        self.submit_btn = RoundedButton(card, "Login", command=self.submit)
        self.submit_btn.pack(fill="x")

        self.switch_mode("login")

        self.bind_all("<Return>", lambda e: self.submit())

    def switch_mode(self, mode):
        self.mode.set(mode)
        active = "#0b1220"
        inactive = PANEL
        if mode == "login":
            self.login_tab.configure(bg=active, fg=TEXT)
            self.register_tab.configure(bg=inactive, fg=MUTED)
            self.role_frame.pack_forget()
            self.submit_btn.configure(text="Login")
        else:
            self.register_tab.configure(bg=active, fg=TEXT)
            self.login_tab.configure(bg=inactive, fg=MUTED)
            self.role_frame.pack(fill="x", before=self.status_label)
            self.submit_btn.configure(text="Create Account")
        self.status_label.configure(text="")

    def submit(self):
        username = self.username_var.get().strip()
        password = self.password_var.get()

        if not username or not password:
            self.status_label.configure(text="Username and password are required.", fg=BAD)
            return

        if self.mode.get() == "login":
            ok, result = auth.login_user(username, password)
            if ok:
                self.app.show_workspace(username, result)
            else:
                self.status_label.configure(text=result, fg=BAD)
        else:
            ok, msg = auth.register_user(username, password, self.role_var.get())
            self.status_label.configure(text=msg, fg=GOOD if ok else BAD)
            if ok:
                self.password_var.set("")


# ------------------------------------------------------------ workspace --

class Workspace(tk.Frame):
    """Post-login shell: sidebar navigation + swappable content area."""

    ADMIN_NAV = [
        ("Dashboard", "dashboard"),
        ("View Logs", "logs"),
        ("Scan System", "scan"),
        ("Manage Users", "manage_users"),
        ("Run IDS Scan", "ids"),
        ("Encrypt File", "encrypt"),
        ("Decrypt File", "decrypt"),
    ]
    USER_NAV = [
        ("Access Files", "decrypt"),
        ("View My Data", "my_activity"),
    ]

    VIEW_CLASSES = {}  # populated below the class definitions

    def __init__(self, master, app: SecurityApp):
        super().__init__(master, bg=BG)
        self.app = app

        self.sidebar = tk.Frame(self, bg=SIDEBAR, width=200)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        self.content = tk.Frame(self, bg=BG)
        self.content.pack(side="left", fill="both", expand=True)

        self._build_sidebar()
        nav = self.ADMIN_NAV if app.current_role == "admin" else self.USER_NAV
        self.show_view(nav[0][1])

    def _build_sidebar(self):
        tk.Label(self.sidebar, text="☁ Simulator", font=FONT_HEAD, bg=SIDEBAR,
                  fg=TEXT, pady=20).pack(fill="x")

        role_badge = "ADMIN" if self.app.current_role == "admin" else "USER"
        badge_color = ACCENT if role_badge == "ADMIN" else GOOD
        tk.Label(self.sidebar, text=f"{self.app.current_user}  ·  {role_badge}",
                  font=("Segoe UI", 9, "bold"), bg=SIDEBAR, fg=badge_color,
                  wraplength=180).pack(fill="x", pady=(0, 15), padx=15)

        nav = self.ADMIN_NAV if self.app.current_role == "admin" else self.USER_NAV
        for label, key in nav:
            btn = tk.Button(
                self.sidebar, text=label, anchor="w", relief="flat",
                bg=SIDEBAR, fg=TEXT, activebackground=PANEL, activeforeground=TEXT,
                font=FONT_BODY, bd=0, padx=18, pady=10,
                command=lambda k=key: self.show_view(k),
            )
            btn.pack(fill="x")

        tk.Frame(self.sidebar, bg=SIDEBAR).pack(fill="both", expand=True)
        RoundedButton(self.sidebar, "Logout", command=self.app.logout,
                      color=BAD).pack(fill="x", padx=15, pady=20)

    def show_view(self, key):
        for widget in self.content.winfo_children():
            widget.destroy()
        view_cls = self.VIEW_CLASSES[key]
        view_cls(self.content, self.app).pack(fill="both", expand=True)


# --------------------------------------------------------------- views --

class BaseView(tk.Frame):
    def __init__(self, master, app: SecurityApp, title):
        super().__init__(master, bg=BG, padx=25, pady=20)
        self.app = app
        tk.Label(self, text=title, font=FONT_TITLE, bg=BG, fg=TEXT).pack(anchor="w",
                                                                            pady=(0, 15))


class DashboardView(BaseView):
    def __init__(self, master, app):
        super().__init__(master, app, "Dashboard")

        stats_frame = tk.Frame(self, bg=BG)
        stats_frame.pack(fill="x", pady=(0, 15))

        conn = get_connection()
        users = conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
        threats = conn.execute("SELECT COUNT(*) c FROM alerts").fetchone()["c"]
        failed = conn.execute("SELECT COUNT(*) c FROM failed_logins").fetchone()["c"]
        alerts = conn.execute(
            "SELECT timestamp, alert_type, description, severity FROM alerts "
            "ORDER BY timestamp DESC LIMIT 25"
        ).fetchall()
        conn.close()

        status = "Secure" if threats == 0 else ("Warning" if threats < 5 else "Critical")
        status_color = {"Secure": GOOD, "Warning": WARN, "Critical": BAD}[status]

        cards = [
            ("Users", users, ACCENT),
            ("Threats Detected", threats, BAD),
            ("Failed Logins", failed, WARN),
            (f"System Status: {status}", "", status_color),
        ]
        for i, (label, value, color) in enumerate(cards):
            card = tk.Frame(stats_frame, bg=color, padx=15, pady=12)
            card.grid(row=0, column=i, sticky="nsew", padx=6)
            stats_frame.grid_columnconfigure(i, weight=1)
            text = f"{label}" if value == "" else f"{label}\n{value}"
            tk.Label(card, text=text, bg=color, fg="white", font=FONT_HEAD,
                      justify="left").pack(anchor="w")

        tk.Label(self, text="Recent Alerts", font=FONT_HEAD, bg=BG, fg=TEXT).pack(
            anchor="w", pady=(10, 5))

        columns = ("timestamp", "alert_type", "description", "severity")
        tree = ttk.Treeview(self, columns=columns, show="headings", style="Dark.Treeview",
                             height=14)
        for col, width in zip(columns, (150, 170, 340, 80)):
            tree.heading(col, text=col.replace("_", " ").title())
            tree.column(col, width=width, anchor="w")
        for a in alerts:
            tree.insert("", "end", values=(a["timestamp"], a["alert_type"],
                                            a["description"], a["severity"]))
        tree.pack(fill="both", expand=True)


class LogsView(BaseView):
    def __init__(self, master, app):
        super().__init__(master, app, "Audit Logs")

        conn = get_connection()
        rows = conn.execute(
            "SELECT timestamp, username, event, details FROM logs "
            "ORDER BY timestamp DESC LIMIT 100"
        ).fetchall()
        conn.close()

        columns = ("timestamp", "username", "event", "details")
        tree = ttk.Treeview(self, columns=columns, show="headings", style="Dark.Treeview",
                             height=20)
        for col, width in zip(columns, (150, 120, 150, 340)):
            tree.heading(col, text=col.title())
            tree.column(col, width=width, anchor="w")
        for r in rows:
            tree.insert("", "end", values=(r["timestamp"], r["username"], r["event"],
                                            r["details"]))
        tree.pack(fill="both", expand=True)


class MyActivityView(BaseView):
    def __init__(self, master, app):
        super().__init__(master, app, "My Activity")

        conn = get_connection()
        rows = conn.execute(
            "SELECT timestamp, event, details FROM logs WHERE username = ? "
            "ORDER BY timestamp DESC LIMIT 50",
            (app.current_user,),
        ).fetchall()
        conn.close()

        columns = ("timestamp", "event", "details")
        tree = ttk.Treeview(self, columns=columns, show="headings", style="Dark.Treeview",
                             height=20)
        for col, width in zip(columns, (170, 150, 400)):
            tree.heading(col, text=col.title())
            tree.column(col, width=width, anchor="w")
        for r in rows:
            tree.insert("", "end", values=(r["timestamp"], r["event"], r["details"]))
        tree.pack(fill="both", expand=True)


class ScanView(BaseView):
    def __init__(self, master, app):
        super().__init__(master, app, "Vulnerability Scanner")

        tk.Label(self, text="Target host", bg=BG, fg=MUTED, font=FONT_BODY,
                  anchor="w").pack(fill="x")
        self.host_var = tk.StringVar(value="127.0.0.1")
        tk.Entry(self, textvariable=self.host_var, font=FONT_BODY, bg=PANEL, fg=TEXT,
                  insertbackground=TEXT, relief="flat", width=30).pack(
            anchor="w", pady=(2, 12), ipady=6)

        RoundedButton(self, "Run Scan", command=self.run_scan).pack(anchor="w")

        self.result_frame = tk.Frame(self, bg=BG)
        self.result_frame.pack(fill="both", expand=True, pady=(15, 0))

    def run_scan(self):
        for w in self.result_frame.winfo_children():
            w.destroy()
        host = self.host_var.get().strip() or "127.0.0.1"

        tk.Label(self.result_frame, text=f"Scanning {host} ...", bg=BG, fg=MUTED,
                  font=FONT_BODY).pack(anchor="w")
        self.update_idletasks()

        results = vscan.run_vulnerability_scan(host)
        for w in self.result_frame.winfo_children():
            w.destroy()

        open_ports = results["open_ports"]
        if not open_ports:
            tk.Label(self.result_frame, text="No common ports found open.", bg=BG,
                      fg=GOOD, font=FONT_BODY).pack(anchor="w")
            return

        columns = ("port", "service", "flag")
        tree = ttk.Treeview(self.result_frame, columns=columns, show="headings",
                             style="Dark.Treeview", height=10)
        for col, width in zip(columns, (80, 150, 220)):
            tree.heading(col, text=col.title())
            tree.column(col, width=width, anchor="w")
        for p in open_ports:
            flag = "Potentially unsecured" if p["port"] in vscan.UNSECURED_BY_DEFAULT else "OK"
            tree.insert("", "end", values=(p["port"], p["service"], flag))
        tree.pack(fill="both", expand=True)


class ManageUsersView(BaseView):
    def __init__(self, master, app):
        super().__init__(master, app, "Manage Users")

        form = tk.Frame(self, bg=PANEL, padx=20, pady=20)
        form.pack(anchor="w")

        self.username_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.role_var = tk.StringVar(value="user")

        tk.Label(form, text="New Username", bg=PANEL, fg=MUTED, font=FONT_BODY,
                  anchor="w").grid(row=0, column=0, sticky="w")
        tk.Entry(form, textvariable=self.username_var, bg="#0b1220", fg=TEXT,
                  insertbackground=TEXT, relief="flat", font=FONT_BODY, width=26).grid(
            row=1, column=0, pady=(2, 12), ipady=6)

        tk.Label(form, text="Temporary Password", bg=PANEL, fg=MUTED, font=FONT_BODY,
                  anchor="w").grid(row=2, column=0, sticky="w")
        tk.Entry(form, textvariable=self.password_var, show="•", bg="#0b1220", fg=TEXT,
                  insertbackground=TEXT, relief="flat", font=FONT_BODY, width=26).grid(
            row=3, column=0, pady=(2, 12), ipady=6)

        role_row = tk.Frame(form, bg=PANEL)
        role_row.grid(row=4, column=0, sticky="w", pady=(0, 12))
        tk.Radiobutton(role_row, text="User", variable=self.role_var, value="user",
                        bg=PANEL, fg=TEXT, selectcolor=PANEL, activebackground=PANEL,
                        activeforeground=TEXT, font=FONT_BODY).pack(side="left")
        tk.Radiobutton(role_row, text="Admin", variable=self.role_var, value="admin",
                        bg=PANEL, fg=TEXT, selectcolor=PANEL, activebackground=PANEL,
                        activeforeground=TEXT, font=FONT_BODY).pack(side="left", padx=10)

        self.status_label = tk.Label(form, text="", bg=PANEL, fg=BAD, font=FONT_BODY,
                                       wraplength=260, justify="left")
        self.status_label.grid(row=5, column=0, sticky="w", pady=(0, 8))

        RoundedButton(form, "Create User", command=self.create_user).grid(row=6, column=0,
                                                                             sticky="w")

    def create_user(self):
        username = self.username_var.get().strip()
        password = self.password_var.get()
        role = self.role_var.get()

        if not username or not password:
            self.status_label.configure(text="Username and password are required.", fg=BAD)
            return

        strength = vscan.check_password_strength(password)
        ok, msg = auth.register_user(username, password, role)

        if ok and strength["weak"]:
            msg += "  Warning: " + "; ".join(strength["issues"])
            self.status_label.configure(text=msg, fg=WARN)
        else:
            self.status_label.configure(text=msg, fg=GOOD if ok else BAD)

        if ok:
            self.username_var.set("")
            self.password_var.set("")


class IDSView(BaseView):
    def __init__(self, master, app):
        super().__init__(master, app, "Intrusion Detection System")

        RoundedButton(self, "Run IDS Scan", command=self.run_scan).pack(anchor="w")
        self.result_frame = tk.Frame(self, bg=BG)
        self.result_frame.pack(fill="both", expand=True, pady=(15, 0))

    def run_scan(self):
        for w in self.result_frame.winfo_children():
            w.destroy()

        summary = ids_module.run_ids_scan()

        tk.Label(self.result_frame,
                  text=f"Alerts generated this scan: {summary['total_alerts_generated']}",
                  bg=BG, fg=TEXT, font=FONT_HEAD).pack(anchor="w", pady=(0, 10))

        if summary["brute_force_users"]:
            tk.Label(self.result_frame, text="Brute-force suspects:", bg=BG, fg=WARN,
                      font=FONT_BODY).pack(anchor="w")
            for entry in summary["brute_force_users"]:
                tk.Label(self.result_frame,
                          text=f"  • {entry['username']} — {entry['attempts']} failed attempts",
                          bg=BG, fg=TEXT, font=FONT_BODY).pack(anchor="w")
        else:
            tk.Label(self.result_frame, text="No brute-force patterns detected.", bg=BG,
                      fg=GOOD, font=FONT_BODY).pack(anchor="w")

        if summary["suspicious_ips"]:
            tk.Label(self.result_frame, text="Suspicious IPs:", bg=BG, fg=WARN,
                      font=FONT_BODY).pack(anchor="w", pady=(10, 0))
            for ip, count in summary["suspicious_ips"].items():
                tk.Label(self.result_frame, text=f"  • {ip} — {count} failed attempts",
                          bg=BG, fg=TEXT, font=FONT_BODY).pack(anchor="w")


class EncryptView(BaseView):
    def __init__(self, master, app):
        super().__init__(master, app, "Encrypt File")

        self.file_var = tk.StringVar()
        row = tk.Frame(self, bg=BG)
        row.pack(fill="x", pady=(0, 10))
        tk.Entry(row, textvariable=self.file_var, bg=PANEL, fg=TEXT,
                  insertbackground=TEXT, relief="flat", font=FONT_BODY).pack(
            side="left", fill="x", expand=True, ipady=6)
        RoundedButton(row, "Browse...", color="#334155", command=self.browse).pack(
            side="left", padx=(10, 0))

        RoundedButton(self, "Encrypt", command=self.encrypt).pack(anchor="w")
        self.status_label = tk.Label(self, text="", bg=BG, fg=GOOD, font=FONT_BODY,
                                       wraplength=500, justify="left")
        self.status_label.pack(anchor="w", pady=(15, 0))

    def browse(self):
        path = filedialog.askopenfilename(title="Select file to encrypt")
        if path:
            self.file_var.set(path)

    def encrypt(self):
        path = self.file_var.get().strip()
        if not path:
            self.status_label.configure(text="Choose a file first.", fg=BAD)
            return
        try:
            out = encryption.encrypt_file(path, self.app.current_user)
            self.status_label.configure(text=f"Encrypted -> {out}", fg=GOOD)
        except Exception as e:
            self.status_label.configure(text=f"Error: {e}", fg=BAD)


class DecryptView(BaseView):
    def __init__(self, master, app):
        title = "Access Files" if app.current_role == "user" else "Decrypt File"
        super().__init__(master, app, title)

        self.in_var = tk.StringVar()
        self.out_var = tk.StringVar()

        tk.Label(self, text="Encrypted (.enc) file", bg=BG, fg=MUTED, font=FONT_BODY,
                  anchor="w").pack(fill="x")
        row1 = tk.Frame(self, bg=BG)
        row1.pack(fill="x", pady=(2, 10))
        tk.Entry(row1, textvariable=self.in_var, bg=PANEL, fg=TEXT,
                  insertbackground=TEXT, relief="flat", font=FONT_BODY).pack(
            side="left", fill="x", expand=True, ipady=6)
        RoundedButton(row1, "Browse...", color="#334155", command=self.browse_in).pack(
            side="left", padx=(10, 0))

        tk.Label(self, text="Save decrypted file as", bg=BG, fg=MUTED, font=FONT_BODY,
                  anchor="w").pack(fill="x")
        row2 = tk.Frame(self, bg=BG)
        row2.pack(fill="x", pady=(2, 15))
        tk.Entry(row2, textvariable=self.out_var, bg=PANEL, fg=TEXT,
                  insertbackground=TEXT, relief="flat", font=FONT_BODY).pack(
            side="left", fill="x", expand=True, ipady=6)
        RoundedButton(row2, "Choose...", color="#334155", command=self.browse_out).pack(
            side="left", padx=(10, 0))

        RoundedButton(self, "Decrypt", command=self.decrypt).pack(anchor="w")
        self.status_label = tk.Label(self, text="", bg=BG, fg=GOOD, font=FONT_BODY,
                                       wraplength=500, justify="left")
        self.status_label.pack(anchor="w", pady=(15, 0))

    def browse_in(self):
        path = filedialog.askopenfilename(title="Select encrypted file",
                                            filetypes=[("Encrypted files", "*.enc"),
                                                       ("All files", "*.*")])
        if path:
            self.in_var.set(path)

    def browse_out(self):
        path = filedialog.asksaveasfilename(title="Save decrypted file as")
        if path:
            self.out_var.set(path)

    def decrypt(self):
        in_path = self.in_var.get().strip()
        out_path = self.out_var.get().strip()
        if not in_path or not out_path:
            self.status_label.configure(text="Select both an input and output path.", fg=BAD)
            return
        try:
            encryption.decrypt_file(in_path, out_path, self.app.current_user)
            self.status_label.configure(text=f"Decrypted -> {out_path}", fg=GOOD)
        except Exception as e:
            self.status_label.configure(text=f"Error: {e}", fg=BAD)


Workspace.VIEW_CLASSES = {
    "dashboard": DashboardView,
    "logs": LogsView,
    "scan": ScanView,
    "manage_users": ManageUsersView,
    "ids": IDSView,
    "encrypt": EncryptView,
    "decrypt": DecryptView,
    "my_activity": MyActivityView,
}


if __name__ == "__main__":
    app = SecurityApp()
    app.mainloop()
