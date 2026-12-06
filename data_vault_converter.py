"""
Advanced Data & Image -> JSON -> MongoDB Converter (AES-256)
--------------------------------------------------------------
Obsidian / Crimson / Ember dark UI.

Tabs:
  1. Convert    - paste messy text (+ optional image) -> clean JSON -> save to file/MongoDB
  2. Browse/Edit - unlock the vault once with a password, list every MongoDB record,
                   view/edit its decrypted JSON in place, update-in-place or delete.

Design notes carried over from Spectrion conventions:
  - Explicit status tuples are used internally where useful; UI still uses messagebox
    for blocking confirmations since this is a lightweight utility, not the main vault.
  - AES-256-CBC + PBKDF2-HMAC-SHA256 (200k iterations) kept identical to the original
    script so existing encrypted records stay decryptable.
  - "Update in place" writes back to the SAME _id using replace_one, never delete+insert,
    so Mongo's own document history / any external audit tooling still sees one lineage.
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, simpledialog, filedialog
import json
import re
import io
import csv
import os
import stat
import base64
import secrets
import threading
import multiprocessing
import traceback
import sys
from datetime import datetime, timezone
from collections import Counter

import secure_config
import pin_lock
import analysis_engine
import env_config

# ----------------- OPTIONAL DEPENDENCIES -----------------
try:
    from pymongo import MongoClient
    from pymongo.errors import PyMongoError
    MONGO_AVAILABLE = True
except ImportError:
    MONGO_AVAILABLE = False

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding, hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.backends import default_backend
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

try:
    from PIL import Image, ImageTk
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False

try:
    import cloud_storage  # Cloudinary transport wrapper (pip install cloudinary requests)
    CLOUDINARY_AVAILABLE = True
except ImportError:
    CLOUDINARY_AVAILABLE = False

# =====================================================================
# CONFIGURATION
# =====================================================================
# NOTE: MONGO_URI is intentionally NOT hardcoded here. It is prompted
# for once, then stored AES-256-encrypted (master-password protected)
# via secure_config.py — see MongoConnection below. Never put a real
# connection string as a literal in this file; it defeats the point.
# Optional NON-SECRET overrides from a .env file (see env_config.py and
# .env.example). Secrets are never read from .env.
_ENV = env_config.load_settings()
MONGO_DB_NAME = _ENV["MONGO_DB_NAME"]
MONGO_DEFAULT_COLLECTION_NAME = _ENV["DEFAULT_COLLECTION"]

# =====================================================================
# COLLECTION CATEGORIES
# ---------------------------------------------------------------------
# A curated dropdown of collection names the user can pick from when
# saving or browsing, so related records land together instead of all
# piling into one undifferentiated collection. Selecting a name that
# doesn't exist yet is not a separate "create" step — MongoDB creates a
# collection implicitly on its first insert, so choosing a new name
# from this list (or typing a custom one) and saving a record is all
# that's needed; there is nothing to explicitly provision.
#
# IMPORTANT — read before storing anything sensitive here: this app's
# security model is a local password + AES-256/PBKDF2 file-based
# encryption (see secure_config.py's own notes on its limits). Several
# category labels below describe data that, in real institutional use,
# normally carries specific legal/regulatory handling requirements —
# e.g. health records (HIPAA), student records (FERPA), government or
# defense-related data (agency-specific classification and handling
# rules), law-enforcement/criminal records, and border/immigration
# data. Having a collection LABELED for one of these categories does
# not make this app compliant with those requirements. This tool is
# not a substitute for a system actually authorized and configured to
# hold regulated or classified data — the label just organizes your
# own personal/project records; it doesn't change what's safe or
# lawful to put in them.
#
# Display label -> safe Mongo collection name. Mongo collection names
# cannot contain '$', cannot start with "system.", and are simplest to
# work with as lowercase snake_case ASCII — so the human-readable label
# shown in the UI is mapped to a normalized, storage-safe name here
# rather than using the label text directly as the collection name.
COLLECTION_CATEGORIES = [
    ("ERP & Supply Chain Data", "erp_supply_chain_data"),
    ("CRM & Customer Data", "crm_customer_data"),
    ("Financial Data", "financial_data"),
    ("Financial Transactions", "financial_transactions"),
    ("HR & Personnel Data", "hr_personnel_data"),
    ("GPS & Tracking Data", "gps_tracking_data"),
    ("Satellite & Aerial Imagery", "satellite_aerial_imagery"),
    ("IoT Telemetry", "iot_telemetry"),
    ("Text & Documents", "text_documents"),
    ("Media", "media"),
    ("Communication Logs", "communication_logs"),
    ("System Logs", "system_logs"),
    ("Manufacturing Metrics", "manufacturing_metrics"),
    ("News & Social Media", "news_social_media"),
    ("Weather & Environmental Data", "weather_environmental_data"),
    ("Public Records", "public_records"),
    ("Military/Defense Intelligence", "military_defense_intelligence"),
    ("Healthcare Data (PHI)", "healthcare_data_phi"),
    ("Cybersecurity Threat Data", "cybersecurity_threat_data"),
    ("Students Data", "students_data"),
    ("People Data", "peoples_data"),
    ("Government Employee Data", "gov_employee_data"),
    ("Intelligence Employee Data", "intelligence_employee_data"),
    ("Border Data", "border_data"),
    ("University Data", "university_data"),
    ("Military Infrastructure", "military_infrastructure"),
    ("Contract Data", "contract_data"),
    ("Teachers Data", "teachers_data"),
    ("Criminal Data", "criminal_data"),
    ("Shop Data", "shop_data"),
    ("General / Uncategorized", MONGO_DEFAULT_COLLECTION_NAME),
]
COLLECTION_LABEL_TO_NAME = dict(COLLECTION_CATEGORIES)
COLLECTION_NAME_TO_LABEL = {v: k for k, v in COLLECTION_CATEGORIES}
CUSTOM_COLLECTION_LABEL = "✏ Custom…"


def normalize_collection_name(name: str):
    """Turns free-typed text into a valid, safe MongoDB collection name.
    Returns (ok: bool, name_or_error: str).

    ZERO TRUST: a collection name typed by the user (via the "Custom…"
    option) is untrusted input, not just a label — Mongo has real,
    enforced naming rules, and violating them fails at insert time with
    a driver error that doesn't clearly say why. Validating up front
    gives a clear message instead."""
    if name is None:
        return False, "Collection name cannot be empty."
    cleaned = name.strip()
    if not cleaned:
        return False, "Collection name cannot be empty."
    if len(cleaned) > 120:
        return False, "Collection name is too long (max 120 characters)."
    if cleaned.startswith("system."):
        return False, 'Collection names cannot start with "system." (reserved by MongoDB).'
    if "$" in cleaned:
        return False, 'Collection names cannot contain "$".'
    if "\x00" in cleaned:
        return False, "Collection name cannot contain null characters."
    return True, cleaned

# =====================================================================
# CRASH RESILIENCE
# =====================================================================
# By default, an unhandled exception inside ANY Tkinter callback (a
# button click, a timer, a keystroke handler) either prints to a
# console the user probably isn't watching or, in some environments,
# takes the whole app down — with zero record of what happened. This
# section makes failures loud (a plain-language dialog instead of a
# silent freeze) and recorded (a log file), while keeping the rest of
# the app running whenever that's possible.
CRASH_LOG_DIR = os.path.join(os.path.expanduser("~"), ".data_vault")
CRASH_LOG_FILE = os.path.join(CRASH_LOG_DIR, "crash_log.txt")


def log_crash(context: str, exc: BaseException) -> str:
    """Append a timestamped traceback to the crash log. Never raises —
    logging a crash must not itself be able to cause another one.
    Returns the log file path (for showing to the user), or "" if even
    logging failed."""
    try:
        os.makedirs(CRASH_LOG_DIR, exist_ok=True)
        with open(CRASH_LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"\n{'=' * 70}\n")
            f.write(f"{datetime.now(timezone.utc).isoformat()}  —  {context}\n")
            f.write(f"{'=' * 70}\n")
            traceback.print_exception(type(exc), exc, exc.__traceback__, file=f)
        return CRASH_LOG_FILE
    except Exception:
        return ""


def install_global_error_guard(root: tk.Tk):
    """Install a handler for exceptions raised inside Tk callbacks
    (button commands, event bindings, `after` timers). Without this,
    Tkinter's default behavior on such an exception is to print a
    traceback to stderr and otherwise silently continue — which, for a
    *recurring* callback like the idle-lock timer, means one bad
    exception permanently and invisibly disables that feature for the
    rest of the session. This makes the failure visible instead."""

    def handle(exc_type, exc_value, exc_tb):
        log_path = log_crash("Unhandled UI callback exception", exc_value)
        try:
            detail = f"{exc_type.__name__}: {exc_value}"
            note = f"\n\nDetails were saved to:\n{log_path}" if log_path else ""
            messagebox.showerror(
                "Something went wrong",
                "An unexpected error occurred in the app.\n\n"
                f"{detail}\n\n"
                "The app will try to keep running — if something looks wrong "
                "or stuck, saving your work and restarting is the safest bet."
                f"{note}",
            )
        except Exception:
            # Even the error dialog itself failed (e.g. mid-shutdown) —
            # there's genuinely nothing safe left to do but swallow it,
            # since raising here would replace one crash with another.
            pass

    root.report_callback_exception = handle


def safe_after(root: tk.Tk, delay_ms: int, callback, *, context: str):
    """Wrap a recurring `root.after(...)` callback so that if it raises,
    the exception is logged/reported AND the callback is rescheduled
    anyway. Use this for any `after`-based loop that must keep running
    for the life of the app (idle-lock checks, polling, etc.) — a bare
    `root.after` loop silently stops forever the first time its body
    throws, which is exactly the kind of "randomly stops working" bug
    that's invisible until someone goes looking for it."""

    def wrapped():
        try:
            callback()
        except Exception as e:
            log_crash(f"Recurring task failed: {context}", e)
            # Deliberately NOT re-raising and NOT showing a popup here —
            # a background timer failing silently-but-logged is better
            # than interrupting the user every 5 seconds with a dialog
            # if something is persistently wrong. The crash log is where
            # this gets diagnosed.
        finally:
            root.after(delay_ms, wrapped)

    root.after(delay_ms, wrapped)


# BUGFIX: the previous version wrote every record's DECRYPTED plaintext
# JSON (including any embedded imageData) to this file on every save,
# unencrypted, completely bypassing the AES-256 vault. That file is no
# longer written at all — only the encrypted backup below is kept.
LOCAL_ENCRYPTED_BACKUP = "data_backup.enc.json"

PBKDF2_ITERATIONS = 200_000
SALT_LEN = 16
IV_LEN = 16
KEY_LEN = 32
MIN_PASSWORD_LEN = _ENV["MIN_PASSWORD_LEN"]  # default 10; .env may raise it, never lower it

# =====================================================================
# THEME - Obsidian / Crimson / Ember
# =====================================================================
class Theme:
    BG_VOID = "#0a0a0d"        # outermost background
    BG_OBSIDIAN = "#121216"    # panel background
    BG_PANEL = "#191a1f"       # raised panel / card
    BG_INSET = "#0d0e11"       # text widgets, inset areas
    BORDER = "#2a2b32"
    BORDER_LIGHT = "#3a3b44"

    TEXT_PRIMARY = "#e8e6e3"
    TEXT_SECONDARY = "#9b9aa3"
    TEXT_MUTED = "#5f5e68"

    CRIMSON = "#b3132a"
    CRIMSON_BRIGHT = "#e0192f"
    CRIMSON_DIM = "#6e0f1f"

    EMBER = "#e0762b"
    EMBER_BRIGHT = "#ff9142"
    EMBER_DIM = "#8a4b1c"

    SUCCESS = "#4caf6f"
    WARNING = "#e0a72b"
    DANGER = "#e0192f"

    FONT_UI = ("Segoe UI", 10)
    FONT_UI_BOLD = ("Segoe UI", 10, "bold")
    FONT_HEADER = ("Segoe UI", 13, "bold")
    FONT_MONO = ("Consolas", 10)
    FONT_STATUS = ("Segoe UI", 9)


def apply_theme(root: tk.Tk) -> ttk.Style:
    root.configure(bg=Theme.BG_VOID)
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass

    style.configure(".", background=Theme.BG_OBSIDIAN, foreground=Theme.TEXT_PRIMARY,
                     fieldbackground=Theme.BG_INSET, font=Theme.FONT_UI,
                     bordercolor=Theme.BORDER, lightcolor=Theme.BORDER, darkcolor=Theme.BORDER)

    style.configure("TFrame", background=Theme.BG_OBSIDIAN)
    style.configure("Void.TFrame", background=Theme.BG_VOID)
    style.configure("Panel.TFrame", background=Theme.BG_PANEL)

    style.configure("TLabel", background=Theme.BG_OBSIDIAN, foreground=Theme.TEXT_PRIMARY, font=Theme.FONT_UI)
    style.configure("Header.TLabel", background=Theme.BG_OBSIDIAN, foreground=Theme.EMBER_BRIGHT, font=Theme.FONT_HEADER)
    style.configure("Muted.TLabel", background=Theme.BG_OBSIDIAN, foreground=Theme.TEXT_SECONDARY, font=Theme.FONT_UI)
    style.configure("Status.TLabel", background=Theme.BG_VOID, foreground=Theme.TEXT_SECONDARY, font=Theme.FONT_STATUS)

    style.configure("TLabelframe", background=Theme.BG_OBSIDIAN, bordercolor=Theme.BORDER, relief="solid", padding=10)
    style.configure("TLabelframe.Label", background=Theme.BG_OBSIDIAN, foreground=Theme.EMBER_BRIGHT, font=Theme.FONT_UI_BOLD)

    # Buttons — generous padding + a slightly bolder font so they read as
    # clickable UI rather than flat/cramped default ttk buttons. Hover and
    # pressed states get more contrast for clearer feedback.
    BTN_PAD = (16, 10)

    style.configure("TButton", background=Theme.BG_PANEL, foreground=Theme.TEXT_PRIMARY,
                     bordercolor=Theme.BORDER_LIGHT, borderwidth=1, focusthickness=0,
                     padding=BTN_PAD, font=Theme.FONT_UI_BOLD, relief="flat")
    style.map("TButton",
              background=[("active", Theme.BORDER_LIGHT), ("pressed", Theme.BG_INSET)],
              bordercolor=[("active", Theme.TEXT_SECONDARY)],
              foreground=[("disabled", Theme.TEXT_MUTED)])

    style.configure("Crimson.TButton", background=Theme.CRIMSON_DIM, foreground=Theme.TEXT_PRIMARY,
                     bordercolor=Theme.CRIMSON, borderwidth=1, padding=BTN_PAD,
                     font=Theme.FONT_UI_BOLD, relief="flat")
    style.map("Crimson.TButton",
              background=[("active", Theme.CRIMSON), ("pressed", Theme.CRIMSON_BRIGHT)],
              bordercolor=[("active", Theme.CRIMSON_BRIGHT)])

    style.configure("Ember.TButton", background=Theme.EMBER_DIM, foreground="#1a0f05",
                     bordercolor=Theme.EMBER, borderwidth=1, padding=BTN_PAD,
                     font=Theme.FONT_UI_BOLD, relief="flat")
    style.map("Ember.TButton",
              background=[("active", Theme.EMBER), ("pressed", Theme.EMBER_BRIGHT)],
              bordercolor=[("active", Theme.EMBER_BRIGHT)],
              foreground=[("active", "#1a0f05")])

    style.configure("Danger.TButton", background="#3a0f14", foreground="#ffb3ba",
                     bordercolor=Theme.CRIMSON, borderwidth=1, padding=BTN_PAD,
                     font=Theme.FONT_UI_BOLD, relief="flat")
    style.map("Danger.TButton",
              background=[("active", Theme.CRIMSON), ("pressed", Theme.CRIMSON_BRIGHT)],
              bordercolor=[("active", Theme.CRIMSON_BRIGHT)],
              foreground=[("active", Theme.TEXT_PRIMARY)])

    # Notebook (tabs)
    style.configure("TNotebook", background=Theme.BG_VOID, bordercolor=Theme.BORDER, tabmargins=(6, 6, 6, 0))
    style.configure("TNotebook.Tab", background=Theme.BG_PANEL, foreground=Theme.TEXT_SECONDARY,
                     padding=(16, 8), font=Theme.FONT_UI_BOLD, bordercolor=Theme.BORDER)
    style.map("TNotebook.Tab",
              background=[("selected", Theme.BG_OBSIDIAN)],
              foreground=[("selected", Theme.EMBER_BRIGHT)])

    # Entry
    style.configure("TEntry", fieldbackground=Theme.BG_INSET, foreground=Theme.TEXT_PRIMARY,
                     bordercolor=Theme.BORDER_LIGHT, insertcolor=Theme.EMBER_BRIGHT, padding=6)
    style.map("TEntry", bordercolor=[("focus", Theme.EMBER)])

    # Treeview
    style.configure("Treeview", background=Theme.BG_INSET, fieldbackground=Theme.BG_INSET,
                     foreground=Theme.TEXT_PRIMARY, bordercolor=Theme.BORDER, rowheight=26, font=Theme.FONT_UI)
    style.configure("Treeview.Heading", background=Theme.BG_PANEL, foreground=Theme.EMBER_BRIGHT,
                     font=Theme.FONT_UI_BOLD, bordercolor=Theme.BORDER, relief="flat")
    style.map("Treeview",
              background=[("selected", Theme.CRIMSON_DIM)],
              foreground=[("selected", Theme.TEXT_PRIMARY)])
    style.map("Treeview.Heading", background=[("active", Theme.BORDER_LIGHT)])

    # Scrollbar
    style.configure("Vertical.TScrollbar", background=Theme.BG_PANEL, troughcolor=Theme.BG_VOID,
                     bordercolor=Theme.BORDER, arrowcolor=Theme.TEXT_SECONDARY)
    style.configure("Horizontal.TScrollbar", background=Theme.BG_PANEL, troughcolor=Theme.BG_VOID,
                     bordercolor=Theme.BORDER, arrowcolor=Theme.TEXT_SECONDARY)

    # PanedWindow
    style.configure("TPanedwindow", background=Theme.BG_VOID)

    # Separator
    style.configure("TSeparator", background=Theme.BORDER)

    return style


# =====================================================================
# AES-256 ENCRYPTION HELPERS  (unchanged crypto so old records still decrypt)
# =====================================================================
def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend(),
    )
    return kdf.derive(password.encode("utf-8"))


def aes256_encrypt(plaintext: str, password: str) -> dict:
    salt = secrets.token_bytes(SALT_LEN)
    iv = secrets.token_bytes(IV_LEN)
    key = derive_key(password, salt)

    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()

    return {
        "algorithm": "AES-256-CBC",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": PBKDF2_ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }


def aes256_decrypt(blob: dict, password: str) -> str:
    # validate=True: a corrupted/tampered blob should raise here — and
    # get reported as such by try_decrypt below — rather than silently
    # decoding to wrong-length garbage bytes that then just fail AES/
    # padding the same way a wrong password would, masking the real
    # cause. See secure_config.py's _decrypt for the same reasoning.
    salt = base64.b64decode(blob["salt"], validate=True)
    iv = base64.b64decode(blob["iv"], validate=True)
    ct = base64.b64decode(blob["ciphertext"], validate=True)
    key = derive_key(password, salt)

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ct) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded) + unpadder.finalize()
    return plaintext.decode("utf-8")


def try_decrypt(blob: dict, password: str):
    """Returns (ok: bool, plaintext_or_error: str)."""
    try:
        return True, aes256_decrypt(blob, password)
    except Exception as e:
        return False, str(e)


# =====================================================================
# SMALL UI HELPERS
# =====================================================================
def styled_text_widget(parent, height=None, **kwargs):
    """A ScrolledText pre-styled for the obsidian theme."""
    defaults = dict(
        wrap=tk.WORD, font=Theme.FONT_MONO,
        bg=Theme.BG_INSET, fg=Theme.TEXT_PRIMARY,
        insertbackground=Theme.EMBER_BRIGHT,
        selectbackground=Theme.CRIMSON_DIM, selectforeground=Theme.TEXT_PRIMARY,
        relief="flat", borderwidth=0, highlightthickness=1,
        highlightbackground=Theme.BORDER, highlightcolor=Theme.EMBER,
        padx=8, pady=8,
    )
    defaults.update(kwargs)
    if height is not None:
        defaults["height"] = height
    return scrolledtext.ScrolledText(parent, **defaults)


def fmt_dt(dt):
    if dt is None:
        return "—"
    try:
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return str(dt)


# =====================================================================
# MONGO CONNECTION MANAGER
# ---------------------------------------------------------------------
# Replaces the old hardcoded MONGO_URI constant. On first use, prompts
# for the connection string + a master password and stores it encrypted
# via secure_config.py. On later runs, prompts only for the master
# password. The decrypted URI is kept ONLY in memory for this process
# (self._uri), never written back to disk in plaintext.
# =====================================================================
class MongoConnection:
    def __init__(self, root):
        self.root = root
        self._uri = None  # decrypted URI, memory-only, this session

    @property
    def is_configured(self):
        return self._uri is not None

    def ensure_uri(self):
        """Returns the decrypted URI, prompting the user as needed.
        Returns None if the user cancels."""
        if self._uri:
            return self._uri

        if secure_config.config_exists():
            return self._prompt_unlock()
        else:
            return self._prompt_first_time_setup()

    def _prompt_unlock(self):
        for attempt in range(3):
            pw = simpledialog.askstring(
                "MongoDB Connection",
                "Enter your master password to unlock the saved MongoDB connection:",
                show='*'
            )
            if pw is None:
                return None  # user cancelled
            ok, result = secure_config.load_uri(pw)
            if ok:
                self._uri = result
                return self._uri
            remaining = 2 - attempt
            if remaining > 0:
                messagebox.showerror("Incorrect Password", f"{result}\n\n{remaining} attempt(s) remaining.")
            else:
                messagebox.showerror("Incorrect Password", result)
        return None

    def _prompt_first_time_setup(self):
        if not messagebox.askyesno(
            "Connect to MongoDB",
            "No saved MongoDB connection found.\n\n"
            "You'll enter your connection string once, and it will be "
            "encrypted on this machine with a master password you choose. "
            "The connection string is never stored in plain text and never "
            "lives in the source code.\n\nSet it up now?"
        ):
            return None

        uri = simpledialog.askstring(
            "MongoDB Connection String",
            "Paste your MongoDB connection URI\n(e.g. mongodb+srv://user:pass@cluster.mongodb.net):",
            show='*'
        )
        if not uri:
            return None

        # ZERO TRUST: a pasted connection string is untrusted input, not
        # just an opaque secret to store. Checking the scheme up front
        # catches an obvious paste mistake (wrong clipboard contents, a
        # stray URL, a password pasted into the wrong box) before it gets
        # encrypted and saved — where the only feedback would otherwise
        # be a confusing MongoClient connection failure much later.
        uri_stripped = uri.strip()
        if not (uri_stripped.startswith("mongodb://") or uri_stripped.startswith("mongodb+srv://")):
            if not messagebox.askyesno(
                "Unexpected Format",
                "This doesn't look like a MongoDB connection string — it should "
                "start with mongodb:// or mongodb+srv://.\n\n"
                "Save it anyway? (choose No if you may have pasted the wrong thing)"
            ):
                return None
        uri = uri_stripped

        while True:
            master_pw = simpledialog.askstring(
                "Set Master Password",
                "Choose a master password to encrypt this connection string.\n"
                f"⚠️ REMEMBER IT — it is not recoverable if lost (min {MIN_PASSWORD_LEN} characters).\n"
                "This is separate from the per-record passwords you'll use to encrypt data.",
                show='*'
            )
            if master_pw is None:
                return None
            if len(master_pw) < MIN_PASSWORD_LEN:
                messagebox.showwarning("Too Short", f"Master password must be at least {MIN_PASSWORD_LEN} characters.")
                continue
            confirm_pw = simpledialog.askstring("Confirm Master Password", "Re-enter the master password:", show='*')
            if confirm_pw != master_pw:
                messagebox.showerror("Mismatch", "Passwords did not match. Please try again.")
                continue
            break

        try:
            secure_config.save_uri(uri, master_pw)
        except Exception as e:
            messagebox.showerror("Error", f"Could not save encrypted connection:\n{e}")
            return None

        self._uri = uri
        messagebox.showinfo(
            "Saved",
            f"Connection string encrypted and saved to:\n{secure_config.CONFIG_FILE}\n\n"
            "You'll only need your master password from now on."
        )
        return self._uri

    def forget(self):
        """Wipe the in-memory URI and delete the saved encrypted config."""
        self._uri = None
        secure_config.delete_saved_uri()


# =====================================================================
# APP-LAUNCH PIN GATE
# ---------------------------------------------------------------------
# Shown before the main window is usable. This is deliberately a THIRD
# secret, separate from the master password (protects the Mongo URI)
# and the per-record passwords (protect individual JSON documents) —
# see pin_lock.py for the full rationale. Losing/forgetting the PIN
# does not lose any data: it only gates the app UI, and can be reset
# via "Forgot PIN?" without touching MongoDB or the encrypted URI.
# =====================================================================
class PinGateDialog(tk.Toplevel):
    def __init__(self, master):
        super().__init__(master)
        self.title("Enter PIN")
        self.configure(bg=Theme.BG_VOID)
        self.resizable(False, False)
        self.result = False  # True only if the gate was passed

        # Modal: block interaction with anything else while this is open
        self.transient(master)
        self.grab_set()
        self.protocol("WM_DELETE_WINDOW", self._on_cancel)
        self.lift()
        self.attributes("-topmost", True)
        self.after(200, lambda: self.attributes("-topmost", False))
        self.focus_force()

        DIALOG_W = 360
        DIALOG_H = 420

        outer = ttk.Frame(self, padding=32, width=DIALOG_W, height=DIALOG_H)
        outer.pack()
        outer.pack_propagate(False)

        ttk.Label(outer, text="🔐", font=("Segoe UI", 40)).pack(pady=(0, 10))
        ttk.Label(outer, text="Data Vault Locked", style="Header.TLabel").pack()
        ttk.Label(outer, text="Enter your PIN to continue.", style="Muted.TLabel").pack(pady=(4, 18))

        self.pin_var = tk.StringVar()
        entry = ttk.Entry(outer, textvariable=self.pin_var, show="•", justify="center",
                           font=("Segoe UI", 18))
        entry.pack(fill=tk.X, ipady=6, pady=(0, 16))
        entry.bind("<Return>", lambda e: self._attempt())
        entry.focus_set()

        unlock_btn = ttk.Button(outer, text="Unlock", style="Ember.TButton", command=self._attempt)
        unlock_btn.pack(fill=tk.X, ipady=4)

        self.hint_lbl = ttk.Label(outer, text=" ", style="Muted.TLabel", wraplength=DIALOG_W - 64,
                                   justify="center")
        self.hint_lbl.pack(pady=(14, 0), fill=tk.X)

        ttk.Separator(outer).pack(fill=tk.X, pady=(16, 14))

        forgot = ttk.Button(outer, text="Forgot PIN? Reset app lock…", command=self._forgot_pin)
        forgot.pack(fill=tk.X)

        self._center_on_screen()
        self._refresh_lockout_hint()

    def _center_on_screen(self):
        self.update_idletasks()
        w, h = self.winfo_width(), self.winfo_height()
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        self.geometry(f"+{(sw - w) // 2}+{(sh - h) // 3}")

    def _refresh_lockout_hint(self):
        wait = pin_lock.seconds_until_unlocked()
        if wait > 0:
            self.hint_lbl.config(text=f"Locked — try again in {wait}s.", foreground=Theme.DANGER)
            self.after(1000, self._refresh_lockout_hint)

    def _attempt(self):
        wait = pin_lock.seconds_until_unlocked()
        if wait > 0:
            self.hint_lbl.config(text=f"Locked — try again in {wait}s.", foreground=Theme.DANGER)
            return

        pin = self.pin_var.get()
        self.pin_var.set("")
        if not pin:
            return

        ok, msg = pin_lock.verify_pin(pin)
        if ok:
            self.result = True
            self.grab_release()
            self.destroy()
        else:
            self.hint_lbl.config(text=msg, foreground=Theme.DANGER)

    def _forgot_pin(self):
        if not messagebox.askyesno(
            "Reset App Lock",
            "This removes the PIN requirement for opening this app.\n\n"
            "It does NOT affect your MongoDB data, the saved connection, "
            "or any record passwords — those are separate secrets. "
            "You can set a new PIN afterward from within the app.\n\n"
            "Reset the app lock now?",
            parent=self
        ):
            return
        pin_lock.disable_pin()
        self.result = True
        self.grab_release()
        self.destroy()

    def _on_cancel(self):
        self.result = False
        self.grab_release()
        self.destroy()


def run_pin_gate(root) -> bool:
    """Returns True if the app should proceed, False if it should exit."""
    if not pin_lock.is_enabled():
        return True
    dialog = PinGateDialog(root)
    root.wait_window(dialog)
    return dialog.result


# =====================================================================
# MAIN APP
# =====================================================================
class DataVaultConverterApp:
    def __init__(self, root):
        self.root = root
        self.root.title(" DATA MANAGEMENT SYSTEM [X5] (AES-256)")
        self.root.minsize(900, 600)
        self._size_and_center_window()

        self.style = apply_theme(self.root)

        # Encrypted-at-rest MongoDB connection (see MongoConnection above).
        # Replaces the old hardcoded MONGO_URI string.
        self.mongo_conn = MongoConnection(self.root)

        # Which collection is currently active for Browse & Edit (the
        # Convert tab has its own independent selector — see
        # self.save_collection_var below — since you might Convert into
        # one category while Browsing a different one).
        self.browse_collection_name = MONGO_DEFAULT_COLLECTION_NAME

        # Session state for Browse/Edit tab
        self.session_password = None          # unlocked once, used for all decrypt/encrypt this session
        self.mongo_client = None
        self.records_cache = []                # list of raw mongo docs currently loaded
        self.selected_doc_id = None            # ObjectId of currently loaded-in-editor record
        self.selected_doc_created_at = None
        # ZERO TRUST: True once the current session_password has actually
        # been confirmed against a real decrypt (either at unlock time
        # against an existing record, or on the first record decrypted
        # afterward if the collection was empty at unlock). False means
        # the password is unconfirmed and the very next decrypt attempt
        # is load-bearing — see unlock_vault / _get_decrypted / _verify_or_relock.
        self._vault_password_verified = True
        # In-memory-only cache of decrypted record content, keyed by _id string,
        # used by advanced search so repeated queries don't re-decrypt every
        # record on every keystroke. Cleared whenever the vault is locked.
        self._decrypted_cache = {}

        # ---- Analysis tab: independent multi-collection unlock state ----
        # Deliberately separate from session_password/mongo_client above —
        # Browse & Edit only ever has ONE collection unlocked at a time,
        # but Analysis needs to combine several. Each entry here represents
        # one independently-verified collection unlock:
        #   { collection_name: {
        #         "password": str,
        #         "verified": bool,       # same zero-trust meaning as
        #                                 # _vault_password_verified — False
        #                                 # until a real decrypt confirms it
        #         "records": [dict, ...] # decrypted, json.loads'd records
        #     } }
        # mongo_client here is its own connection, not shared with Browse &
        # Edit's self.mongo_client, so locking/relocking one tab never
        # affects the other's live connection.
        self.analysis_unlocked = {}
        self.analysis_mongo_client = None
        self._last_analysis_args = None            # cached args behind "⛶ Full Screen" — see lock_analysis
        self._analysis_fullscreen_windows = []      # open Toplevel windows, closed on lock_analysis

        # ---- Cloudinary image storage (optional) ----
        # image_storage_mode / image_encrypt_var are shared tk Variables —
        # the SAME picker appears in both the Convert tab and the Browse &
        # Edit tab, so a choice made in one carries over to the other.
        self.image_storage_mode = tk.StringVar(value="embed")   # "embed" | "cloudinary"
        self.image_encrypt_var = tk.BooleanVar(value=False)     # only meaningful in "cloudinary" mode
        self._image_storage_checkboxes = []   # every "Encrypt before upload" checkbox instance, kept in sync
        self._image_storage_help_labels = []  # every dynamic help label instance, kept in sync
        self._cloudinary_ready = False        # True once credentials are decrypted+configured this session
        # Decrypted/plaintext bytes for Cloudinary-backed images, session-only.
        # Wiped on vault lock, same as _decrypted_cache — see lock_vault().
        self._cloud_image_bytes_cache = {}

        if not MONGO_AVAILABLE:
            print("[WARN] pymongo not installed → MongoDB features disabled.")
        if not CRYPTO_AVAILABLE:
            print("[WARN] cryptography not installed → AES-256 disabled.")
        if not PIL_AVAILABLE:
            print("[WARN] Pillow not installed → Image preview disabled. (pip install Pillow)")
        if not CLOUDINARY_AVAILABLE:
            print("[WARN] cloudinary/requests not installed → 'Upload to Cloudinary' image storage disabled. "
                  "(pip install cloudinary requests)")

        self._build_layout()
        self._arm_idle_watch()

    # -----------------------------------------------------------------
    # WINDOW SIZING
    # -----------------------------------------------------------------
    def _size_and_center_window(self):
        """Size the window relative to the actual screen instead of a
        hardcoded 1200x800, which could open larger than the screen (or
        look tiny) on smaller laptops, ultrawides, or non-1080p displays.
        Falls back to the old fixed size if screen dims are unavailable."""
        self.root.update_idletasks()
        try:
            sw = self.root.winfo_screenwidth()
            sh = self.root.winfo_screenheight()
        except tk.TclError:
            sw, sh = 1200, 800

        # Target ~78% of the screen, clamped between the minsize and a
        # sensible cap so it never balloons on very large monitors.
        w = max(900, min(int(sw * 0.78), 1400))
        h = max(600, min(int(sh * 0.78), 900))
        x = (sw - w) // 2
        y = max(0, (sh - h) // 2 - 20)  # slightly above center, like most apps

        self.root.geometry(f"{w}x{h}+{x}+{y}")

    # -----------------------------------------------------------------
    # LAYOUT
    # -----------------------------------------------------------------
    def _build_layout(self):
        # Top title bar
        title_bar = ttk.Frame(self.root, style="Void.TFrame", padding=(16, 12, 16, 8))
        title_bar.pack(fill=tk.X)
        ttk.Label(title_bar, text="◆ DATA MANAGEMENT SYSTEM [X5]", style="Header.TLabel",
                  background=Theme.BG_VOID).pack(side=tk.LEFT)
        ttk.Label(title_bar, text="  AES-256-CBC  ·  PBKDF2-HMAC-SHA256  ·  200k iter",
                  style="Muted.TLabel", background=Theme.BG_VOID).pack(side=tk.LEFT, padx=(10, 0))

        ttk.Button(title_bar, text="⚙ App Lock Settings", command=self.open_pin_settings).pack(side=tk.RIGHT)
        ttk.Button(title_bar, text="☁ Cloudinary Settings", command=self.open_cloudinary_settings).pack(side=tk.RIGHT, padx=(0, 8))

        # Notebook
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=14, pady=(0, 0))

        self.convert_tab = ttk.Frame(self.notebook, padding=12)
        self.browse_tab = ttk.Frame(self.notebook, padding=12)
        self.analysis_tab = ttk.Frame(self.notebook, padding=12)

        self.notebook.add(self.convert_tab, text="  ⇄  Convert  ")
        self.notebook.add(self.browse_tab, text="  ⛁  Browse & Edit  ")
        self.notebook.add(self.analysis_tab, text="  📊  Analysis  ")

        self._build_convert_tab(self.convert_tab)
        self._build_browse_tab(self.browse_tab)
        self._build_analysis_tab(self.analysis_tab)

        # Status bar
        status_wrap = ttk.Frame(self.root, style="Void.TFrame")
        status_wrap.pack(fill=tk.X, side=tk.BOTTOM)
        ttk.Separator(status_wrap).pack(fill=tk.X)
        self.status = ttk.Label(status_wrap, text="Ready.", style="Status.TLabel",
                                 anchor=tk.W, padding=(14, 6))
        self.status.pack(fill=tk.X)

    def set_status(self, msg, kind="info"):
        color = {
            "info": Theme.TEXT_SECONDARY,
            "success": Theme.SUCCESS,
            "warning": Theme.WARNING,
            "error": Theme.DANGER,
        }.get(kind, Theme.TEXT_SECONDARY)
        self.status.config(text=msg, foreground=color)
        self.root.update_idletasks()

    # ===================================================================
    # TAB 1: CONVERT
    # ===================================================================
    def _build_convert_tab(self, parent):
        toolbar = ttk.Frame(parent)
        toolbar.pack(fill=tk.X, pady=(0, 10))

        ttk.Button(toolbar, text="🧠 Paste & Process Text", command=self.process_data).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Button(toolbar, text="🔗 Combine Text + Image", command=self.combine_text_and_image).pack(side=tk.LEFT, padx=8)
        ttk.Button(toolbar, text="📂 Save Image to File", command=self.extract_image_from_json).pack(side=tk.LEFT, padx=8)
        ttk.Button(toolbar, text="🧹 Clear", command=self.clear_fields).pack(side=tk.LEFT, padx=8)

        ttk.Button(toolbar, text="🔐 Save to MongoDB", style="Crimson.TButton",
                   command=self.save_to_mongodb_new).pack(side=tk.RIGHT, padx=(8, 0))
        ttk.Button(toolbar, text="💾 Save to File", command=self.save_to_file).pack(side=tk.RIGHT, padx=8)
        ttk.Button(toolbar, text="📋 Copy JSON", command=self.copy_to_clipboard).pack(side=tk.RIGHT, padx=8)

        # "Already JSON" mode: skips advanced_parse's messy-text cleanup
        # pipeline entirely. When on, the pasted input is only VALIDATED
        # as JSON (json.loads, with an error shown if it isn't valid) and
        # used exactly as-is — no re-cleaning, no re-ordering of keys, no
        # falling through to the CSV/key-value heuristics that
        # advanced_parse uses for messy pasted text. This matters because
        # even though advanced_parse already tries json.loads() first, it
        # then re-serializes through json.dumps(), which normalizes
        # formatting; and if the "JSON" has a subtle issue that trips up
        # the brace-extraction heuristic, it can silently fall through to
        # the CSV/key-value parsers instead of surfacing a clear JSON
        # error. This mode guarantees neither happens.
        opts_row = ttk.Frame(parent)
        opts_row.pack(fill=tk.X, pady=(0, 10))
        self.already_json_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            opts_row,
            text="⚡ Input is already clean JSON — validate only, don't clean/convert",
            variable=self.already_json_var,
            command=self._on_already_json_toggled,
        ).pack(side=tk.LEFT)
        ttk.Label(
            opts_row,
            text="(auto-fills the output box if you've already pasted something)",
            style="Muted.TLabel",
        ).pack(side=tk.LEFT, padx=(8, 0))

        # Which collection this record will be saved into. Defaults to
        # General/Uncategorized so nothing changes for anyone who ignores
        # this control — it only matters once you actually pick something.
        self.save_collection_var = tk.StringVar(value=MONGO_DEFAULT_COLLECTION_NAME)
        self._build_collection_picker(parent, self.save_collection_var,
                                       label="Save to collection:").pack(fill=tk.X, pady=(0, 10))

        self._build_image_storage_options(parent).pack(fill=tk.X, pady=(0, 10))

        paned = ttk.PanedWindow(parent, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True)

        input_frame = ttk.LabelFrame(paned, text="1 · Input  (paste raw text here)")
        paned.add(input_frame, weight=1)
        self.input_text = styled_text_widget(input_frame)
        self.input_text.pack(fill=tk.BOTH, expand=True)

        output_frame = ttk.LabelFrame(paned, text="2 · Clean JSON Output")
        paned.add(output_frame, weight=1)
        self.output_text = styled_text_widget(output_frame, state="disabled")
        self.output_text.pack(fill=tk.BOTH, expand=True)

    # ----------------- COMBINE TEXT + IMAGE -----------------
    def combine_text_and_image(self):
        raw_text = self.input_text.get("1.0", tk.END).strip()
        if not raw_text:
            messagebox.showwarning("Warning", "Please paste your text data in the left box first!")
            return

        file_path = filedialog.askopenfilename(
            title="Select Image to Combine with Text",
            filetypes=[("Image Files", "*.png *.jpg *.jpeg *.gif *.bmp"), ("All Files", "*.*")]
        )
        if not file_path:
            return

        try:
            self.set_status("Processing text and image together...")

            try:
                parsed_data = self._parse_or_validate_json(raw_text)
            except ValueError as e:
                messagebox.showerror("Not Valid JSON", str(e))
                self.set_status("Invalid JSON — not modified.", "error")
                return
            if isinstance(parsed_data, list) and len(parsed_data) > 0 and isinstance(parsed_data[0], dict):
                base_data = parsed_data[0]
            elif isinstance(parsed_data, dict):
                base_data = parsed_data
            else:
                base_data = {"text_data": parsed_data}

            file_name = os.path.basename(file_path)
            file_ext = file_name.split('.')[-1].lower()
            file_size = os.path.getsize(file_path)

            if file_size > 10 * 1024 * 1024:
                messagebox.showerror("Size Error", "Image is too large. Maximum size is 10MB.")
                return

            with open(file_path, "rb") as img_file:
                img_bytes = img_file.read()

        except Exception as e:
            messagebox.showerror("Error", f"Failed to combine text and image:\n{str(e)}")
            self.set_status("Error combining data.", "error")
            return

        base_data["imageName"] = file_name
        base_data["imageType"] = file_ext
        base_data["imageSizeBytes"] = file_size

        if self.image_storage_mode.get() == "cloudinary":
            def on_done():
                self._set_output_text(json.dumps(base_data, indent=4, ensure_ascii=False))
                messagebox.showinfo(
                    "Success",
                    "Text and Image are now merged into one JSON (image uploaded to Cloudinary)!\n"
                    "You can save it to a File or MongoDB."
                )
            self._upload_image_to_cloudinary(img_bytes, base_data, on_done)
        else:
            base_data["imageData"] = base64.b64encode(img_bytes).decode('utf-8')
            json_string = json.dumps(base_data, indent=4, ensure_ascii=False)
            self._set_output_text(json_string)
            self.set_status("Text and image merged into one JSON.", "success")
            messagebox.showinfo("Success", "Text and Image are now merged into one JSON!\nYou can save it to a File or MongoDB.")

    def _set_output_text(self, s):
        self.output_text.config(state='normal')
        self.output_text.delete("1.0", tk.END)
        self.output_text.insert("1.0", s)
        self.output_text.config(state='disabled')

    def _get_output_json_or_warn(self):
        """Returns the current JSON output text, or None + a warning
        dialog if it's empty. Centralizes the "you forgot to click
        Process first" message so it's the same everywhere the app needs
        non-empty output — checking "Already JSON" alone does NOT
        populate the output box; Process still has to run once to move
        text from the input side to the output side, whether it's
        cleaning messy text or just validating already-clean JSON."""
        json_data = self.output_text.get("1.0", tk.END).strip()
        if not json_data:
            messagebox.showwarning(
                "Nothing to Save Yet",
                "The JSON output box is empty.\n\n"
                "Paste your data into the left box, then click "
                "\"🧠 Paste & Process Text\" — that's what fills in the "
                "JSON output on the right, which is what actually gets "
                "saved.\n\n"
                "This step is still required even with \"⚡ Already JSON\" "
                "checked — that checkbox only changes what Process does "
                "(validate instead of clean up), it doesn't skip clicking it."
            )
            return None
        return json_data

    # ----------------- IMAGE PREVIEW -----------------
    def show_image_preview(self, img_b64, img_name="Image Preview"):
        if not PIL_AVAILABLE:
            messagebox.showwarning("Missing Dependency", "To preview images, please install Pillow:\n   pip install Pillow")
            return

        try:
            if img_b64.startswith('data:image/'):
                img_b64 = img_b64.split(',', 1)[1]

            if img_b64.endswith('...'):
                messagebox.showerror("Image Data Truncated",
                                     "The image data ends with '...'\n"
                                     "This means the text was cut off when copied.\n\n"
                                     "Please load the full, original JSON file to preview the image.")
                return

            img_b64 = ''.join(img_b64.split())
            img_bytes = base64.b64decode(img_b64)

            if len(img_bytes) < 100:
                messagebox.showerror("Invalid Image Data",
                                     f"The image data is only {len(img_bytes)} bytes long.\n"
                                     "This is too small to be a valid image.")
                return

            img = Image.open(io.BytesIO(img_bytes))

            max_size = (800, 800)
            if img.width > max_size[0] or img.height > max_size[1]:
                img.thumbnail(max_size, Image.Resampling.LANCZOS)

            top = tk.Toplevel(self.root)
            top.title(f"Preview: {img_name}")
            top.configure(bg=Theme.BG_VOID)
            top.geometry(f"{img.width}x{img.height}")

            photo = ImageTk.PhotoImage(img)
            label = tk.Label(top, image=photo, bg=Theme.BG_VOID)
            label.image = photo
            label.pack(expand=True, fill=tk.BOTH)

            self.set_status(f"Displaying image preview: {img_name}")

        except Exception as e:
            messagebox.showerror("Preview Error", f"Failed to preview image:\n{str(e)}")
            self.set_status("Error previewing image.", "error")

    def _embed_image_preview(self, parent, img_b64, max_w=460, max_h=270):
        """Embed a thumbnail preview directly inside a frame (used in Browse tab)."""
        for child in parent.winfo_children():
            child.destroy()

        if not PIL_AVAILABLE:
            ttk.Label(parent, text="(Install Pillow to preview images)",
                      style="Muted.TLabel").pack(expand=True)
            return
        if not img_b64:
            ttk.Label(parent, text="(No image in this record)",
                      style="Muted.TLabel").pack(expand=True)
            return

        try:
            data = img_b64
            if data.startswith('data:image/'):
                data = data.split(',', 1)[1]
            data = ''.join(data.split())
            img_bytes = base64.b64decode(data)
            img = Image.open(io.BytesIO(img_bytes))
            img.thumbnail((max_w, max_h), Image.Resampling.LANCZOS)
            photo = ImageTk.PhotoImage(img)
            lbl = tk.Label(parent, image=photo, bg=Theme.BG_INSET,
                            highlightthickness=1, highlightbackground=Theme.BORDER)
            lbl.image = photo
            lbl.pack(expand=True, pady=8)
        except Exception as e:
            ttk.Label(parent, text=f"(Could not preview image: {e})",
                      style="Muted.TLabel").pack(expand=True)

    # ----------------- JSON TO IMAGE (MANUAL SAVE) -----------------
    def extract_image_from_json(self):
        json_data = self.output_text.get("1.0", tk.END).strip()
        if not json_data:
            messagebox.showwarning("Warning", "No JSON data found in the output box!")
            return

        try:
            data = json.loads(json_data)
        except json.JSONDecodeError:
            messagebox.showerror("Error", "Output is not valid JSON. Cannot extract image.")
            return

        if isinstance(data, list) and len(data) > 0 and isinstance(data[0], dict):
            data = data[0]

        self._save_record_image_to_disk(data)

    def _save_image_data_to_disk(self, img_b64, img_name, img_type):
        try:
            if img_b64.startswith('data:image/'):
                img_b64 = img_b64.split(',', 1)[1]

            img_bytes = base64.b64decode(img_b64)
            img_type = (img_type or "png").lower()

            if not img_name.lower().endswith(f".{img_type}"):
                img_name = f"{img_name}.{img_type}"

            file_path = filedialog.asksaveasfilename(
                defaultextension=f".{img_type}",
                filetypes=[(f"{img_type.upper()} Files", f"*.{img_type}"), ("All Files", "*.*")],
                initialfile=img_name,
                title="Save Extracted Image"
            )

            if file_path:
                with open(file_path, "wb") as f:
                    f.write(img_bytes)
                messagebox.showinfo("Success", f"Image successfully saved to:\n{file_path}")
                self.set_status(f"Image saved to {file_path}", "success")

        except Exception as e:
            messagebox.showerror("Extraction Error", f"Failed to extract image:\n{str(e)}")
            self.set_status("Error extracting image.", "error")

    def _on_already_json_toggled(self):
        """Fixes the workflow gap that made 'Already JSON' feel like it
        silently did nothing: checking the box only changes what Process
        DOES the next time it runs — it never ran Process for you, so if
        you'd already pasted text, the output box stayed empty until you
        separately clicked "🧠 Paste & Process Text". If there's already
        text sitting in the input box when the checkbox is toggled
        (in either direction), re-run processing immediately so the
        output box — and therefore what Save actually saves — reflects
        the current checkbox state right away, instead of waiting for a
        click the user might not know is still required."""
        if self.input_text.get("1.0", tk.END).strip():
            self.process_data()

    def _parse_or_validate_json(self, raw_text):
        """Shared entry point for turning pasted input into a Python
        object, honoring the "Already JSON" toggle. Returns the parsed
        object on success. Raises ValueError with a user-facing message
        on failure (validation failure in "Already JSON" mode) — callers
        are expected to catch that and show it, rather than this method
        popping its own dialog, so it can be reused from contexts (like
        combine_text_and_image) that want to control their own error
        presentation/flow."""
        if getattr(self, "already_json_var", None) is not None and self.already_json_var.get():
            try:
                return json.loads(raw_text, object_pairs_hook=dict)
            except json.JSONDecodeError as e:
                raise ValueError(
                    f"\"Already JSON\" is checked, but this input isn't valid JSON:\n\n{e}\n\n"
                    "Either fix the JSON, or uncheck the box to run it through the normal "
                    "text cleanup/parser instead."
                )
        return self.advanced_parse(raw_text)

    # ----------------- PARSING -----------------
    def process_data(self):
        if not self.input_text.get("1.0", tk.END).strip():
            try:
                clipboard_data = self.root.clipboard_get()
                self.input_text.insert("1.0", clipboard_data)
            except tk.TclError:
                messagebox.showwarning("Warning", "Text box is empty and clipboard has no text!")
                return

        raw_text = self.input_text.get("1.0", tk.END).strip()
        if not raw_text:
            return

        already_json_mode = bool(getattr(self, "already_json_var", None) and self.already_json_var.get())
        try:
            parsed_data = self._parse_or_validate_json(raw_text)
        except ValueError as e:
            messagebox.showerror("Not Valid JSON", str(e))
            self.set_status("Invalid JSON — not modified.", "error")
            return

        json_string = json.dumps(parsed_data, indent=4, ensure_ascii=False)
        self._set_output_text(json_string)
        if already_json_mode:
            self.set_status("Valid JSON — used as-is (no cleaning/conversion applied).", "success")
        else:
            self.set_status("Parsed text successfully.", "success")

        check_data = parsed_data[0] if isinstance(parsed_data, list) and parsed_data else parsed_data
        if isinstance(check_data, dict) and "imageData" in check_data:
            self.show_image_preview(check_data["imageData"], check_data.get("imageName", "Processed Image"))
        elif isinstance(check_data, dict) and "imageCloudUrl" in check_data:
            self.show_cloud_image_preview(check_data, check_data.get("imageName", "Processed Image"))

    def advanced_parse(self, text):
        text = text.replace('\r\n', '\n').replace('\r', '\n').strip()

        first_brace = text.find('{')
        last_brace = text.rfind('}')
        if first_brace != -1 and last_brace != -1 and last_brace > first_brace:
            potential_json = text[first_brace:last_brace + 1]
            try:
                return json.loads(potential_json)
            except Exception:
                pass

        try:
            return json.loads(text)
        except Exception:
            pass

        try:
            f = io.StringIO(text)
            sniffer = csv.Sniffer()
            # BUGFIX: csv.Sniffer() will happily guess ':' or '=' as the
            # delimiter for plain "key: value" lines (e.g. "name: John Doe"),
            # which is NOT a CSV file — it's key-value text. That misfire
            # made ordinary "label: value" input get mangled into garbage
            # rows instead of falling through to the key-value parser below.
            # Restrict the sniffer to delimiters that actually mean "this is
            # tabular data": comma, semicolon, tab, pipe. Anything else is
            # rejected here so the input falls through to the kv/unstructured
            # parsers, which handle "key: value" text correctly.
            dialect = sniffer.sniff(f.read(1024), delimiters=",;\t|")
            f.seek(0)
            reader = csv.DictReader(f, dialect=dialect)
            rows = [row for row in reader if any((val or "").strip() for val in row.values())]
            # A real CSV also has a real header (more than one column, or a
            # single column but genuinely multiple data rows) — a single
            # ad-hoc "key: value" line sniffed as 1-column CSV is still not
            # actually tabular data, so don't accept that either.
            header_cols = reader.fieldnames or []
            looks_tabular = len(header_cols) > 1 or (len(header_cols) == 1 and len(rows) > 1)
            if rows and looks_tabular:
                return rows
        except Exception:
            pass

        kv_pattern = re.compile(r'([\w\s\.\-]+?)\s*(?::|=|->|\t)\s*([^,;\n]+)')
        kv_dict = {}
        unstructured_lines = []
        lines = [line.strip() for line in text.split('\n') if line.strip()]

        for line in lines:
            matches = kv_pattern.findall(line)
            if matches:
                for key, val in matches:
                    key = key.strip()
                    val = val.strip().rstrip(',;.')
                    if key and val:
                        kv_dict[key] = val
            else:
                if re.match(r'^[\-\*]\s+', line) or re.match(r'^\d+\.\s+', line):
                    unstructured_lines.append(re.sub(r'^[\-\*\d\.]+\s*', '', line).strip())
                else:
                    unstructured_lines.append(line)

        if kv_dict:
            if unstructured_lines:
                kv_dict["_unstructured_data"] = unstructured_lines
            return kv_dict

        if unstructured_lines:
            if len(unstructured_lines) == 1:
                sentences = [s.strip() for s in re.split(r'[.!?]+', unstructured_lines[0]) if s.strip()]
                return {"format": "unstructured_text", "content": unstructured_lines[0], "sentences": sentences}
            else:
                return {"format": "unstructured_list", "items": unstructured_lines}

        return {"error": "Could not parse data"}

    # ----------------- CLIPBOARD -----------------
    def copy_to_clipboard(self):
        json_data = self.output_text.get("1.0", tk.END).strip()
        if not json_data:
            messagebox.showwarning("Warning", "No JSON data to copy!")
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(json_data)
            self.set_status("JSON copied to clipboard!", "success")
        except tk.TclError as e:
            messagebox.showerror("Clipboard Error", f"Could not access the system clipboard:\n{e}")
            self.set_status("Clipboard copy failed.", "error")

    # ----------------- SAVE TO LOCAL FILE -----------------
    def save_to_file(self):
        json_data = self._get_output_json_or_warn()
        if json_data is None:
            return

        file_path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON Files", "*.json"), ("All Files", "*.*")],
            title="Save JSON File"
        )
        if file_path:
            try:
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write(json_data)
                messagebox.showinfo("Success", f"JSON saved to:\n{file_path}")
                self.set_status(f"Saved to {file_path}", "success")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to save file:\n{str(e)}")

    # ----------------- SAVE (NEW RECORD) TO MONGODB -----------------
    def save_to_mongodb_new(self):
        if not MONGO_AVAILABLE:
            messagebox.showerror("Missing dependency", "Install pymongo:\n   pip install pymongo")
            return
        if not CRYPTO_AVAILABLE:
            messagebox.showerror("Missing dependency", "Install cryptography:\n   pip install cryptography")
            return

        json_data = self._get_output_json_or_warn()
        if json_data is None:
            return

        password = simpledialog.askstring(
            "Encryption Password",
            f"Enter a password (min {MIN_PASSWORD_LEN} characters) to AES-256 encrypt this data.\n"
            "⚠️ REMEMBER IT — it is NOT stored anywhere.\n"
            "Tip: use the same password every time so the Browse tab can unlock all your records at once.",
            show='*'
        )
        if not password:
            return
        if len(password) < MIN_PASSWORD_LEN:
            messagebox.showwarning(
                "Password Too Short",
                f"Record password must be at least {MIN_PASSWORD_LEN} characters. Please try again."
            )
            return

        try:
            enc_blob = aes256_encrypt(json_data, password)
        except Exception as e:
            messagebox.showerror("Encryption error", str(e))
            return

        document = {
            "created_at": datetime.now(timezone.utc),
            "updated_at": datetime.now(timezone.utc),
            "encrypted_payload": enc_blob,
            "schema_version": 1,
            "note": "Salt & IV stored openly; key derived from user-memorized password.",
        }

        # BUGFIX: previously this wrote the DECRYPTED plaintext (including any
        # embedded image data) to data_backup.plain.json on every save — a
        # local, unencrypted copy of everything the vault exists to protect.
        # Only the encrypted backup is written now.
        self._write_local_backup(enc_blob)

        uri = self.mongo_conn.ensure_uri()
        if not uri:
            self.set_status("MongoDB connection not configured — data is safe in local encrypted backup only.", "warning")
            return

        # ZERO TRUST: don't trust the picker's tk.StringVar blindly at
        # save time — re-validate the collection name right before it's
        # used, the same way any other stored/derived value in this app
        # is re-checked rather than assumed still correct. Falls back to
        # the default collection (rather than silently refusing to save)
        # since an invalid custom name here would otherwise strand data
        # that already made it into the local encrypted backup.
        target_collection = getattr(self, "save_collection_var", None)
        target_collection = target_collection.get() if target_collection else MONGO_DEFAULT_COLLECTION_NAME
        ok, result = normalize_collection_name(target_collection)
        if not ok:
            target_collection = MONGO_DEFAULT_COLLECTION_NAME
        else:
            target_collection = result

        try:
            self.set_status(f"Connecting to MongoDB… (collection: {target_collection})")
            client = MongoClient(uri, serverSelectionTimeoutMS=10000)
            db = client[MONGO_DB_NAME]
            coll = db[target_collection]
            result = coll.insert_one(document)
            client.close()

            messagebox.showinfo(
                "Saved",
                f"✅ Saved to MongoDB (AES-256).\nCollection: {target_collection}\n"
                f"_id: {result.inserted_id}\n\nRemember your record password!"
            )
            self.set_status(f"Saved to '{target_collection}'. _id={result.inserted_id}", "success")

            # If the browse tab is already unlocked with this same password
            # AND browsing this same collection, refresh it so the new
            # record shows up immediately.
            if self.session_password == password and self.browse_collection_name == target_collection:
                self.refresh_records()

        except PyMongoError as e:
            messagebox.showerror("MongoDB Error", f"Could not save to MongoDB:\n{e}\n\nData is safe in the local encrypted backup.")
            self.set_status("MongoDB save failed — local encrypted backup retained.", "error")

    def _write_local_backup(self, enc_blob):
        """Append-only, ENCRYPTED-ONLY local backup. Never writes plaintext."""
        try:
            with open(LOCAL_ENCRYPTED_BACKUP, "a", encoding="utf-8") as f:
                f.write(json.dumps({"saved_at": datetime.now(timezone.utc).isoformat(),
                                     "encrypted_payload": enc_blob}, ensure_ascii=False) + "\n")
            try:
                # best-effort: keep the encrypted backup file itself locked down too
                os.chmod(LOCAL_ENCRYPTED_BACKUP, stat.S_IRUSR | stat.S_IWUSR)
            except (AttributeError, NotImplementedError, OSError):
                pass
        except Exception as e:
            print("[WARN] Local backup failed:", e)

    # ----------------- CLEAR -----------------
    def clear_fields(self):
        self.input_text.delete("1.0", tk.END)
        self._set_output_text("")
        self.set_status("Cleared.")

    # ----------------- APP-LEVEL PIN SETTINGS -----------------
    def open_pin_settings(self, initial_setup=False):
        """Set, change, or disable the app-launch PIN. Fully independent of
        the MongoDB master password and per-record passwords."""
        if pin_lock.is_enabled() and not initial_setup:
            action = messagebox.askyesnocancel(
                "App Lock",
                "A PIN is currently set for opening this app.\n\n"
                "Yes = change PIN.\nNo = disable PIN lock.\nCancel = do nothing."
            )
            if action is None:
                return
            if action is False:
                if messagebox.askyesno("Disable PIN Lock", "Remove the PIN requirement for opening this app?"):
                    pin_lock.disable_pin()
                    self.set_status("App PIN lock disabled.", "warning")
                return
            # else: fall through to set a new PIN (change flow)

        while True:
            pin = simpledialog.askstring(
                "Set App PIN",
                f"Choose a PIN ({pin_lock.MIN_PIN_LEN}-{pin_lock.MAX_PIN_LEN} digits/characters) "
                "required to open this app.\nThis is separate from your MongoDB master password "
                "and your per-record passwords.",
                show='*'
            )
            if pin is None:
                if initial_setup:
                    self.set_status("App PIN not set — you can add one anytime from ⚙ App Lock Settings.", "warning")
                return
            if not (pin_lock.MIN_PIN_LEN <= len(pin) <= pin_lock.MAX_PIN_LEN):
                messagebox.showwarning("Invalid PIN", f"PIN must be {pin_lock.MIN_PIN_LEN}-{pin_lock.MAX_PIN_LEN} characters.")
                continue
            confirm = simpledialog.askstring("Confirm PIN", "Re-enter the PIN:", show='*')
            if confirm != pin:
                messagebox.showerror("Mismatch", "PINs did not match. Please try again.")
                continue
            break

        pin_lock.set_pin(pin)
        self.set_status("App PIN lock enabled.", "success")
        if not initial_setup:
            messagebox.showinfo("PIN Set", "Your app PIN has been updated.")

    # ----------------- CLOUDINARY SETTINGS -----------------
    def open_cloudinary_settings(self):
        """Add, update, or remove the Cloudinary credentials used by the
        'Upload to Cloudinary' image storage option. These are encrypted
        with the SAME master password that already protects the MongoDB
        connection string — see secure_config.py's CLOUDINARY CREDENTIALS
        section. A MongoDB connection must be configured first, since
        that's what establishes the master password in the first place."""
        if not CLOUDINARY_AVAILABLE:
            messagebox.showwarning(
                "Missing Dependency",
                "Cloudinary image storage requires two extra packages:\n\n"
                "   pip install cloudinary requests"
            )
            return

        if not secure_config.config_exists():
            messagebox.showinfo(
                "Set Up MongoDB First",
                "Cloudinary credentials are encrypted with the same master "
                "password that protects your MongoDB connection string.\n\n"
                "Set up your MongoDB connection first (Save to MongoDB, or "
                "unlock Browse & Edit), then come back here to add Cloudinary."
            )
            return

        if secure_config.cloudinary_config_exists():
            action = messagebox.askyesnocancel(
                "Cloudinary Settings",
                "Cloudinary credentials are already saved on this machine.\n\n"
                "Yes = update them.\nNo = remove them.\nCancel = do nothing."
            )
            if action is None:
                return
            if action is False:
                if messagebox.askyesno("Remove Cloudinary Config",
                                        "Delete the saved Cloudinary credentials?\n"
                                        "(Images already uploaded to Cloudinary are NOT deleted.)"):
                    secure_config.delete_cloudinary_config()
                    self._cloudinary_ready = False
                    self.set_status("Cloudinary configuration removed.", "warning")
                return
            # else: fall through and re-enter credentials (update flow)

        cloud_name = simpledialog.askstring("Cloudinary", "Cloud name:")
        if not cloud_name:
            return
        api_key = simpledialog.askstring("Cloudinary", "API key:")
        if not api_key:
            return
        api_secret = simpledialog.askstring("Cloudinary", "API secret:", show='*')
        if not api_secret:
            return

        master_pw = simpledialog.askstring(
            "Master Password",
            "Enter your MongoDB master password.\n\n"
            "Cloudinary credentials are encrypted with this SAME password "
            "— there's no separate password to set or remember for this.",
            show='*'
        )
        if not master_pw:
            return

        cloud_name, api_key, api_secret = cloud_name.strip(), api_key.strip(), api_secret.strip()

        try:
            secure_config.save_cloudinary_config(cloud_name, api_key, api_secret, master_pw)
        except ValueError as e:
            messagebox.showerror("Incorrect Password", str(e))
            return
        except Exception as e:
            messagebox.showerror("Error", f"Could not save Cloudinary config:\n{e}")
            return

        cloud_storage.configure(cloud_name, api_key, api_secret)
        ok, msg = cloud_storage.test_connection()
        self._cloudinary_ready = True  # credentials are saved either way; only the diagnostic ping may fail

        if ok:
            self.set_status("Cloudinary credentials saved, encrypted, and verified.", "success")
            messagebox.showinfo(
                "Saved",
                "Cloudinary is configured and the credentials were verified.\n\n"
                "You can now choose 'Upload to Cloudinary' as an image storage option "
                "in the Convert and Browse & Edit tabs."
            )
        else:
            self.set_status("Cloudinary credentials saved, but the connection test failed.", "warning")
            messagebox.showwarning(
                "Saved — Connection Test Failed",
                f"Credentials were saved and encrypted, but a test connection to "
                f"Cloudinary failed:\n\n{msg}\n\n"
                "Double-check the cloud name / API key / API secret from "
                "'☁ Cloudinary Settings' if uploads don't work."
            )

    def _resolve_image_encryption_password(self):
        """Password used to AES-256 encrypt an image before it's uploaded
        to Cloudinary. In Browse & Edit the vault is already unlocked, so
        the current session password is reused automatically — one
        password for both the record and its image. In the Convert tab
        there's no record password yet (that's chosen later, at 'Save to
        MongoDB'), so this prompts for one directly."""
        if self.session_password:
            return self.session_password
        pw = simpledialog.askstring(
            "Image Encryption Password",
            f"Choose a password (min {MIN_PASSWORD_LEN} characters) to AES-256 "
            "encrypt this image before it uploads to Cloudinary.\n\n"
            "Tip: use the SAME password you'll enter for 'Save to MongoDB' — "
            "then one password unlocks both the record and its image.",
            show='*'
        )
        if pw is None:
            return None
        if len(pw) < MIN_PASSWORD_LEN:
            messagebox.showwarning("Password Too Short", f"Password must be at least {MIN_PASSWORD_LEN} characters.")
            return None
        return pw

    def _ensure_cloudinary_ready(self):
        """Lazily decrypts+configures Cloudinary credentials for this
        session (prompting for the master password at most once), then
        caches success in self._cloudinary_ready. Returns True/False."""
        if self._cloudinary_ready:
            return True
        if not CLOUDINARY_AVAILABLE:
            messagebox.showwarning(
                "Missing Dependency",
                "Cloudinary image storage requires two extra packages:\n\n"
                "   pip install cloudinary requests"
            )
            return False
        if not secure_config.cloudinary_config_exists():
            messagebox.showinfo(
                "Cloudinary Not Configured",
                "Set up Cloudinary first via '☁ Cloudinary Settings' in the top bar."
            )
            return False

        for attempt in range(3):
            pw = simpledialog.askstring(
                "Cloudinary",
                "Enter your master password to unlock the saved Cloudinary credentials:",
                show='*'
            )
            if pw is None:
                return False
            ok, result = secure_config.load_cloudinary_config(pw)
            if ok:
                cloud_storage.configure(result["cloud_name"], result["api_key"], result["api_secret"])
                self._cloudinary_ready = True
                return True
            remaining = 2 - attempt
            if remaining > 0:
                messagebox.showerror("Incorrect Password", f"{result}\n\n{remaining} attempt(s) remaining.")
            else:
                messagebox.showerror("Incorrect Password", result)
        return False

    # ----------------- IMAGE STORAGE OPTIONS (shared UI) -----------------
    def _build_image_storage_options(self, parent):
        """Compact 'where should this image live' picker, used in both the
        Convert tab and the Browse & Edit tab against the SAME tk
        Variables, so the choice made in one tab is reflected in the
        other. Deliberately a single row + one help line — NOT a big
        multi-paragraph panel — so it can't crowd out the text/image
        areas the way earlier layout bugs in this app already did."""
        box = ttk.Frame(parent)

        row = ttk.Frame(box)
        row.pack(fill=tk.X)
        ttk.Label(row, text="Image storage:", style="Muted.TLabel").pack(side=tk.LEFT, padx=(0, 6))
        ttk.Radiobutton(row, text="Embed (Base64)", value="embed",
                         variable=self.image_storage_mode,
                         command=self._on_image_storage_mode_changed).pack(side=tk.LEFT)
        ttk.Radiobutton(row, text="☁ Cloudinary (URL only)", value="cloudinary",
                         variable=self.image_storage_mode,
                         command=self._on_image_storage_mode_changed).pack(side=tk.LEFT, padx=(10, 10))
        chk = ttk.Checkbutton(row, text="🔒 Encrypt before upload",
                               variable=self.image_encrypt_var,
                               command=self._on_image_storage_mode_changed)
        chk.pack(side=tk.LEFT)
        self._image_storage_checkboxes.append(chk)

        help_lbl = ttk.Label(box, text="", style="Muted.TLabel", wraplength=640, justify=tk.LEFT)
        help_lbl.pack(fill=tk.X, anchor=tk.W, pady=(2, 0))
        self._image_storage_help_labels.append(help_lbl)

        self._on_image_storage_mode_changed()
        return box

    def _build_collection_picker(self, parent, tk_var, *, on_change=None, label="Collection:"):
        """Builds a 'which collection' picker: a dropdown of the curated
        categories plus a 'Custom…' option that reveals a free-text entry
        for anything not on the list. tk_var is a tk.StringVar that ends
        up holding the actual (safe, normalized) Mongo collection name —
        NOT the display label — so callers never need to translate.

        Selecting a name that doesn't exist yet isn't a separate "create"
        step: MongoDB creates a collection on its first insert, so this
        picker only needs to produce a valid name: saving a record after
        picking/typing a new one is what actually brings it into being.
        """
        box = ttk.Frame(parent)

        row = ttk.Frame(box)
        row.pack(fill=tk.X)
        ttk.Label(row, text=label, style="Muted.TLabel").pack(side=tk.LEFT, padx=(0, 6))

        display_var = tk.StringVar(value=COLLECTION_NAME_TO_LABEL.get(
            tk_var.get(), tk_var.get() or "General / Uncategorized"))
        combo_values = [label for label, _ in COLLECTION_CATEGORIES] + [CUSTOM_COLLECTION_LABEL]
        combo = ttk.Combobox(row, textvariable=display_var, values=combo_values,
                              state="readonly", width=34)
        combo.pack(side=tk.LEFT)

        custom_row = ttk.Frame(box)
        custom_var = tk.StringVar()
        custom_entry = ttk.Entry(custom_row, textvariable=custom_var, width=36)
        custom_hint = ttk.Label(custom_row, text="", style="Muted.TLabel")

        def _sync_from_selection(event=None):
            label_choice = display_var.get()
            if label_choice == CUSTOM_COLLECTION_LABEL:
                custom_row.pack(fill=tk.X, pady=(4, 0))
                custom_entry.pack(side=tk.LEFT)
                custom_hint.pack(side=tk.LEFT, padx=(8, 0))
                _sync_custom_name()
            else:
                custom_row.pack_forget()
                tk_var.set(COLLECTION_LABEL_TO_NAME.get(label_choice, MONGO_DEFAULT_COLLECTION_NAME))
                if on_change:
                    on_change()

        def _sync_custom_name(event=None):
            ok, result = normalize_collection_name(custom_var.get())
            if ok:
                custom_hint.config(text=f"→ {result}", foreground=Theme.TEXT_SECONDARY)
                tk_var.set(result)
                if on_change:
                    on_change()
            else:
                custom_hint.config(text=result, foreground=Theme.DANGER)
                # Deliberately do NOT update tk_var with an invalid name —
                # callers should treat an unchanged/stale tk_var + a
                # visible error hint as "not ready to save yet," rather
                # than silently falling back to some default collection.

        combo.bind("<<ComboboxSelected>>", _sync_from_selection)
        custom_entry.bind("<KeyRelease>", _sync_custom_name)

        _sync_from_selection()
        return box

    def _image_storage_help_text(self):
        if self.image_storage_mode.get() == "cloudinary":
            if self.image_encrypt_var.get():
                return ("Image is AES-256 encrypted on this machine BEFORE it leaves for "
                         "Cloudinary — Cloudinary only ever stores unreadable ciphertext, "
                         "never the plaintext image. Only the URL is stored in the record; "
                         "you'll need the same password again to view the image.")
            return ("Image uploads to Cloudinary as-is (not encrypted); only the URL is "
                     "stored in the record. Anyone with that URL can view the image.")
        return "Image is Base64-embedded directly inside the record (default, fully local, no network)."

    def _on_image_storage_mode_changed(self):
        is_cloud = self.image_storage_mode.get() == "cloudinary"
        text = self._image_storage_help_text()
        for chk in self._image_storage_checkboxes:
            try:
                chk.configure(state="normal" if is_cloud else "disabled")
            except tk.TclError:
                pass
        for lbl in self._image_storage_help_labels:
            try:
                lbl.config(text=text)
            except tk.TclError:
                pass

    def _upload_image_to_cloudinary(self, img_bytes, target_dict, on_done):
        """Uploads img_bytes to Cloudinary — encrypting first (reusing the
        app's own AES-256-CBC/PBKDF2 helpers) if 'Encrypt before upload'
        is checked — then writes the resulting fields into target_dict
        (mutated in place) and calls on_done(). Runs the network call in
        a background thread; on_done() always fires back on the Tk main
        thread via root.after, so callers can safely touch widgets in it."""
        if not self._ensure_cloudinary_ready():
            return

        encrypt = self.image_encrypt_var.get()
        password = None
        if encrypt:
            password = self._resolve_image_encryption_password()
            if not password:
                self.set_status("Cloudinary upload cancelled — no image password provided.", "warning")
                return

        self.set_status("Uploading image to Cloudinary…")

        def worker():
            try:
                if encrypt:
                    b64_str = base64.b64encode(img_bytes).decode('ascii')
                    blob = aes256_encrypt(b64_str, password)
                    payload = json.dumps(blob).encode('utf-8')
                    result = cloud_storage.upload_bytes(payload, resource_type="raw")
                else:
                    result = cloud_storage.upload_bytes(img_bytes, resource_type="image")
            except Exception as e:
                err_msg = str(e)  # captured now — 'e' is unbound once this except block ends

                def on_error():
                    messagebox.showerror("Cloudinary Error", f"Image upload failed:\n{err_msg}")
                    self.set_status("Cloudinary upload failed.", "error")
                self.root.after(0, on_error)
                return

            def finish():
                # ZERO TRUST: Cloudinary's response is an external API
                # result, not something to trust blindly into the record.
                # A malformed/partial response (unexpected shape, missing
                # or empty fields) is caught here rather than being written
                # straight into target_dict, which would silently produce
                # a broken record that only fails later, at view time, with
                # a much more confusing error.
                required = ("url", "public_id", "resource_type")
                missing = [k for k in required if not result.get(k)]
                if missing:
                    self.set_status(
                        f"Cloudinary upload response was missing expected field(s): {', '.join(missing)}. "
                        "Record was NOT updated.", "error")
                    messagebox.showerror(
                        "Cloudinary Response Invalid",
                        "The upload appeared to succeed, but Cloudinary's response was missing "
                        f"expected field(s): {', '.join(missing)}.\n\n"
                        "The image may have uploaded but the record was not updated, to avoid "
                        "saving a broken reference. Check your Cloudinary dashboard, and retry."
                    )
                    return
                if not isinstance(result.get("url"), str) or not result["url"].startswith("https://"):
                    self.set_status("Cloudinary upload response had an unexpected URL format. Record was NOT updated.", "error")
                    messagebox.showerror(
                        "Cloudinary Response Invalid",
                        "The upload response's URL did not look like a valid secure URL.\n\n"
                        "The record was not updated, to avoid saving a broken reference."
                    )
                    return

                target_dict["imageStorage"] = "cloudinary"
                target_dict["imageCloudUrl"] = result["url"]
                target_dict["imageCloudPublicId"] = result["public_id"]
                target_dict["imageCloudResourceType"] = result["resource_type"]
                target_dict["imageEncrypted"] = bool(encrypt)
                target_dict.pop("imageData", None)  # embed/cloudinary are mutually exclusive
                self.set_status("Image uploaded to Cloudinary.", "success")
                on_done()

            self.root.after(0, finish)

        threading.Thread(target=worker, daemon=True).start()

    def _fetch_display_bytes(self, parsed, password, callback):
        """Resolves the actual image bytes for `parsed` — embedded OR
        Cloudinary-backed, encrypted OR not — and calls
        callback(ok: bool, bytes_or_message) back on the Tk main thread.
        Any network I/O (and decryption of a downloaded blob) happens in
        a background thread so this never blocks the UI."""
        if not isinstance(parsed, dict):
            callback(False, "Not a JSON object.")
            return

        if "imageData" in parsed:
            try:
                data = parsed["imageData"]
                if data.startswith('data:image/'):
                    data = data.split(',', 1)[1]
                data = ''.join(data.split())
                callback(True, base64.b64decode(data))
            except Exception as e:
                callback(False, f"Could not decode embedded image: {e}")
            return

        if "imageCloudUrl" not in parsed:
            callback(False, "No image in this record.")
            return

        url = parsed["imageCloudUrl"]
        encrypted = bool(parsed.get("imageEncrypted"))
        cache_key = (url, encrypted, password if encrypted else None)
        cached = self._cloud_image_bytes_cache.get(cache_key)
        if cached is not None:
            callback(True, cached)
            return

        if encrypted and not password:
            callback(False, "This image is encrypted — a password is needed to view it.")
            return

        def worker():
            try:
                raw = cloud_storage.download_bytes(url)
            except Exception as e:
                err_msg = str(e)
                self.root.after(0, lambda: callback(False, f"Could not download image from Cloudinary: {err_msg}"))
                return

            if not encrypted:
                self._cloud_image_bytes_cache[cache_key] = raw
                self.root.after(0, lambda: callback(True, raw))
                return

            try:
                blob = json.loads(raw.decode("utf-8"))
                b64_str = aes256_decrypt(blob, password)
                img_bytes = base64.b64decode(b64_str)
            except Exception as e:
                err_msg = str(e)
                self.root.after(0, lambda: callback(False, f"Could not decrypt image (wrong password?): {err_msg}"))
                return

            self._cloud_image_bytes_cache[cache_key] = img_bytes
            self.root.after(0, lambda: callback(True, img_bytes))

        threading.Thread(target=worker, daemon=True).start()

    @staticmethod
    def _has_image_field(parsed):
        return isinstance(parsed, dict) and ("imageData" in parsed or "imageCloudUrl" in parsed)

    def _render_image_into(self, parent, parsed, password=None, max_w=460, max_h=270):
        """Renders whatever image is in `parsed` into `parent`, regardless
        of storage mode. Embedded images render immediately (no network);
        Cloudinary-backed images show a loading placeholder and swap in
        the real thumbnail once the backgrounded download/decrypt
        finishes. A per-widget token guards against a slow/late response
        clobbering `parent` after the user has already moved on (e.g.
        selected a different record) — the check lives on `parent`
        itself so simultaneous panels (main preview + a fullscreen
        viewer) never invalidate each other."""
        for child in parent.winfo_children():
            child.destroy()

        if not self._has_image_field(parsed):
            self._embed_image_preview(parent, None, max_w=max_w, max_h=max_h)
            return

        if "imageData" in parsed:
            self._embed_image_preview(parent, parsed["imageData"], max_w=max_w, max_h=max_h)
            return

        if not PIL_AVAILABLE:
            ttk.Label(parent, text="(Install Pillow to preview images)",
                      style="Muted.TLabel").pack(expand=True)
            return

        ttk.Label(parent, text="☁ Loading image from Cloudinary…", style="Muted.TLabel").pack(expand=True, pady=8)

        token = object()
        parent._img_load_token = token

        def on_result(ok, payload):
            if getattr(parent, "_img_load_token", None) is not token:
                return  # a newer render call for this widget has since started
            if not parent.winfo_exists():
                return
            for child in parent.winfo_children():
                child.destroy()
            if not ok:
                ttk.Label(parent, text=f"(Could not load image: {payload})",
                          style="Muted.TLabel", wraplength=max(max_w, 200)).pack(expand=True, pady=8)
                return
            b64_str = base64.b64encode(payload).decode("ascii")
            self._embed_image_preview(parent, b64_str, max_w=max_w, max_h=max_h)

        if not self._ensure_cloudinary_ready():
            on_result(False, "Cloudinary is not configured / unlocked.")
            return

        self._fetch_display_bytes(parsed, password, on_result)

    def show_cloud_image_preview(self, parsed, title=None):
        """Popup preview for a Cloudinary-backed image, used from the
        Convert tab (which has no persistent preview panel like the
        Browse & Edit tab does)."""
        if not PIL_AVAILABLE:
            messagebox.showwarning("Missing Dependency", "To preview images, please install Pillow:\n   pip install Pillow")
            return

        password = None
        if parsed.get("imageEncrypted"):
            password = simpledialog.askstring(
                "Image Password", "Enter the password used to encrypt this image:", show='*'
            )
            if not password:
                return

        top = tk.Toplevel(self.root)
        top.title(f"Preview: {title or parsed.get('imageName', 'Cloudinary Image')}")
        top.configure(bg=Theme.BG_VOID)
        top.geometry("820x820")
        inner = ttk.Frame(top)
        inner.pack(fill=tk.BOTH, expand=True)

        self._render_image_into(inner, parsed, password=password, max_w=780, max_h=780)
        self.set_status(f"Displaying image preview: {title or parsed.get('imageName', 'Cloudinary Image')}")

    def _save_record_image_to_disk(self, parsed):
        """Unified 'save this record's image to a file' path — dispatches
        to the existing local/embedded flow, or downloads (and decrypts,
        if needed) from Cloudinary."""
        if not isinstance(parsed, dict):
            messagebox.showwarning("Warning", "No valid JSON record.")
            return

        if "imageData" in parsed:
            self._save_image_data_to_disk(parsed.get("imageData"), parsed.get("imageName", "extracted_image"),
                                           parsed.get("imageType", "png"))
            return

        if "imageCloudUrl" not in parsed:
            messagebox.showwarning("Warning", "No image field found in this record.")
            return

        if not self._ensure_cloudinary_ready():
            return

        password = None
        if parsed.get("imageEncrypted"):
            password = simpledialog.askstring(
                "Image Password", "Enter the password used to encrypt this image:", show='*'
            )
            if not password:
                return

        img_name = parsed.get("imageName", "extracted_image")
        img_type = (parsed.get("imageType") or "png").lower()
        if not img_name.lower().endswith(f".{img_type}"):
            img_name = f"{img_name}.{img_type}"

        file_path = filedialog.asksaveasfilename(
            defaultextension=f".{img_type}",
            filetypes=[(f"{img_type.upper()} Files", f"*.{img_type}"), ("All Files", "*.*")],
            initialfile=img_name,
            title="Save Image From Cloudinary"
        )
        if not file_path:
            return

        self.set_status("Downloading image from Cloudinary…")

        def on_result(ok, payload):
            if not ok:
                messagebox.showerror("Download Error", f"Failed to download/decrypt image:\n{payload}")
                self.set_status("Error downloading image.", "error")
                return
            try:
                with open(file_path, "wb") as f:
                    f.write(payload)
                messagebox.showinfo("Success", f"Image successfully saved to:\n{file_path}")
                self.set_status(f"Image saved to {file_path}", "success")
            except Exception as e:
                messagebox.showerror("Save Error", f"Could not write file:\n{e}")
                self.set_status("Error saving image.", "error")

        self._fetch_display_bytes(parsed, password, on_result)

    # ----------------- IDLE AUTO-LOCK -----------------
    # Extra security layer: if the vault (Browse & Edit tab) has been
    # unlocked and the app sits idle, automatically lock it again so a
    # session left open on an unattended machine doesn't stay decrypted
    # indefinitely. Any mouse/keyboard activity resets the timer.
    IDLE_LOCK_SECONDS = _ENV["IDLE_LOCK_SECONDS"]  # default 300 (5 minutes); set DV_IDLE_LOCK_SECONDS in .env

    def _idle_label(self):
        secs = self.IDLE_LOCK_SECONDS
        return f"{secs // 60} minute(s)" if secs % 60 == 0 else f"{secs} seconds"

    def _arm_idle_watch(self):
        self._last_activity = datetime.now(timezone.utc)
        self._analysis_last_activity = datetime.now(timezone.utc)
        self.root.bind_all("<Motion>", self._note_activity, add="+")
        self.root.bind_all("<Key>", self._note_activity, add="+")
        # safe_after re-arms itself after every call (success or failure),
        # so _idle_check_loop below must NOT also call root.after itself —
        # see CRASH RESILIENCE section for why a self-healing recurring
        # loop matters here (idle-lock is a security feature; it must not
        # be able to silently stop running for the rest of the session).
        safe_after(self.root, 5000, self._idle_check_loop, context="idle-lock watchdog")

    def _note_activity(self, event=None):
        # One activity fact ("the user is at the machine"), used to reset
        # BOTH idle timers — Browse & Edit's session_password and
        # Analysis's analysis_unlocked track separate unlock state, but
        # "is anyone here" isn't tab-specific, so a single global
        # mouse/key binding updates both rather than needing two.
        now = datetime.now(timezone.utc)
        self._last_activity = now
        self._analysis_last_activity = now

    def _lock_analysis_with_confirmation(self):
        if not self.analysis_unlocked:
            self.set_status("Analysis has nothing unlocked to lock.", "warning")
            return
        n = len(self.analysis_unlocked)
        if not messagebox.askyesno(
            "Lock Analysis",
            f"This will clear {n} unlocked collection{'s' if n != 1 else ''} from memory — "
            "you'll need to re-enter each password to unlock them again. Continue?"
        ):
            return
        self.lock_analysis()
        self.set_status("Analysis locked — all unlocked collections cleared from memory.", "success")

    def lock_analysis(self):
        """Wipes all Analysis-tab session state: every unlocked
        collection's password AND its decrypted records, plus the
        Mongo connection and any rendered results (since those are
        derived directly from decrypted content). Mirrors lock_vault's
        discipline exactly — decrypted content and passwords must not
        survive a lock, and Analysis can hold MULTIPLE collections'
        worth of both at once, so this has strictly more to clear than
        lock_vault does, not less."""
        self.analysis_unlocked = {}
        try:
            if self.analysis_mongo_client:
                self.analysis_mongo_client.close()
        except Exception:
            pass
        self.analysis_mongo_client = None

        for name, row in getattr(self, "_analysis_collection_rows", {}).items():
            row["include_var"].set(False)
            row["pw_var"].set("")
            row["pw_entry"].config(state="disabled")
            row["status_lbl"].config(text="not unlocked", foreground=Theme.TEXT_SECONDARY)

        # The unlock-all password field holds the same class of secret
        # as each row's own pw_var above — clear it too, not just the
        # per-row fields.
        if hasattr(self, "_analysis_unlock_all_pw_var"):
            self._analysis_unlock_all_pw_var.set("")

        if hasattr(self, "analysis_results_frame"):
            self._clear_analysis_results()

        # Search results are decrypted content too — clear the query and
        # whatever's currently rendered, same reasoning as the results
        # frame above.
        if hasattr(self, "_analysis_search_var"):
            self._analysis_search_var.set("")
        if hasattr(self, "_analysis_search_results_frame"):
            for widget in self._analysis_search_results_frame.winfo_children():
                widget.destroy()

        # The cached args behind "⛶ Full Screen" hold the same decrypted
        # results the rest of this method just wiped — clearing the
        # reference is what actually lets Python's own garbage collector
        # reclaim that memory rather than leaving a full copy resident
        # under a different attribute name after a "lock."
        self._last_analysis_args = None

        # If an analysis fullscreen window is open, it's showing decrypted
        # content rendered from a session that no longer exists post-lock
        # — close it rather than leave a stale, now-orphaned view of
        # data that's supposed to be gone.
        for win in list(getattr(self, "_analysis_fullscreen_windows", [])):
            try:
                if win.winfo_exists():
                    win.destroy()
            except Exception:
                pass
        self._analysis_fullscreen_windows = []

    def _idle_check_loop(self):
        if self.session_password is not None:
            idle_for = (datetime.now(timezone.utc) - self._last_activity).total_seconds()
            if idle_for >= self.IDLE_LOCK_SECONDS:
                self.lock_vault()
                self.set_status(f"Vault auto-locked after {self._idle_label()} of inactivity.", "warning")
        # Analysis can hold decrypted records + passwords for several
        # collections at once — it needs the SAME idle-lock coverage
        # session_password gets above, tracked independently since it's
        # a separate pool of unlocked collections with its own timer
        # rather than piggybacking on session_password's activity window
        # (Analysis and Browse & Edit are used independently; locking
        # one on the other's idle timer would be surprising).
        if self.analysis_unlocked:
            idle_for = (datetime.now(timezone.utc) - self._analysis_last_activity).total_seconds()
            if idle_for >= self.IDLE_LOCK_SECONDS:
                self.lock_analysis()
                self.set_status(f"Analysis auto-locked after {self._idle_label()} of inactivity.", "warning")
        # Rescheduling happens in safe_after's wrapper, not here.

    # ===================================================================
    # TAB 2: BROWSE & EDIT
    # ===================================================================
    def _build_browse_tab(self, parent):
        # --- Lock screen (shown until unlocked) ---
        self.lock_frame = ttk.Frame(parent)
        self.lock_frame.pack(fill=tk.BOTH, expand=True)

        lock_inner = ttk.Frame(self.lock_frame)
        lock_inner.place(relx=0.5, rely=0.42, anchor="center")

        ttk.Label(lock_inner, text="🔒", font=("Segoe UI", 36)).pack(pady=(0, 8))
        ttk.Label(lock_inner, text="Unlock the Vault", style="Header.TLabel").pack()
        ttk.Label(lock_inner, text="Enter your record password to browse & edit MongoDB data.",
                  style="Muted.TLabel").pack(pady=(4, 14))

        # Which collection to browse. Backed by self.browse_collection_var
        # (a tk.StringVar, required by _build_collection_picker) which is
        # kept in sync with self.browse_collection_name (the plain string
        # every non-UI method reads) via the on_change callback below.
        self.browse_collection_var = tk.StringVar(value=self.browse_collection_name)
        self._build_collection_picker(
            lock_inner, self.browse_collection_var,
            label="Browse collection:",
            on_change=lambda: setattr(self, "browse_collection_name", self.browse_collection_var.get()),
        ).pack(pady=(0, 10))

        self.unlock_pw_var = tk.StringVar()
        pw_entry = ttk.Entry(lock_inner, textvariable=self.unlock_pw_var, show="•", width=32, justify="center")
        pw_entry.pack(pady=(0, 10))
        pw_entry.bind("<Return>", lambda e: self.unlock_vault())

        ttk.Button(lock_inner, text="🔓 Unlock", style="Ember.TButton",
                   command=self.unlock_vault).pack()

        self.lock_hint = ttk.Label(lock_inner, text="", style="Muted.TLabel")
        self.lock_hint.pack(pady=(10, 0))

        forget_btn = ttk.Button(lock_inner, text="Forget saved MongoDB connection…",
                                 command=self._forget_connection_flow)
        forget_btn.pack(pady=(14, 0))

        # --- Unlocked workspace (built lazily, shown after unlock) ---
        self.browse_workspace = ttk.Frame(parent)
        # not packed yet — packed in unlock_vault()

        self._build_browse_workspace(self.browse_workspace)

    def _build_browse_workspace(self, parent):
        # Top bar: refresh / search / lock again
        top = ttk.Frame(parent)
        top.pack(fill=tk.X, pady=(0, 8))

        ttk.Button(top, text="🔄 Refresh", command=self.refresh_records).pack(side=tk.LEFT)
        ttk.Button(top, text="🔒 Lock", command=self.lock_vault).pack(side=tk.LEFT, padx=6)

        # Shows which collection is active for this unlocked session, so
        # it's never ambiguous which category of data is on screen.
        # Switching collections requires locking first (the picker only
        # lives on the lock screen) — deliberately, since re-pointing an
        # already-unlocked session at a different collection mid-session
        # would let a stale selected_doc_id / decrypted-content cache
        # entry from one collection bleed into another.
        self.active_collection_lbl = ttk.Label(top, text="", style="Muted.TLabel")
        self.active_collection_lbl.pack(side=tk.LEFT, padx=(14, 0))

        self.record_count_lbl = ttk.Label(top, text="", style="Muted.TLabel")
        self.record_count_lbl.pack(side=tk.RIGHT)

        # --- Advanced search bar ---
        search_bar = ttk.LabelFrame(parent, text="🔎 Advanced Search — searches decrypted content of every record")
        search_bar.pack(fill=tk.X, pady=(0, 8))

        row1 = ttk.Frame(search_bar)
        row1.pack(fill=tk.X, pady=(0, 6))

        ttk.Label(row1, text="Query:", style="Muted.TLabel").pack(side=tk.LEFT, padx=(0, 6))
        self.search_var = tk.StringVar()
        search_entry = ttk.Entry(row1, textvariable=self.search_var, width=40)
        search_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        search_entry.bind("<KeyRelease>", lambda e: self._on_search_changed())
        self._search_entry = search_entry

        ttk.Button(row1, text="✕", width=3, command=self._clear_search).pack(side=tk.LEFT, padx=(6, 0))

        row2 = ttk.Frame(search_bar)
        row2.pack(fill=tk.X)

        ttk.Label(row2, text="Scope:", style="Muted.TLabel").pack(side=tk.LEFT, padx=(0, 6))
        self.search_scope_var = tk.StringVar(value="all")
        for label, val in (("All fields", "all"), ("Keys only", "keys"), ("Values only", "values")):
            ttk.Radiobutton(row2, text=label, value=val, variable=self.search_scope_var,
                             command=self._on_search_changed).pack(side=tk.LEFT, padx=(0, 10))

        self.search_case_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(row2, text="Case sensitive", variable=self.search_case_var,
                         command=self._on_search_changed).pack(side=tk.LEFT, padx=(10, 10))

        self.search_regex_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(row2, text="Regex", variable=self.search_regex_var,
                         command=self._on_search_changed).pack(side=tk.LEFT)

        self.search_status_lbl = ttk.Label(row2, text="", style="Muted.TLabel")
        self.search_status_lbl.pack(side=tk.RIGHT)

        hint = ttk.Label(
            search_bar,
            text='Tip: use  key:value  to match a specific field (e.g. imageType:png). '
                 'Plain text searches everything. Vault must stay unlocked to search — matching decrypts '
                 'each record with your session password.',
            style="Muted.TLabel", wraplength=900, justify="left"
        )
        hint.pack(fill=tk.X, pady=(6, 0))

        # Body: paned - left = tree list, right = editor
        #
        # LAYOUT FIX (15.6" laptop cutoff bug): this used to be a plain
        # weight=1 / weight=2 PanedWindow with 790px of default treeview
        # column widths (130+130+180+70+280). On a ~1300px-wide window
        # that let the list pane balloon well past its "1/3" share,
        # squeezing the editor pane below the ~536px its widest button
        # row needs — which is exactly what clipped the 🔍+ zoom button
        # and the 🗑 Delete Record button off the right edge.
        #
        # Fixed with two layers, since `weight=` alone turned out not to
        # reliably control the INITIAL split once real content (long
        # column headers, wide text) was already in the tree:
        #   1. Shrunk the default column widths (790px -> 525px total).
        #   2. Set an explicit 30/70 sash position after layout, with a
        #      260px floor on the list pane so it stays usable even if a
        #      future column is added.
        body = ttk.PanedWindow(parent, orient=tk.HORIZONTAL)
        body.pack(fill=tk.BOTH, expand=True)

        # --- Left: record list ---
        list_frame = ttk.LabelFrame(body, text="Records")
        body.add(list_frame, weight=1)

        columns = ("created", "updated", "note", "size", "match")
        self.tree = ttk.Treeview(list_frame, columns=columns, show="headings", selectmode="browse")
        self.tree.heading("created", text="Created")
        self.tree.heading("updated", text="Updated")
        self.tree.heading("note", text="Note")
        self.tree.heading("size", text="Size")
        self.tree.heading("match", text="Match preview")
        # Trimmed from 130/130/180/70/280 (790px total) to fit a 30%-width
        # list pane on a 15.6" laptop without pushing into the editor pane.
        self.tree.column("created", width=95, minwidth=85, anchor="w", stretch=False)
        self.tree.column("updated", width=95, minwidth=85, anchor="w", stretch=False)
        self.tree.column("note", width=120, minwidth=80, anchor="w", stretch=True)
        self.tree.column("size", width=55, minwidth=50, anchor="e", stretch=False)
        self.tree.column("match", width=160, minwidth=100, anchor="w", stretch=True)

        vsb = ttk.Scrollbar(list_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)

        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)

        # --- Right: editor ---
        editor_frame = ttk.LabelFrame(body, text="Record Editor")
        body.add(editor_frame, weight=2)

        # Explicit 30/70 sash split, set directly rather than relying on
        # the weight hint above (which only governs how EXTRA space is
        # redistributed on resize, not the starting position). Deferred
        # to after idle so the PanedWindow has real pixel dimensions to
        # compute 30% of; re-applied on the container's first resize in
        # case the window wasn't fully laid out yet on the first pass.
        MIN_LIST_PANE_W = 260
        # Widest editor row after the split above (3 buttons + padding,
        # or text-zoom + image-zoom together) is ~536px — floor the
        # editor pane there too so an unusually narrow window shrinks
        # the list pane first, not the row that's already been trimmed.
        MIN_EDITOR_PANE_W = 536

        def _apply_initial_sash(event=None):
            body.update_idletasks()
            total_w = body.winfo_width()
            if total_w <= 1:
                return  # not laid out yet — the resize handler below will retry
            target = max(MIN_LIST_PANE_W, int(total_w * 0.30))
            # Respect the editor pane's floor too, but never push the sash
            # negative on a genuinely tiny window — MIN_LIST_PANE_W still wins.
            target = min(target, max(MIN_LIST_PANE_W, total_w - MIN_EDITOR_PANE_W))
            try:
                body.sashpos(0, target)
            except tk.TclError:
                pass  # sash not ready yet on some platforms' first pass

        self.root.after(0, _apply_initial_sash)
        body.bind("<Configure>", lambda e: self.root.after_idle(_apply_initial_sash), add="+")
        # Only the very first <Configure> needs to force the split; after
        # that the user is free to drag the sash whichever way they like,
        # so we drop the handler after its first real firing.
        def _drop_after_first(event=None, _state={"done": False}):
            if _state["done"]:
                return
            _state["done"] = True
            _apply_initial_sash()
            body.unbind("<Configure>")
        body.bind("<Configure>", _drop_after_first, add="+")

        meta_row = ttk.Frame(editor_frame)
        meta_row.pack(fill=tk.X, pady=(0, 6))
        self.editor_meta_lbl = ttk.Label(meta_row, text="Select a record on the left to view/edit it.",
                                          style="Muted.TLabel")
        self.editor_meta_lbl.pack(side=tk.LEFT)

        # Image storage picker — applies to '🖼 Add / Replace Image' below.
        # Packed at TOP with no expand, same as meta_row, so it stays a
        # fixed compact strip and can never grow into the text box the
        # way the image preview panel once did (see notes below).
        self._build_image_storage_options(editor_frame).pack(fill=tk.X, pady=(0, 8))

        # Action buttons — pinned to the bottom edge so they always keep
        # their own reserved space and can never be pushed off-screen.
        #
        # Split into two shorter rows (rather than one 5-button row) so
        # the widest row only needs ~536px instead of ~790px+ — well
        # under what the editor pane has to spare even at a 70% split
        # on a 15.6" laptop. Row 1 = the two most-used actions; row 2 =
        # the rest, with Delete kept visually separated on its own line
        # rather than crammed to the far right of a long row where it
        # was the first thing to get clipped.
        btn_row1 = ttk.Frame(editor_frame)
        btn_row1.pack(fill=tk.X, side=tk.BOTTOM, pady=(4, 0))
        btn_row2 = ttk.Frame(editor_frame)
        btn_row2.pack(fill=tk.X, side=tk.BOTTOM, pady=(10, 0))

        ttk.Button(btn_row2, text="💾 Update in Place", style="Ember.TButton",
                   command=self.update_selected_record).pack(side=tk.LEFT)
        ttk.Button(btn_row2, text="🖼 Add / Replace Image",
                   command=self.add_image_to_editor).pack(side=tk.LEFT, padx=6)
        ttk.Button(btn_row2, text="📂 Save Image to File",
                   command=self.save_image_from_editor).pack(side=tk.LEFT, padx=6)

        ttk.Button(btn_row1, text="📋 Copy JSON",
                   command=self.copy_editor_json).pack(side=tk.LEFT)
        ttk.Button(btn_row1, text="🗑 Delete Record", style="Danger.TButton",
                   command=self.delete_selected_record).pack(side=tk.LEFT, padx=6)

        # Zoom + view controls — split the same way: full-screen view on
        # its own row, text zoom and image zoom on a second row. Keeps
        # the widest single row (text zoom + image zoom together) well
        # under 536px instead of one long row with all three groups.
        zoom_row1 = ttk.Frame(editor_frame)
        zoom_row1.pack(fill=tk.X, side=tk.BOTTOM, pady=(2, 0))
        zoom_row2 = ttk.Frame(editor_frame)
        zoom_row2.pack(fill=tk.X, side=tk.BOTTOM, pady=(6, 0))

        ttk.Button(zoom_row1, text="🔎 View Text in Full Screen", style="Ember.TButton",
                   command=self.open_text_fullscreen).pack(side=tk.LEFT)

        ttk.Label(zoom_row2, text="Text zoom:", style="Muted.TLabel").pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(zoom_row2, text="A-", width=4, command=self.zoom_text_out).pack(side=tk.LEFT, padx=2)
        ttk.Button(zoom_row2, text="A+", width=4, command=self.zoom_text_in).pack(side=tk.LEFT, padx=2)
        self.text_zoom_lbl = ttk.Label(zoom_row2, text="100%", style="Muted.TLabel", width=5)
        self.text_zoom_lbl.pack(side=tk.LEFT, padx=(2, 16))

        ttk.Label(zoom_row2, text="Image zoom:", style="Muted.TLabel").pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(zoom_row2, text="🔍-", width=4, command=self.zoom_image_out).pack(side=tk.LEFT, padx=2)
        ttk.Button(zoom_row2, text="🔍+", width=4, command=self.zoom_image_in).pack(side=tk.LEFT, padx=2)
        self.image_zoom_lbl = ttk.Label(zoom_row2, text="100%", style="Muted.TLabel", width=5)
        self.image_zoom_lbl.pack(side=tk.LEFT, padx=(2, 0))

        # Image preview area — only PACKED (i.e. takes up any screen space
        # at all) when the currently-shown record actually has an image.
        # This is what previously squeezed the text box to near-nothing:
        # a fixed/growing panel that reserved space even for imageless
        # records, or grew unbounded with zoom and crowded out the text.
        # Height is now capped, and the frame is unpacked entirely when
        # there's nothing to preview.
        self.image_preview_frame = ttk.LabelFrame(editor_frame, text="Image Preview", height=260)
        self.image_preview_frame.pack_propagate(False)
        self._image_preview_visible = False  # not packed until a record has an image

        # Text box — packed BEFORE the image preview claims any bottom
        # space, with expand=True and a real minimum height enforced via
        # editor_frame's own minsize, so it can never collapse to invisible.
        self.editor_text = styled_text_widget(editor_frame, height=14)
        self.editor_text.pack(fill=tk.BOTH, expand=True, side=tk.TOP)

        # Zoom state (font point size / image max dimensions)
        self._text_zoom_pct = 100
        self._image_zoom_pct = 100
        self._base_editor_font_size = Theme.FONT_MONO[1]
        self._base_image_max_w, self._base_image_max_h = 460, 220
        self._IMAGE_PANEL_MAX_H = 420  # hard cap so zoom can't ever crowd out the text

    # ----------------- UNLOCK / LOCK -----------------
    def unlock_vault(self):
        if not MONGO_AVAILABLE or not CRYPTO_AVAILABLE:
            messagebox.showerror("Missing dependency", "pymongo + cryptography are required for Browse & Edit.")
            return

        password = self.unlock_pw_var.get()
        if not password:
            messagebox.showwarning("Warning", "Please enter a password.")
            return

        # ZERO TRUST: re-validate the collection name from the picker right
        # before using it, same as save_to_mongodb_new — don't assume the
        # StringVar still holds something valid just because the picker's
        # own on_change callback normally keeps it in sync.
        ok, result = normalize_collection_name(self.browse_collection_name)
        if not ok:
            messagebox.showerror("Invalid Collection", result)
            return
        self.browse_collection_name = result

        self.lock_hint.config(text="Connecting…")
        self.root.update_idletasks()

        # This may separately prompt for the MASTER password (to unlock the
        # saved, encrypted connection string) if it isn't already in memory
        # for this session. That is a different secret from the per-record
        # password just entered above.
        uri = self.mongo_conn.ensure_uri()
        if not uri:
            self.lock_hint.config(text="")
            self.set_status("MongoDB connection not configured.", "warning")
            return

        try:
            client = MongoClient(uri, serverSelectionTimeoutMS=10000)
            coll = client[MONGO_DB_NAME][self.browse_collection_name]
            sample = coll.find_one(sort=[("created_at", -1)])
        except PyMongoError as e:
            self.lock_hint.config(text="")
            messagebox.showerror("MongoDB Error", f"Could not connect to MongoDB:\n{e}")
            return

        # ZERO TRUST FIX: previously, if the collection was empty (fresh
        # database, or every record deleted), `sample` was None and the
        # password check below was skipped entirely — ANY password would
        # unlock the vault, because there was nothing to test it against.
        # A password is a claim; nothing should be trusted on the strength
        # of an unmade check. When there's no record to verify against,
        # the vault now unlocks in an explicitly UNVERIFIED state instead
        # of a silently-trusted one: the password is accepted provisionally,
        # but the very first record decrypted afterward (via _get_decrypted,
        # which already fails safe on a wrong key) is what actually confirms
        # it. If that first decrypt fails, the session is torn down and the
        # vault re-locks immediately — see _verify_or_relock below.
        self._vault_password_verified = False
        if sample is not None:
            ok, _ = try_decrypt(sample["encrypted_payload"], password)
            if not ok:
                self.lock_hint.config(text="")
                messagebox.showerror("Wrong Password", "That password could not decrypt the most recent record.")
                return
            self._vault_password_verified = True

        self.session_password = password
        self.mongo_client = client
        self.unlock_pw_var.set("")
        self.lock_hint.config(text="")

        display_label = COLLECTION_NAME_TO_LABEL.get(self.browse_collection_name, self.browse_collection_name)
        self.active_collection_lbl.config(text=f"📁 {display_label}")

        self.lock_frame.pack_forget()
        self.browse_workspace.pack(fill=tk.BOTH, expand=True)

        self.refresh_records()
        if self._vault_password_verified:
            self.set_status("Vault unlocked.", "success")
        else:
            self.set_status(
                "Vault unlocked (no records yet to verify password against — "
                "will confirm on first record).", "warning")

    def _verify_or_relock(self, decrypt_ok: bool):
        """Call after the FIRST real per-record decrypt attempt in a
        session that started unverified (empty collection at unlock
        time — see unlock_vault). A failed first decrypt in that state
        means the password was never actually correct; trusting it any
        further would be exactly the gap this is meant to close, so the
        session is torn down immediately rather than left open."""
        if self._vault_password_verified:
            return True
        if decrypt_ok:
            self._vault_password_verified = True
            self.set_status("Vault password verified.", "success")
            return True

        messagebox.showerror(
            "Wrong Password",
            "That password could not decrypt this record. The vault was "
            "unlocked without verification because it had no records yet — "
            "it is being locked again now that the password is known to "
            "be wrong."
        )
        self.lock_vault()
        return False

    def lock_vault(self):
        self.session_password = None
        self._vault_password_verified = True  # reset; next unlock_vault sets it correctly
        try:
            if self.mongo_client:
                self.mongo_client.close()
        except Exception:
            pass
        self.mongo_client = None
        self.records_cache = []
        self.selected_doc_id = None
        # Security: decrypted content must not survive a lock. Wipe the
        # in-memory search cache along with everything else — including
        # any plaintext bytes pulled back from encrypted Cloudinary
        # images, which are just as much "decrypted content" as anything
        # in _decrypted_cache.
        self._decrypted_cache = {}
        self._cloud_image_bytes_cache = {}
        if hasattr(self, "search_var"):
            self.search_var.set("")
        if hasattr(self, "search_status_lbl"):
            self.search_status_lbl.config(text="")
        self._clear_editor()

        self.browse_workspace.pack_forget()
        self.lock_frame.pack(fill=tk.BOTH, expand=True)
        self.set_status("Vault locked.")

    def _forget_connection_flow(self):
        """Deletes the locally saved, encrypted MongoDB connection string.
        Does NOT touch anything in MongoDB itself — only the local config
        used to reconnect. The user will be asked to set it up again next
        time they need to connect."""
        if not secure_config.config_exists():
            messagebox.showinfo("Nothing to Forget", "No saved MongoDB connection is currently stored on this machine.")
            return
        if not messagebox.askyesno(
            "Forget Saved Connection",
            "This deletes the locally saved, encrypted MongoDB connection string "
            f"({secure_config.CONFIG_FILE}).\n\n"
            "Your data in MongoDB is NOT affected — you'll just need to re-enter "
            "the connection string next time. Continue?"
        ):
            return
        self.mongo_conn.forget()
        self.set_status("Saved MongoDB connection forgotten.", "success")

    # ----------------- LOAD / LIST RECORDS -----------------
    def refresh_records(self):
        if not self.session_password:
            return

        self.set_status("Loading records from MongoDB…")

        # MongoDB access is network I/O and can stall for seconds (slow
        # connection, cold start, etc.) — running it inline on the UI
        # thread is what made the window appear frozen/"Not Responding"
        # while records were loading. It now runs in the background; only
        # the final UI update is marshaled back via root.after.
        def worker():
            try:
                if self.mongo_client is None:
                    uri = self.mongo_conn.ensure_uri()
                    if not uri:
                        self.root.after(0, lambda: self.set_status(
                            "MongoDB connection not configured.", "warning"))
                        return
                    self.mongo_client = MongoClient(uri, serverSelectionTimeoutMS=10000)
                coll = self.mongo_client[MONGO_DB_NAME][self.browse_collection_name]
                docs = list(coll.find().sort("created_at", -1))
            except PyMongoError as e:
                err_msg = str(e)  # captured now — Python unbinds 'e' once this except block ends

                def on_error():
                    messagebox.showerror("MongoDB Error", f"Could not load records:\n{err_msg}")
                    self.set_status("Failed to load records.", "error")
                self.root.after(0, on_error)
                return

            def on_success():
                self.records_cache = docs
                # New/changed records invalidate any stale decrypted-content
                # cache entries for ids no longer present; entries for ids
                # still present are left alone so re-opening this tab
                # doesn't force re-decrypting everything just to redraw.
                current_ids = {str(d["_id"]) for d in docs}
                self._decrypted_cache = {k: v for k, v in self._decrypted_cache.items() if k in current_ids}

                self._apply_search()
                self.record_count_lbl.config(text=f"{len(docs)} record(s)")
                self.set_status(f"Loaded {len(docs)} record(s).", "success")

            self.root.after(0, on_success)

        threading.Thread(target=worker, daemon=True).start()

    def _populate_tree(self, docs, match_previews=None):
        """match_previews: optional dict of {doc_id_str: preview_text} shown in
        the 'Match preview' column when a search is active."""
        match_previews = match_previews or {}
        self.tree.delete(*self.tree.get_children())
        for doc in docs:
            doc_id_str = str(doc["_id"])
            size = len(json.dumps(doc.get("encrypted_payload", {}).get("ciphertext", "")))
            self.tree.insert(
                "", tk.END, iid=doc_id_str,
                values=(
                    fmt_dt(doc.get("created_at")),
                    fmt_dt(doc.get("updated_at", doc.get("created_at"))),
                    (doc.get("note") or "")[:40],
                    f"{size} B",
                    match_previews.get(doc_id_str, ""),
                )
            )

    # ----------------- ADVANCED SEARCH -----------------
    # Searches DECRYPTED content across every currently-loaded record — not
    # just metadata like _id/note/date, which is all the old plain filter
    # matched. Requires the vault to be unlocked, since matching means
    # decrypting each record with the session password.
    _SEARCH_DEBOUNCE_MS = 250

    def _on_search_changed(self):
        if hasattr(self, "_search_after_id") and self._search_after_id:
            self.root.after_cancel(self._search_after_id)
        self._search_after_id = self.root.after(self._SEARCH_DEBOUNCE_MS, self._apply_search)

    def _clear_search(self):
        self.search_var.set("")
        self._apply_search()

    def _get_decrypted(self, doc):
        """Returns (ok, parsed_json_or_None, raw_text_or_error). Uses an
        in-memory-only cache so repeated searches don't re-decrypt records
        that haven't changed since the last load.

        ZERO TRUST: if this session was unlocked without a record to
        verify the password against (see unlock_vault / _vault_password_verified),
        this is the FIRST point a real decrypt is attempted. That result
        is what actually establishes whether the password is correct —
        not the earlier unlock click. A failure here re-locks the vault
        immediately via _verify_or_relock rather than letting an unverified
        session continue."""
        doc_id_str = str(doc["_id"])
        if doc_id_str in self._decrypted_cache:
            return self._decrypted_cache[doc_id_str]

        ok, result = try_decrypt(doc["encrypted_payload"], self.session_password)

        if not getattr(self, "_vault_password_verified", True):
            if not self._verify_or_relock(ok):
                # Vault just got locked out from under us — nothing
                # further here is safe to trust or cache.
                return (False, None, "Vault locked — password was unverified and failed.")

        if not ok:
            entry = (False, None, result)
        else:
            try:
                parsed = json.loads(result)
            except Exception:
                parsed = None
            entry = (True, parsed, result)

        self._decrypted_cache[doc_id_str] = entry
        return entry

    @staticmethod
    def _iter_kv_pairs(obj, prefix=""):
        """Flatten a (possibly nested) dict/list into (key_path, value_str)
        pairs for searching. imageData is deliberately skipped — matching
        inside a giant base64 blob is noise, not a useful search result."""
        if isinstance(obj, dict):
            for k, v in obj.items():
                path = f"{prefix}.{k}" if prefix else str(k)
                if k == "imageData":
                    continue
                yield from DataVaultConverterApp._iter_kv_pairs(v, path)
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                yield from DataVaultConverterApp._iter_kv_pairs(v, f"{prefix}[{i}]")
        else:
            yield prefix, "" if obj is None else str(obj)

    # Hard ceiling on a single record's worth of regex matching. Python's
    # `re` module has no native timeout, and — this was verified directly,
    # not assumed — a plain `threading.Thread` + `join(timeout)` does NOT
    # reliably reclaim control from a pathological, catastrophically-
    # backtracking pattern: a tight C-level regex loop can hold the GIL
    # long enough that the timing thread's own join() doesn't return until
    # the regex itself finishes, regardless of the requested timeout. Only
    # a genuinely separate OS process can be forcibly terminated regardless
    # of what it's doing internally, so that's what this uses — one
    # subprocess per record (not per field, to keep spawn overhead bounded)
    # that checks every field of that record and can be killed outright if
    # it runs too long. This only runs when the "Regex" toggle is on
    # (off by default); ordinary substring/key:value search never pays
    # this cost.
    _REGEX_RECORD_TIMEOUT_SECONDS = 2.0

    @staticmethod
    def _regex_match_subprocess_worker(pattern_str, flags, targets, q):
        """Runs in a child process. targets: list of (key, val, check_key,
        check_val). Puts ('match', key, val) | ('nomatch',) | ('error', msg)
        onto q. Never raises back to the parent — any failure is reported
        through the queue instead."""
        try:
            pattern = re.compile(pattern_str, flags)
            for key, val, check_key, check_val in targets:
                if check_key and pattern.search(key):
                    q.put(("match", key, val))
                    return
                if check_val and pattern.search(val):
                    q.put(("match", key, val))
                    return
            q.put(("nomatch",))
        except Exception as e:
            q.put(("error", str(e)))

    @classmethod
    def _regex_match_record_with_timeout(cls, pattern_str, flags, targets, timeout_seconds):
        """Returns (completed: bool, outcome: str, key, val). outcome is
        'match' / 'nomatch' / 'error' / 'timeout'. Guarantees return within
        roughly timeout_seconds (+ small process-teardown overhead) no
        matter what the pattern does, by running the match in a real OS
        process that gets terminated outright if it overruns."""
        ctx = multiprocessing.get_context("spawn")
        q = ctx.Queue()
        p = ctx.Process(
            target=cls._regex_match_subprocess_worker,
            args=(pattern_str, flags, targets, q),
            daemon=True,
        )
        try:
            p.start()
        except Exception as e:
            return True, "error", None, str(e)

        p.join(timeout_seconds)
        if p.is_alive():
            p.terminate()
            p.join(0.5)
            if p.is_alive():
                p.kill()
                p.join(0.5)
            return False, "timeout", None, None

        try:
            item = q.get_nowait()
        except Exception:
            return True, "nomatch", None, None

        if item[0] == "match":
            return True, "match", item[1], item[2]
        if item[0] == "error":
            return True, "error", None, item[1]
        return True, "nomatch", None, None

    def _record_matches(self, doc, query, scope, case_sensitive, use_regex):
        """Returns (matched: bool, preview: str)."""
        ok, parsed, raw = self._get_decrypted(doc)
        if not ok:
            return False, ""

        # key:value targeted search
        field_query = None
        if ":" in query and not use_regex:
            key_part, _, val_part = query.partition(":")
            if key_part.strip():
                field_query = (key_part.strip(), val_part.strip())

        haystack_pairs = list(self._iter_kv_pairs(parsed)) if parsed is not None else [("", raw)]

        def norm(s):
            return s if case_sensitive else s.lower()

        if use_regex:
            try:
                flags = 0 if case_sensitive else re.IGNORECASE
                re.compile(query, flags)  # validate syntax before spawning a subprocess over it
            except re.error as e:
                return False, f"(invalid regex: {e})"

            check_key = scope in ("all", "keys")
            check_val = scope in ("all", "values")
            targets = [(key, val, check_key, check_val) for key, val in haystack_pairs]
            if not targets:
                return False, ""

            completed, outcome, mkey, mval = self._regex_match_record_with_timeout(
                query, flags, targets, self._REGEX_RECORD_TIMEOUT_SECONDS)

            if not completed:
                return False, "(regex too slow — record skipped; try a simpler pattern)"
            if outcome == "error":
                return False, f"(invalid regex: {mval})"
            if outcome == "match":
                preview = mval if len(mval) <= 60 else mval[:57] + "…"
                return True, f"{mkey}: {preview}" if mkey else preview
            return False, ""

        if field_query:
            fkey, fval = field_query
            fkey_n, fval_n = norm(fkey), norm(fval)
            for key, val in haystack_pairs:
                key_n, val_n = norm(key), norm(val)
                if fkey_n in key_n and (not fval_n or fval_n in val_n):
                    preview = val if len(val) <= 60 else val[:57] + "…"
                    return True, f"{key}: {preview}"
            return False, ""

        q_n = norm(query)
        for key, val in haystack_pairs:
            key_n, val_n = norm(key), norm(val)
            target = key_n if scope == "keys" else val_n if scope == "values" else f"{key_n} {val_n}"
            if q_n in target:
                preview = val if len(val) <= 60 else val[:57] + "…"
                return True, f"{key}: {preview}" if key else preview
        return False, ""

    def _apply_search(self):
        query = self.search_var.get().strip()

        if not query:
            self._populate_tree(self.records_cache)
            self.search_status_lbl.config(text="")
            return

        if not self.session_password:
            self.search_status_lbl.config(text="Unlock the vault to search.", foreground=Theme.WARNING)
            return

        scope = self.search_scope_var.get()
        case_sensitive = self.search_case_var.get()
        use_regex = self.search_regex_var.get()

        # Bump a token so that if the user keeps typing, a slow in-flight
        # search from a previous keystroke is discarded instead of
        # clobbering the results of a newer one.
        self._search_token = getattr(self, "_search_token", 0) + 1
        my_token = self._search_token

        self.search_status_lbl.config(text="Searching…", foreground=Theme.TEXT_SECONDARY)

        # Decrypting every record is CPU-heavy (PBKDF2, 200k iterations,
        # per record) — running that inline on the UI thread is what made
        # the whole app appear to hang/"Not Responding" while a search was
        # in flight. It now runs on a background thread; only the final
        # UI update is marshaled back onto the main thread via root.after.
        records = list(self.records_cache)

        def worker():
            matched_docs = []
            previews = {}
            undecryptable = 0
            regex_error = None
            slow_regex_skips = 0
            for doc in records:
                if my_token != self._search_token:
                    return  # a newer search superseded this one; drop results
                ok, _, _ = self._get_decrypted(doc)
                if not ok:
                    undecryptable += 1
                    continue
                matched, preview = self._record_matches(doc, query, scope, case_sensitive, use_regex)
                if preview.startswith("(invalid regex"):
                    regex_error = preview
                    break
                if preview.startswith("(regex too slow"):
                    # Per-record timeout, not a permanent error like invalid
                    # syntax — skip just this record and keep searching the
                    # rest, but tell the user afterward so a "too slow"
                    # pattern isn't mistaken for a pattern that simply found
                    # nothing.
                    slow_regex_skips += 1
                    continue
                if matched:
                    matched_docs.append(doc)
                    previews[str(doc["_id"])] = preview

            if my_token != self._search_token:
                return

            def finish():
                if my_token != self._search_token:
                    return
                if regex_error:
                    self.search_status_lbl.config(text=regex_error, foreground=Theme.DANGER)
                    return
                self._populate_tree(matched_docs, previews)
                status_text = f"{len(matched_docs)} of {len(records)} record(s) match"
                if undecryptable:
                    status_text += f"  ·  {undecryptable} skipped (different password)"
                if slow_regex_skips:
                    status_text += f"  ·  {slow_regex_skips} skipped (regex too slow — try a simpler pattern)"
                self.search_status_lbl.config(
                    text=status_text,
                    foreground=Theme.SUCCESS if matched_docs else Theme.WARNING
                )

            self.root.after(0, finish)

        threading.Thread(target=worker, daemon=True).start()

    # ----------------- SELECT / DECRYPT -----------------
    def _on_tree_select(self, event=None):
        sel = self.tree.selection()
        if not sel:
            return
        doc_id_str = sel[0]
        doc = next((d for d in self.records_cache if str(d["_id"]) == doc_id_str), None)
        if doc is None:
            return

        ok, parsed, result = self._get_decrypted(doc)
        if not ok:
            messagebox.showerror("Decryption Error", f"Could not decrypt this record with the current session password:\n{result}")
            return

        self.selected_doc_id = doc["_id"]
        self.selected_doc_created_at = doc.get("created_at")

        try:
            pretty = json.dumps(parsed, indent=4, ensure_ascii=False) if parsed is not None else result
        except Exception:
            pretty = result

        self.editor_text.config(state="normal")
        self.editor_text.delete("1.0", tk.END)
        self.editor_text.insert("1.0", pretty)

        self.editor_meta_lbl.config(
            text=f"_id: {doc['_id']}   ·   created: {fmt_dt(doc.get('created_at'))}   ·   updated: {fmt_dt(doc.get('updated_at', doc.get('created_at')))}"
        )

        self._refresh_image_preview_from_editor_text()

        self.set_status(f"Decrypted record {doc['_id']}.", "success")

    def _clear_editor(self):
        self.editor_text.config(state="normal")
        self.editor_text.delete("1.0", tk.END)
        self.editor_meta_lbl.config(text="Select a record on the left to view/edit it.")
        for child in self.image_preview_frame.winfo_children():
            child.destroy()

    # ----------------- UPDATE IN PLACE -----------------
    def update_selected_record(self):
        if self.selected_doc_id is None:
            messagebox.showwarning("Warning", "No record selected.")
            return

        edited_text = self.editor_text.get("1.0", tk.END).strip()
        if not edited_text:
            messagebox.showwarning("Warning", "Editor is empty — nothing to save.")
            return

        try:
            json.loads(edited_text)  # validate
        except json.JSONDecodeError as e:
            messagebox.showerror("Invalid JSON", f"Cannot save — the editor content is not valid JSON:\n{e}")
            return

        if not messagebox.askyesno("Confirm Update",
                                    f"This will overwrite record:\n{self.selected_doc_id}\n\n"
                                    "Re-encrypted with your current session password. Continue?"):
            return

        try:
            enc_blob = aes256_encrypt(edited_text, self.session_password)
        except Exception as e:
            messagebox.showerror("Encryption error", str(e))
            return

        self._write_local_backup(enc_blob)

        if self.mongo_client is None:
            messagebox.showerror("Not Connected", "No active MongoDB connection. Try 🔄 Refresh first.")
            self.set_status("Update failed — not connected. Data is safe in local encrypted backup.", "error")
            return

        try:
            self.set_status("Updating record in MongoDB…")
            coll = self.mongo_client[MONGO_DB_NAME][self.browse_collection_name]
            result = coll.update_one(
                {"_id": self.selected_doc_id},
                {"$set": {
                    "encrypted_payload": enc_blob,
                    "updated_at": datetime.now(timezone.utc),
                }}
            )
            if result.matched_count == 0:
                messagebox.showerror("Not Found", "That record no longer exists (it may have been deleted elsewhere).")
                self.refresh_records()
                return

            # The cached decrypted content for this _id is now stale (we just
            # re-encrypted a possibly-edited version) — drop it so search/reopen
            # reflects what was actually saved, not the pre-edit cache entry.
            self._decrypted_cache.pop(str(self.selected_doc_id), None)

            messagebox.showinfo("Updated", f"✅ Record updated in place.\n_id: {self.selected_doc_id}")
            self.set_status(f"Updated record {self.selected_doc_id}.", "success")
            self.refresh_records()

        except PyMongoError as e:
            messagebox.showerror("MongoDB Error", f"Could not update record:\n{e}\n\nData is safe in local backups.")
            self.set_status("Update failed — local backup retained.", "error")

    # ----------------- DELETE -----------------
    def delete_selected_record(self):
        if self.selected_doc_id is None:
            messagebox.showwarning("Warning", "No record selected.")
            return

        # ZERO TRUST: this is destructive and irreversible, so the cached
        # session_password is not simply trusted here — it's re-checked
        # against THIS record's own ciphertext right before deletion,
        # not "some record, at some point in the session." A password
        # that decrypted a different record earlier says nothing new
        # about this one; each record is its own independent claim.
        target_doc = next((d for d in self.records_cache if str(d["_id"]) == str(self.selected_doc_id)), None)
        if target_doc is not None:
            ok, _ = try_decrypt(target_doc["encrypted_payload"], self.session_password)
            if not ok:
                messagebox.showerror(
                    "Re-verification Failed",
                    "Your session password could not decrypt this record just now. "
                    "Refusing to delete it — this can happen if the vault session is "
                    "stale. Try 🔄 Refresh and re-selecting the record."
                )
                self.set_status("Delete refused — re-verification failed.", "error")
                return

        if not messagebox.askyesno("Confirm Delete",
                                    f"Permanently delete record:\n{self.selected_doc_id}\n\n"
                                    "This cannot be undone. Continue?", icon="warning"):
            return

        if self.mongo_client is None:
            messagebox.showerror("Not Connected", "No active MongoDB connection. Try 🔄 Refresh first.")
            self.set_status("Delete failed — not connected.", "error")
            return

        try:
            coll = self.mongo_client[MONGO_DB_NAME][self.browse_collection_name]
            coll.delete_one({"_id": self.selected_doc_id})
            self.set_status(f"Deleted record {self.selected_doc_id}.", "success")
            # A deleted record's decrypted content shouldn't linger in the search cache
            self._decrypted_cache.pop(str(self.selected_doc_id), None)
            self.selected_doc_id = None
            self._clear_editor()
            self.refresh_records()
        except PyMongoError as e:
            messagebox.showerror("MongoDB Error", f"Could not delete record:\n{e}")
            self.set_status("Delete failed.", "error")

    # ----------------- ANALYSIS TAB -----------------
    def _bind_mousewheel_to_canvas(self, canvas):
        """Binds mousewheel scrolling to ONE specific canvas, active only
        while the mouse is actually over it — via <Enter>/<Leave>, not
        bind_all. bind_all registers on every widget in the whole app;
        with two independently-scrollable canvases on the same tab (the
        unlock panel and the results area), two bind_all calls would both
        fire on every scroll event everywhere, regardless of which canvas
        the mouse is actually hovering, so scrolling one could move the
        other, or fights unpredictably depending on bind order. Scoping
        to <Enter>/<Leave> on the canvas itself means only the canvas
        under the cursor ever receives wheel events, which is what a
        user actually expects from two independent scroll areas."""
        def _on_mousewheel(event):
            delta = event.delta if event.delta else (120 if getattr(event, "num", None) == 4 else -120)
            canvas.yview_scroll(int(-1 * (delta / 120)), "units")

        def _bind(event=None):
            canvas.bind_all("<MouseWheel>", _on_mousewheel)
            canvas.bind_all("<Button-4>", lambda e: canvas.yview_scroll(-1, "units"))
            canvas.bind_all("<Button-5>", lambda e: canvas.yview_scroll(1, "units"))

        def _unbind(event=None):
            canvas.unbind_all("<MouseWheel>")
            canvas.unbind_all("<Button-4>")
            canvas.unbind_all("<Button-5>")

        canvas.bind("<Enter>", _bind)
        canvas.bind("<Leave>", _unbind)

    def _make_scrollable_canvas_window(self, canvas, inner_frame):
        """Creates the canvas-window for `inner_frame` inside `canvas`
        AND keeps its width synced to the canvas's actual on-screen
        width. Use this instead of calling canvas.create_window(...)
        directly for any vertically-scrollable panel.

        BUG THIS FIXES (found via a real screenshot showing a collection
        row's Unlock button and status label clipped off the right
        edge, with no horizontal scrollbar to reach them): tk.Canvas's
        create_window() places the inner frame at a fixed size — by
        default, whatever width the frame naturally wants based on its
        own packed content — completely independent of how wide the
        CANVAS actually is on screen. If the canvas ends up narrower
        than the frame's natural content width (a smaller window, a
        tab sharing space with other UI, a different DPI/font size),
        anything past the canvas's right edge is silently clipped —
        not destroyed, not hidden by logic, just drawn outside the
        visible area with no way to reach it (no horizontal scrollbar
        exists for these panels, by design — they're meant to scroll
        vertically only). Binding the canvas's own <Configure> (i.e.
        "the canvas was resized") to widen/narrow the inner window to
        match means row content actually wraps/resizes to fit the
        visible width instead of silently extending past it.

        Returns the window id, in case a caller needs it (most don't)."""
        window_id = canvas.create_window((0, 0), window=inner_frame, anchor="nw")

        def _sync_width(event):
            canvas.itemconfig(window_id, width=event.width)
        canvas.bind("<Configure>", _sync_width)

        return window_id

    def _build_analysis_tab(self, parent):
        """Analysis combines DECRYPTED records from one or more MongoDB
        collections into summary stats and simple charts. It never
        bypasses the per-collection password requirement the rest of
        the app uses — each collection listed here needs its own
        correct password entered and verified before any of its records
        are included, exactly the same zero-trust discipline as
        unlock_vault in Browse & Edit."""
        intro = ttk.Label(
            parent,
            text="Pick one or more collections, unlock each with its record password, "
                 "then run analysis. Only collections you unlock here are included — "
                 "nothing is read without its correct password.",
            style="Muted.TLabel", wraplength=900, justify="left",
        )
        intro.pack(fill=tk.X, pady=(0, 10))

        # --- Collection unlock panel ---
        unlock_panel = ttk.LabelFrame(parent, text="1 · Unlock collections to include")
        unlock_panel.pack(fill=tk.X, pady=(0, 10))

        # SCROLLABLE: with 31 curated categories + however many custom
        # collections get added, this list is ~900px+ tall unscrolled —
        # taller than the whole app's 600px minimum height. Without a
        # real scroll region, everything past roughly the first 15-18
        # rows (plus the "Add another collection" row, the Run Analysis
        # button, and the entire Results section below) was pushed
        # outside the visible window with no way to reach it. Same
        # Canvas+Scrollbar pattern as the Results area below, reused
        # deliberately rather than reinvented.
        unlock_canvas = tk.Canvas(unlock_panel, bg=Theme.BG_OBSIDIAN, highlightthickness=0, height=260)
        unlock_vsb = ttk.Scrollbar(unlock_panel, orient="vertical", command=unlock_canvas.yview)
        unlock_scroll_frame = ttk.Frame(unlock_canvas)

        unlock_scroll_frame.bind(
            "<Configure>",
            lambda e: unlock_canvas.configure(scrollregion=unlock_canvas.bbox("all"))
        )
        # See _make_scrollable_canvas_window's docstring for the bug this
        # closes — a collection row's Unlock button/status label were
        # silently clipped off the right edge on a narrower window,
        # exactly as shown in a real screenshot of this panel.
        self._make_scrollable_canvas_window(unlock_canvas, unlock_scroll_frame)
        unlock_canvas.configure(yscrollcommand=unlock_vsb.set)
        unlock_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(8, 0), pady=8)
        unlock_vsb.pack(side=tk.RIGHT, fill=tk.Y, pady=8, padx=(0, 8))

        # Mousewheel scoped to THIS canvas only (bind/unbind on hover),
        # not bind_all — this tab has TWO scrollable areas (this one and
        # Results below), and bind_all is global across every widget in
        # the app, so two bind_all calls would fight over every scroll
        # event regardless of which area the mouse is actually over.
        self._bind_mousewheel_to_canvas(unlock_canvas)

        self._analysis_collection_rows = {}  # collection_name -> dict of widgets/vars
        picker_names = [name for _, name in COLLECTION_CATEGORIES]
        # Build one row per curated category up front — every category in
        # COLLECTION_CATEGORIES, all of them, not a subset; "Custom…"
        # collections typed elsewhere in the app can be added via the
        # text entry below.
        for name in picker_names:
            self._add_analysis_collection_row(unlock_scroll_frame, name)

        custom_row = ttk.Frame(unlock_panel)
        custom_row.pack(fill=tk.X, padx=8, pady=(0, 8))
        ttk.Label(custom_row, text="Add another collection by name:", style="Muted.TLabel").pack(side=tk.LEFT, padx=(0, 6))
        self._analysis_custom_name_var = tk.StringVar()
        custom_entry = ttk.Entry(custom_row, textvariable=self._analysis_custom_name_var, width=28)
        custom_entry.pack(side=tk.LEFT)
        custom_entry.bind("<Return>", lambda e: self._add_analysis_custom_collection())
        ttk.Button(custom_row, text="+ Add", command=self._add_analysis_custom_collection).pack(side=tk.LEFT, padx=(6, 0))

        # "One input, unlock all" — tries a single password against
        # every CHECKED-but-not-yet-unlocked collection above. Each
        # collection is still independently, honestly verified against
        # its own records (see unlock_all_checked_analysis_collections)
        # — this is a convenience for the common case of several
        # collections sharing one password, never a bypass of
        # per-collection verification.
        unlock_all_row = ttk.Frame(unlock_panel)
        unlock_all_row.pack(fill=tk.X, padx=8, pady=(0, 8))
        ttk.Label(unlock_all_row, text="Unlock ALL checked collections with one password:",
                  style="Muted.TLabel").pack(side=tk.LEFT, padx=(0, 6))
        self._analysis_unlock_all_pw_var = tk.StringVar()
        unlock_all_entry = ttk.Entry(unlock_all_row, textvariable=self._analysis_unlock_all_pw_var,
                                      show="•", width=20)
        unlock_all_entry.pack(side=tk.LEFT)
        unlock_all_entry.bind("<Return>", lambda e: self.unlock_all_checked_analysis_collections())
        ttk.Button(unlock_all_row, text="🔓 Unlock All Checked",
                   command=self.unlock_all_checked_analysis_collections).pack(side=tk.LEFT, padx=(6, 0))
        ttk.Label(
            unlock_all_row,
            text="(check the collections you want above first; each is still verified independently)",
            style="Muted.TLabel",
        ).pack(side=tk.LEFT, padx=(10, 0))

        # --- Search across unlocked collections ---
        # Real exact/substring/regex search over the already-decrypted
        # records in analysis_unlocked — the same matching primitives
        # Browse & Edit's search already uses (including the timeout-
        # protected regex path), just scoped to however many collections
        # are unlocked here rather than one. No inference, no relationship
        # narration, no AI/entity layer — this only ever reports what
        # actually matched, verbatim.
        search_panel = ttk.LabelFrame(parent, text="🔎 Search unlocked collections")
        search_panel.pack(fill=tk.X, pady=(0, 10))

        search_row1 = ttk.Frame(search_panel)
        search_row1.pack(fill=tk.X, padx=8, pady=(8, 4))
        self._analysis_search_var = tk.StringVar()
        search_entry = ttk.Entry(search_row1, textvariable=self._analysis_search_var, width=40)
        search_entry.pack(side=tk.LEFT, padx=(0, 8))
        search_entry.bind("<Return>", lambda e: self.run_analysis_search())
        ttk.Button(search_row1, text="Search", command=self.run_analysis_search).pack(side=tk.LEFT)
        ttk.Button(search_row1, text="⛶ Full Screen Search",
                   command=self.open_analysis_search_fullscreen).pack(side=tk.LEFT, padx=(8, 0))

        search_row2 = ttk.Frame(search_panel)
        search_row2.pack(fill=tk.X, padx=8, pady=(0, 8))
        self._analysis_search_scope_var = tk.StringVar(value="all")
        for label, val in (("All fields", "all"), ("Keys only", "keys"), ("Values only", "values")):
            ttk.Radiobutton(search_row2, text=label, value=val, variable=self._analysis_search_scope_var
                             ).pack(side=tk.LEFT, padx=(0, 10))
        self._analysis_search_case_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(search_row2, text="Case-sensitive", variable=self._analysis_search_case_var
                        ).pack(side=tk.LEFT, padx=(10, 10))
        self._analysis_search_regex_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(search_row2, text="Regex", variable=self._analysis_search_regex_var
                        ).pack(side=tk.LEFT)
        ttk.Label(
            search_row2, text="  (searches every currently unlocked collection, checked or not)",
            style="Muted.TLabel",
        ).pack(side=tk.LEFT, padx=(10, 0))

        self._analysis_search_results_frame = ttk.Frame(search_panel)
        self._analysis_search_results_frame.pack(fill=tk.X, padx=0, pady=(0, 4))

        # --- Run / status row ---
        run_row = ttk.Frame(parent)
        run_row.pack(fill=tk.X, pady=(0, 10))
        ttk.Button(run_row, text="📊 Run Analysis", style="Ember.TButton",
                   command=self.run_analysis).pack(side=tk.LEFT)
        ttk.Button(run_row, text="🔄 Clear Results", command=self._clear_analysis_results).pack(side=tk.LEFT, padx=8)
        # "Clear Results" (above) only removes what's rendered on screen —
        # the underlying passwords and decrypted records in
        # analysis_unlocked stay in memory until idle-lock fires or the
        # app closes. That's a real gap for anyone who's done and wants
        # to clear their session NOW rather than wait up to 5 minutes for
        # the idle timer, so this button calls the same lock_analysis()
        # the idle watchdog uses — same wipe, available on demand.
        ttk.Button(run_row, text="🔒 Lock Analysis", command=self._lock_analysis_with_confirmation
                   ).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Button(run_row, text="⛶ Full Screen", command=self.open_analysis_fullscreen
                   ).pack(side=tk.LEFT, padx=(0, 8))
        self.analysis_status_lbl = ttk.Label(run_row, text="", style="Muted.TLabel")
        self.analysis_status_lbl.pack(side=tk.LEFT, padx=(12, 0))

        # --- Results area (scrollable) ---
        results_outer = ttk.LabelFrame(parent, text="2 · Results")
        results_outer.pack(fill=tk.BOTH, expand=True)

        results_canvas = tk.Canvas(results_outer, bg=Theme.BG_OBSIDIAN, highlightthickness=0)
        results_vsb = ttk.Scrollbar(results_outer, orient="vertical", command=results_canvas.yview)
        self.analysis_results_frame = ttk.Frame(results_canvas)

        self.analysis_results_frame.bind(
            "<Configure>",
            lambda e: results_canvas.configure(scrollregion=results_canvas.bbox("all"))
        )
        self._make_scrollable_canvas_window(results_canvas, self.analysis_results_frame)
        results_canvas.configure(yscrollcommand=results_vsb.set)
        results_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        results_vsb.pack(side=tk.RIGHT, fill=tk.Y)

        # Mouse wheel scrolling for the results area (Windows/macOS use
        # <MouseWheel>, most Linux X11 setups use Button-4/5 instead).
        # Scoped to this canvas only (see _bind_mousewheel_to_canvas) —
        # this tab has a SECOND scrollable area (the unlock panel above),
        # and bind_all would make both canvases fight over every scroll
        # event app-wide regardless of where the mouse actually is.
        self._bind_mousewheel_to_canvas(results_canvas)

        self._analysis_placeholder_lbl = ttk.Label(
            self.analysis_results_frame,
            text="No analysis run yet. Unlock at least one collection above, then click \"📊 Run Analysis\".",
            style="Muted.TLabel",
        )
        self._analysis_placeholder_lbl.pack(anchor="w", padx=10, pady=20)

    def _add_analysis_collection_row(self, parent, collection_name):
        if collection_name in self._analysis_collection_rows:
            return  # already added — don't duplicate

        row = ttk.Frame(parent)
        row.pack(fill=tk.X, pady=2)

        display_label = COLLECTION_NAME_TO_LABEL.get(collection_name, collection_name)
        include_var = tk.BooleanVar(value=False)
        cb = ttk.Checkbutton(row, text=display_label, variable=include_var, width=32)
        cb.pack(side=tk.LEFT)

        pw_var = tk.StringVar()
        pw_entry = ttk.Entry(row, textvariable=pw_var, show="•", width=20, state="disabled")
        pw_entry.pack(side=tk.LEFT, padx=(6, 6))

        status_lbl = ttk.Label(row, text="not unlocked", style="Muted.TLabel", width=26)
        status_lbl.pack(side=tk.LEFT, padx=(0, 6))

        unlock_btn = ttk.Button(row, text="Unlock", width=8,
                                 command=lambda: self._unlock_analysis_collection(collection_name))
        unlock_btn.pack(side=tk.LEFT)

        def _on_include_toggled():
            state = "normal" if include_var.get() else "disabled"
            pw_entry.config(state=state)

        cb.config(command=_on_include_toggled)
        pw_entry.bind("<Return>", lambda e: self._unlock_analysis_collection(collection_name))

        self._analysis_collection_rows[collection_name] = {
            "include_var": include_var,
            "pw_var": pw_var,
            "pw_entry": pw_entry,
            "status_lbl": status_lbl,
            "unlock_btn": unlock_btn,
            "row_frame": row,
        }

    def _add_analysis_custom_collection(self):
        raw = self._analysis_custom_name_var.get()
        ok, result = normalize_collection_name(raw)
        if not ok:
            messagebox.showerror("Invalid Collection", result)
            return
        if result in self._analysis_collection_rows:
            messagebox.showinfo("Already Listed", f"'{result}' is already in the list above.")
            return
        # Find the custom-entry row's parent (the scrollable frame that
        # holds all the per-collection rows) to append into.
        any_row = next(iter(self._analysis_collection_rows.values()), None)
        parent_frame = any_row["row_frame"].master if any_row else None
        if parent_frame is None:
            messagebox.showerror("Error", "Could not locate the collection list to add to.")
            return
        self._add_analysis_collection_row(parent_frame, result)
        self._analysis_custom_name_var.set("")

    def _try_unlock_one_analysis_collection(self, collection_name, password, row):
        """Core unlock logic for ONE collection with a given password —
        connects, reads, and attempts decrypt of every record, updating
        self.analysis_unlocked and the row's status label. Returns
        'unlocked' | 'empty_unverified' | 'wrong_password' | 'error' so
        callers (both the single-collection Unlock button and the
        unlock-all-with-one-password flow below) can report per-
        collection outcomes accurately rather than assuming success.

        ZERO TRUST, same as before: a password is never treated as
        correct for a collection just because it worked on a DIFFERENT
        collection — each collection's password is independently
        verified against that collection's own records, every time,
        including when the same password string is being tried
        everywhere via unlock-all."""
        if not MONGO_AVAILABLE or not CRYPTO_AVAILABLE:
            return "error"

        row["status_lbl"].config(text="connecting…", foreground=Theme.TEXT_SECONDARY)
        self.root.update_idletasks()

        uri = self.mongo_conn.ensure_uri()
        if not uri:
            row["status_lbl"].config(text="not unlocked", foreground=Theme.TEXT_SECONDARY)
            return "error"

        try:
            if self.analysis_mongo_client is None:
                self.analysis_mongo_client = MongoClient(uri, serverSelectionTimeoutMS=10000)
            coll = self.analysis_mongo_client[MONGO_DB_NAME][collection_name]
            docs = list(coll.find().sort("created_at", -1))
        except PyMongoError as e:
            row["status_lbl"].config(text="connection error", foreground=Theme.DANGER)
            return "error"

        if not docs:
            self.analysis_unlocked[collection_name] = {
                "password": password, "verified": False, "records": [],
            }
            row["status_lbl"].config(text="unlocked (empty, unverified)", foreground=Theme.WARNING)
            row["pw_var"].set("")
            return "empty_unverified"

        decrypted_records = []
        fail_count = 0
        for doc in docs:
            ok, result = try_decrypt(doc.get("encrypted_payload", {}), password)
            if not ok:
                fail_count += 1
                continue
            try:
                parsed = json.loads(result)
            except Exception:
                parsed = None
            if parsed is not None:
                decrypted_records.append(parsed)

        if fail_count == len(docs):
            row["status_lbl"].config(text="wrong password", foreground=Theme.DANGER)
            row["pw_var"].set("")
            return "wrong_password"

        self.analysis_unlocked[collection_name] = {
            "password": password, "verified": True, "records": decrypted_records,
        }
        row["pw_var"].set("")
        if fail_count:
            row["status_lbl"].config(
                text=f"unlocked ({len(decrypted_records)} ok, {fail_count} skipped)",
                foreground=Theme.WARNING)
        else:
            row["status_lbl"].config(text=f"unlocked ({len(decrypted_records)} records)", foreground=Theme.SUCCESS)
        return "unlocked"

    def _unlock_analysis_collection(self, collection_name):
        if not MONGO_AVAILABLE or not CRYPTO_AVAILABLE:
            messagebox.showerror("Missing dependency", "pymongo + cryptography are required for Analysis.")
            return

        row = self._analysis_collection_rows.get(collection_name)
        if row is None:
            return
        password = row["pw_var"].get()
        if not password:
            messagebox.showwarning("Warning", "Enter a password for this collection first.")
            return

        outcome = self._try_unlock_one_analysis_collection(collection_name, password, row)

        if outcome == "error":
            self.set_status("MongoDB connection not configured or unavailable.", "warning")
        elif outcome == "empty_unverified":
            self.set_status(f"'{collection_name}' has no records to verify the password against.", "warning")
        elif outcome == "wrong_password":
            messagebox.showerror("Wrong Password", f"Could not decrypt any records in '{collection_name}' with that password.")
        elif outcome == "unlocked":
            self.set_status(f"Unlocked '{collection_name}' for analysis.", "success")

    def unlock_all_checked_analysis_collections(self):
        """'One input, unlock all' — tries ONE password against every
        collection that's currently CHECKED (include_var True) but not
        yet unlocked. Each collection is independently, honestly
        verified against its own records via the exact same
        _try_unlock_one_analysis_collection used by the single-
        collection Unlock button — this is a convenience for the common
        case of several collections sharing one password, not a bypass
        of per-collection verification. Collections that don't use this
        password are reported as such, not silently skipped or falsely
        marked unlocked."""
        password = self._analysis_unlock_all_pw_var.get()
        if not password:
            messagebox.showwarning("Warning", "Enter a password to try against the checked collections first.")
            return

        checked = [
            name for name, row in self._analysis_collection_rows.items()
            if row["include_var"].get() and name not in self.analysis_unlocked
        ]
        if not checked:
            messagebox.showinfo(
                "Nothing to Unlock",
                "Check the collections you want above first — this tries one password "
                "against every CHECKED collection that isn't already unlocked."
            )
            return

        unlocked_names, empty_names, wrong_names, error_names = [], [], [], []
        for name in checked:
            row = self._analysis_collection_rows[name]
            outcome = self._try_unlock_one_analysis_collection(name, password, row)
            if outcome == "unlocked":
                unlocked_names.append(name)
            elif outcome == "empty_unverified":
                empty_names.append(name)
            elif outcome == "wrong_password":
                wrong_names.append(name)
            else:
                error_names.append(name)

        self._analysis_unlock_all_pw_var.set("")

        label = lambda n: COLLECTION_NAME_TO_LABEL.get(n, n)
        lines = []
        if unlocked_names:
            lines.append(f"✓ Unlocked: {', '.join(label(n) for n in unlocked_names)}")
        if empty_names:
            lines.append(f"○ Unlocked, empty/unverified: {', '.join(label(n) for n in empty_names)}")
        if wrong_names:
            lines.append(f"✗ Wrong password for: {', '.join(label(n) for n in wrong_names)} "
                          f"— these may use a different password; unlock them individually above.")
        if error_names:
            lines.append(f"⚠ Connection error for: {', '.join(label(n) for n in error_names)}")

        summary = "\n".join(lines) if lines else "Nothing happened."
        if wrong_names or error_names:
            messagebox.showwarning("Unlock-All Results", summary)
        else:
            messagebox.showinfo("Unlock-All Results", summary)
        self.set_status(
            f"Unlock-all: {len(unlocked_names) + len(empty_names)} of {len(checked)} collection(s) "
            f"unlocked with that password.",
            "success" if unlocked_names or empty_names else "warning")

    @staticmethod
    def _parse_field_path_tokens(path):
        """Parses a path string in _iter_kv_pairs' exact format
        ('contacts[19].phone_number') into ordered tokens:
        [('key', 'contacts'), ('index', 19), ('key', 'phone_number')].
        Dict keys join with '.'; list indices append as one or more
        '[N]' suffixes directly onto the preceding key (matching how
        _iter_kv_pairs itself builds paths, so this is always parsing
        exactly what that function produces, not a separate format)."""
        tokens = []
        for segment in path.split("."):
            m = re.match(r"^([^\[]*)((?:\[\d+\])*)$", segment)
            if not m:
                tokens.append(("key", segment))
                continue
            base, idx_chain = m.groups()
            if base:
                tokens.append(("key", base))
            for idx_str in re.findall(r"\[(\d+)\]", idx_chain):
                tokens.append(("index", int(idx_str)))
        return tokens

    def _extract_matched_item(self, record, matched_path):
        """Given a record and the raw field path a search match was
        found at, returns the DEEPEST list item the match was actually
        inside — e.g. for 'contacts[19].phone_number' on a record
        shaped like {"contacts": [...748 entries...]}, returns JUST
        contacts[19] (that one contact's own fields), not the whole
        748-entry array or the record's other top-level fields.

        For a flat record where the match never passed through a list
        index at all (a simple person/record with sibling fields, or a
        match inside a nested dict with no list involved), this
        correctly falls back to the WHOLE record — that's still "the
        matched person's full detail" when the record itself already
        IS one person. This only narrows the result when the record is
        a CONTAINER of many similar items and the match landed inside
        one specific one of them.

        Fails safe: any missing/out-of-range/malformed path falls back
        to the whole record rather than raising or returning nothing —
        showing "too much" (the whole record) is a much safer failure
        mode here than showing nothing or crashing the search."""
        if not matched_path or not isinstance(record, dict):
            return record
        try:
            tokens = self._parse_field_path_tokens(matched_path)
        except Exception:
            return record

        current = record
        last_list_item = None
        for kind, key in tokens:
            if kind == "key":
                if isinstance(current, dict) and key in current:
                    current = current[key]
                else:
                    return last_list_item if last_list_item is not None else record
            else:  # index
                if isinstance(current, list) and 0 <= key < len(current):
                    current = current[key]
                    last_list_item = current
                else:
                    return last_list_item if last_list_item is not None else record
        return last_list_item if last_list_item is not None else record

    def _analysis_record_matches(self, parsed_record, query, scope, case_sensitive, use_regex):
        """Analysis-tab counterpart to Browse & Edit's _record_matches,
        adapted for records that are ALREADY plain decrypted Python
        dicts (from self.analysis_unlocked) rather than live Mongo
        documents behind a single session password — Analysis can hold
        several collections at once, each with its own password, so
        there's no single "current session" decrypt wrapper to route
        through the way Browse & Edit's _get_decrypted does. Reuses the
        same matching primitives (_iter_kv_pairs, the timeout-protected
        regex subprocess) so behavior — including the regex hang
        protection — stays identical to Browse & Edit's search rather
        than a second, potentially-drifting implementation.

        Returns (matched: bool, preview: str, matched_path: str or None).
        matched_path is the raw dotted/bracketed field path that matched
        (e.g. "contacts[19].phone_number") — used by callers to narrow
        "show the full record" down to "show the specific list item the
        match was actually inside," for records that are themselves a
        container of many similar sub-records (a contact list, a roster,
        etc.) rather than a single flat person/record."""
        field_query = None
        if ":" in query and not use_regex:
            key_part, _, val_part = query.partition(":")
            if key_part.strip():
                field_query = (key_part.strip(), val_part.strip())

        haystack_pairs = list(self._iter_kv_pairs(parsed_record))

        def norm(s):
            return s if case_sensitive else s.lower()

        if use_regex:
            try:
                flags = 0 if case_sensitive else re.IGNORECASE
                re.compile(query, flags)
            except re.error as e:
                return False, f"(invalid regex: {e})", None

            check_key = scope in ("all", "keys")
            check_val = scope in ("all", "values")
            targets = [(key, val, check_key, check_val) for key, val in haystack_pairs]
            if not targets:
                return False, "", None

            completed, outcome, mkey, mval = self._regex_match_record_with_timeout(
                query, flags, targets, self._REGEX_RECORD_TIMEOUT_SECONDS)

            if not completed:
                return False, "(regex too slow — record skipped; try a simpler pattern)", None
            if outcome == "error":
                return False, f"(invalid regex: {mval})", None
            if outcome == "match":
                preview = mval if len(mval) <= 60 else mval[:57] + "…"
                return True, (f"{mkey}: {preview}" if mkey else preview), mkey
            return False, "", None

        if field_query:
            fkey, fval = field_query
            fkey_n, fval_n = norm(fkey), norm(fval)
            for key, val in haystack_pairs:
                key_n, val_n = norm(key), norm(val)
                if fkey_n in key_n and (not fval_n or fval_n in val_n):
                    preview = val if len(val) <= 60 else val[:57] + "…"
                    return True, f"{key}: {preview}", key
            return False, "", None

        q_n = norm(query)
        for key, val in haystack_pairs:
            key_n, val_n = norm(key), norm(val)
            target = key_n if scope == "keys" else val_n if scope == "values" else f"{key_n} {val_n}"
            if q_n in target:
                preview = val if len(val) <= 60 else val[:57] + "…"
                return True, (f"{key}: {preview}" if key else preview), key
        return False, "", None

    def run_analysis_search(self, query=None, scope=None, case_sensitive=None, use_regex=None, target_frame=None):
        """Searches across every currently-UNLOCKED analysis collection
        (not just what's checked for the next Run Analysis — a
        genuinely unlocked-but-unchecked collection is still real,
        already-decrypted data in memory, and hiding it from search
        because a checkbox is unticked would just be confusing). Pure
        exact/substring/regex matching over the records' own real
        content — no inference, no relationship narration, no
        entity/AI layer. Results show which collection and which
        field/value matched, nothing invented beyond that.

        All parameters are optional and default to the embedded search
        panel's own widgets/values when omitted, so existing callers
        (the embedded panel's Search button) keep working unchanged.
        The dedicated "⛶ Full Screen Search" window passes its OWN
        widgets' current values and its OWN results frame explicitly,
        so the two search UIs share this one matching implementation
        rather than duplicating it — there is exactly one place this
        logic lives, not two copies that could drift apart."""
        if query is None:
            query = self._analysis_search_var.get().strip()
        if scope is None:
            scope = self._analysis_search_scope_var.get()
        if case_sensitive is None:
            case_sensitive = self._analysis_search_case_var.get()
        if use_regex is None:
            use_regex = self._analysis_search_regex_var.get()
        results_frame = target_frame if target_frame is not None else self._analysis_search_results_frame

        if not query:
            messagebox.showwarning("Warning", "Enter a search term first.")
            return
        if not self.analysis_unlocked:
            messagebox.showwarning("Warning", "Unlock at least one collection above first.")
            return

        for widget in results_frame.winfo_children():
            widget.destroy()

        matches = []  # (collection_name, record_index_in_that_collection, preview, rec, matched_path)
        skipped_slow = 0
        for coll_name, info in self.analysis_unlocked.items():
            for i, rec in enumerate(info.get("records", [])):
                if not isinstance(rec, dict):
                    continue
                matched, preview, matched_path = self._analysis_record_matches(
                    rec, query, scope, case_sensitive, use_regex)
                if preview.startswith("(invalid regex"):
                    messagebox.showerror("Invalid Regex", preview)
                    return
                if preview.startswith("(regex too slow"):
                    skipped_slow += 1
                    continue
                if matched:
                    matches.append((coll_name, i, preview, rec, matched_path))

        if not matches:
            msg = f"No matches found across {len(self.analysis_unlocked)} unlocked collection(s)."
            if skipped_slow:
                msg += f" ({skipped_slow} record(s) skipped — regex too slow.)"
            ttk.Label(results_frame, text=msg, style="Muted.TLabel").pack(anchor="w", padx=8, pady=8)
            return

        # Lowered from the old one-line-per-result cap (200) — each
        # result now renders the FULL record, not one line, so 200
        # results would mean 200 multi-line text boxes: slow to render
        # and unusable to scroll through. 40 full records is already a
        # lot to read; anything beyond that, narrow the search instead.
        MAX_SHOWN = 40
        header_text = f"{len(matches)} match(es) across {len(self.analysis_unlocked)} unlocked collection(s)"
        if skipped_slow:
            header_text += f"  ·  {skipped_slow} skipped (regex too slow)"
        ttk.Label(results_frame, text=header_text, font=Theme.FONT_UI_BOLD).pack(anchor="w", padx=8, pady=(6, 8))

        for coll_name, idx, preview, rec, matched_path in matches[:MAX_SHOWN]:
            label = COLLECTION_NAME_TO_LABEL.get(coll_name, coll_name)
            row = ttk.Frame(results_frame, relief="groove", borderwidth=1)
            row.pack(fill=tk.X, padx=8, pady=3)

            header = ttk.Frame(row)
            header.pack(fill=tk.X, padx=6, pady=(4, 2))
            ttk.Label(header, text=f"[{label}]", foreground=Theme.EMBER_BRIGHT).pack(side=tk.LEFT, padx=(0, 6))
            ttk.Label(header, text=f"matched: {preview}", style="Muted.TLabel").pack(side=tk.LEFT)

            # Show the matched ITEM's own details — not necessarily the
            # whole top-level record. For a flat record (a simple
            # person/record with sibling fields), the matched item IS
            # the whole record, so this still shows everything on it,
            # same as before. But when the record is a CONTAINER of many
            # similar entries (a contact list, a roster — the match path
            # passes through a list index, e.g. "contacts[19].phone"),
            # this narrows down to JUST that one entry's fields, not the
            # other 747 entries alongside it or the container's own
            # top-level fields (institute name, total_contacts, etc).
            matched_item = self._extract_matched_item(rec, matched_path)
            is_narrowed = matched_item is not rec
            if is_narrowed:
                ttk.Label(
                    header, text="  (showing the matched entry only, not the full record)",
                    style="Muted.TLabel",
                ).pack(side=tk.LEFT, padx=(8, 0))

            # imageData excluded the same way search itself already
            # excludes it from matching: a giant base64 blob dumped into
            # every result would be noise, not detail, and would make a
            # results list with several matches enormous.
            if isinstance(matched_item, dict):
                display_item = {k: v for k, v in matched_item.items() if k != "imageData"}
            else:
                display_item = matched_item
            try:
                full_text = json.dumps(display_item, indent=2, ensure_ascii=False)
            except Exception:
                full_text = str(display_item)
            detail_box = styled_text_widget(row, height=min(14, max(3, full_text.count("\n") + 2)))
            detail_box.pack(fill=tk.X, padx=6, pady=(0, 6))
            detail_box.insert("1.0", full_text)
            detail_box.config(state="disabled")
            if isinstance(matched_item, dict) and "imageData" in matched_item:
                ttk.Label(row, text="(image data on this entry not shown here — open it in Browse & Edit to view)",
                          style="Muted.TLabel").pack(anchor="w", padx=6, pady=(0, 4))
        if len(matches) > MAX_SHOWN:
            ttk.Label(
                results_frame,
                text=f"… and {len(matches) - MAX_SHOWN} more match(es), not shown. "
                     "Narrow the search (a more specific term, or key:value) to see the rest.",
                style="Muted.TLabel",
            ).pack(anchor="w", padx=8, pady=(4, 8))

    def open_analysis_search_fullscreen(self):
        """Dedicated maximized window for search — same treatment as
        "⛶ Full Screen" already gives the results view, requested
        separately because the embedded search panel shares cramped
        space with the unlock list and Run Analysis controls on the
        main Analysis tab. This window has its OWN query/scope/case/
        regex widgets and its OWN results frame, but calls the exact
        same run_analysis_search() the embedded panel uses — one
        search implementation, two places to trigger it from."""
        if not self.analysis_unlocked:
            messagebox.showwarning("Warning", "Unlock at least one collection first.")
            return

        win = tk.Toplevel(self.root)
        win.title(" DATA MANAGEMENT SYSTEM — Search Full Screen")
        win.configure(bg=Theme.BG_VOID)
        try:
            win.state("zoomed")
        except tk.TclError:
            win.attributes("-zoomed", True) if hasattr(win, "attributes") else None
        win.transient(self.root)

        def _on_close():
            try:
                self._analysis_fullscreen_windows.remove(win)
            except ValueError:
                pass
            win.destroy()
        win.protocol("WM_DELETE_WINDOW", _on_close)
        # Tracked in the SAME list the results fullscreen window uses —
        # lock_analysis() closes every window in this list on lock, and
        # a fullscreen search window showing decrypted content needs
        # exactly that same close-on-lock treatment, not a separate
        # tracking list that lock_analysis wouldn't know to check.
        self._analysis_fullscreen_windows.append(win)

        top_bar = ttk.Frame(win, padding=(16, 12))
        top_bar.pack(fill=tk.X)
        ttk.Label(top_bar, text=f"Searching {len(self.analysis_unlocked)} unlocked collection(s)",
                  style="Muted.TLabel").pack(side=tk.LEFT)
        ttk.Button(top_bar, text="✕ Close", command=_on_close).pack(side=tk.RIGHT)

        controls = ttk.Frame(win, padding=(16, 0))
        controls.pack(fill=tk.X)

        row1 = ttk.Frame(controls)
        row1.pack(fill=tk.X, pady=(0, 6))
        fs_query_var = tk.StringVar()
        fs_scope_var = tk.StringVar(value="all")
        fs_case_var = tk.BooleanVar(value=False)
        fs_regex_var = tk.BooleanVar(value=False)

        query_entry = ttk.Entry(row1, textvariable=fs_query_var, width=60)
        query_entry.pack(side=tk.LEFT, padx=(0, 8))
        query_entry.focus_set()  # dedicated search window — put the cursor straight in the box

        def _do_search():
            self.run_analysis_search(
                query=fs_query_var.get().strip(),
                scope=fs_scope_var.get(),
                case_sensitive=fs_case_var.get(),
                use_regex=fs_regex_var.get(),
                target_frame=fs_results_frame,
            )

        query_entry.bind("<Return>", lambda e: _do_search())
        ttk.Button(row1, text="Search", command=_do_search).pack(side=tk.LEFT)

        row2 = ttk.Frame(controls)
        row2.pack(fill=tk.X, pady=(0, 10))
        for label, val in (("All fields", "all"), ("Keys only", "keys"), ("Values only", "values")):
            ttk.Radiobutton(row2, text=label, value=val, variable=fs_scope_var).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Checkbutton(row2, text="Case-sensitive", variable=fs_case_var).pack(side=tk.LEFT, padx=(10, 10))
        ttk.Checkbutton(row2, text="Regex", variable=fs_regex_var).pack(side=tk.LEFT)

        results_canvas = tk.Canvas(win, bg=Theme.BG_OBSIDIAN, highlightthickness=0)
        results_vsb = ttk.Scrollbar(win, orient="vertical", command=results_canvas.yview)
        fs_results_frame = ttk.Frame(results_canvas)
        fs_results_frame.bind(
            "<Configure>",
            lambda e: results_canvas.configure(scrollregion=results_canvas.bbox("all"))
        )
        self._make_scrollable_canvas_window(results_canvas, fs_results_frame)
        results_canvas.configure(yscrollcommand=results_vsb.set)
        results_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(16, 0), pady=(0, 16))
        results_vsb.pack(side=tk.RIGHT, fill=tk.Y, pady=(0, 16), padx=(0, 16))
        self._bind_mousewheel_to_canvas(results_canvas)

        win.bind("<Escape>", lambda e: _on_close())

    def run_analysis(self):
        selected = {
            name: row for name, row in self._analysis_collection_rows.items()
            if row["include_var"].get()
        }
        if not selected:
            messagebox.showwarning("Warning", "Check at least one collection above first.")
            return

        not_unlocked = [name for name in selected if name not in self.analysis_unlocked]
        if not_unlocked:
            names_str = ", ".join(COLLECTION_NAME_TO_LABEL.get(n, n) for n in not_unlocked)
            messagebox.showwarning(
                "Not Unlocked",
                f"These checked collections aren't unlocked yet: {names_str}\n\n"
                "Enter each one's password and click its Unlock button first."
            )
            return

        records_by_collection = {
            name: self.analysis_unlocked[name]["records"] for name in selected
        }

        total = sum(len(v) for v in records_by_collection.values())
        if total == 0:
            messagebox.showinfo("Nothing to Analyze", "The unlocked, checked collections have no decrypted records.")
            return

        self.analysis_status_lbl.config(text="Analyzing…")
        self.root.update_idletasks()

        try:
            result = analysis_engine.aggregate_records(records_by_collection, include_raw_values=True)
        except Exception as e:
            log_crash("Analysis aggregation failed", e)
            messagebox.showerror("Analysis Error", f"Something went wrong analyzing the data:\n{e}")
            self.analysis_status_lbl.config(text="")
            return

        # Per-collection schema checks — schema checking is inherently
        # per-collection (a schema describes what ONE category typically
        # looks like), so this re-aggregates each collection on its own
        # rather than reusing the pooled multi-collection `result` above.
        # Cheap: pure-Python aggregation over already-decrypted data
        # already in memory, no I/O involved.
        schema_checks_by_collection = {}
        for coll_name, records in records_by_collection.items():
            try:
                per_coll_result = analysis_engine.aggregate_records({coll_name: records})
                schema_checks_by_collection[coll_name] = analysis_engine.check_collection_schema(
                    coll_name, per_coll_result["fields"])
            except Exception as e:
                log_crash(f"Schema check failed for collection '{coll_name}'", e)
                schema_checks_by_collection[coll_name] = {"has_schema": False, "checks": []}

        # Flatten to a single ordered list for the relationship graph,
        # keeping a parallel list of which collection each index came
        # from — the graph itself is collection-agnostic (a shared value
        # is a shared value regardless of which collection either record
        # is in), but the UI needs to say where each clustered record
        # actually lives.
        flat_records = []
        flat_origins = []  # index-aligned: which collection name each flat_records[i] came from
        for coll_name, records in records_by_collection.items():
            for rec in records:
                flat_records.append(rec)
                flat_origins.append(coll_name)

        try:
            graph_result = analysis_engine.build_record_relationship_graph(flat_records)
        except Exception as e:
            log_crash("Analysis relationship graph failed", e)
            graph_result = None  # don't let a graph-building failure block the rest of the analysis

        # Cached so the "⛶ Full Screen" view can re-render the exact same
        # already-computed results into a maximized window without
        # re-decrypting or re-aggregating anything — this is pure
        # already-in-memory Python data at this point, nothing sensitive
        # is recomputed, just redrawn into a different frame.
        self._last_analysis_args = (result, records_by_collection, graph_result, flat_origins, schema_checks_by_collection)

        self._render_analysis_results(result, records_by_collection, graph_result, flat_origins, schema_checks_by_collection)
        self.analysis_status_lbl.config(text=f"Analyzed {result['total_records']} record(s) across {len(records_by_collection)} collection(s).")

    def open_analysis_fullscreen(self):
        """Pop the current analysis results into their own maximized
        window — same rationale as open_text_fullscreen for the editor:
        the embedded results panel is a fixed-height scrollable area,
        and a long analysis (many fields, several clusters, correlation
        pairs) benefits from real screen space to actually read through
        rather than a small embedded pane. Re-renders the SAME already-
        computed results (cached from the last Run Analysis click) into
        a fresh frame — nothing is re-decrypted or recomputed."""
        if not getattr(self, "_last_analysis_args", None):
            messagebox.showwarning("Warning", "Run an analysis first.")
            return

        win = tk.Toplevel(self.root)
        win.title(" DATA MANAGEMENT SYSTEM — Analysis Full Screen")
        win.configure(bg=Theme.BG_VOID)
        try:
            win.state("zoomed")
        except tk.TclError:
            win.attributes("-zoomed", True) if hasattr(win, "attributes") else None
        win.transient(self.root)

        def _on_close():
            try:
                self._analysis_fullscreen_windows.remove(win)
            except ValueError:
                pass  # already removed (e.g. by lock_analysis) — fine
            win.destroy()

        win.protocol("WM_DELETE_WINDOW", _on_close)
        self._analysis_fullscreen_windows.append(win)

        top_bar = ttk.Frame(win, padding=(16, 12))
        top_bar.pack(fill=tk.X)
        ttk.Label(top_bar, text=self.analysis_status_lbl.cget("text") or "Analysis Results",
                  style="Muted.TLabel").pack(side=tk.LEFT)
        ttk.Button(top_bar, text="✕ Close", command=_on_close).pack(side=tk.RIGHT)

        results_canvas = tk.Canvas(win, bg=Theme.BG_OBSIDIAN, highlightthickness=0)
        results_vsb = ttk.Scrollbar(win, orient="vertical", command=results_canvas.yview)
        results_frame = ttk.Frame(results_canvas)

        results_frame.bind(
            "<Configure>",
            lambda e: results_canvas.configure(scrollregion=results_canvas.bbox("all"))
        )
        self._make_scrollable_canvas_window(results_canvas, results_frame)
        results_canvas.configure(yscrollcommand=results_vsb.set)
        results_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(16, 0), pady=(0, 16))
        results_vsb.pack(side=tk.RIGHT, fill=tk.Y, pady=(0, 16), padx=(0, 16))
        self._bind_mousewheel_to_canvas(results_canvas)

        result, records_by_collection, graph_result, flat_origins, schema_checks_by_collection = self._last_analysis_args
        self._render_analysis_results(
            result, records_by_collection, graph_result, flat_origins, schema_checks_by_collection,
            target_frame=results_frame,
        )

        win.bind("<Escape>", lambda e: _on_close())
        win.bind("<Escape>", lambda e: win.destroy())

    def _clear_analysis_results(self):
        for widget in self.analysis_results_frame.winfo_children():
            widget.destroy()
        self._analysis_placeholder_lbl = ttk.Label(
            self.analysis_results_frame,
            text="No analysis run yet. Unlock at least one collection above, then click \"📊 Run Analysis\".",
            style="Muted.TLabel",
        )
        self._analysis_placeholder_lbl.pack(anchor="w", padx=10, pady=20)
        self.analysis_status_lbl.config(text="")

    def _render_analysis_results(self, result, records_by_collection, graph_result=None, flat_origins=None, schema_checks_by_collection=None, target_frame=None):
        f = target_frame if target_frame is not None else self.analysis_results_frame
        for widget in f.winfo_children():
            widget.destroy()

        # --- Overview ---
        overview = ttk.LabelFrame(f, text="Overview")
        overview.pack(fill=tk.X, padx=6, pady=(6, 10))
        ttk.Label(overview, text=f"Total records analyzed: {result['total_records']}",
                  font=Theme.FONT_UI_BOLD).pack(anchor="w", padx=8, pady=(6, 2))
        for coll_name, count in result["per_collection_counts"].items():
            label = COLLECTION_NAME_TO_LABEL.get(coll_name, coll_name)
            ttk.Label(overview, text=f"  • {label}: {count} record(s)", style="Muted.TLabel").pack(anchor="w", padx=8)
        if result.get("truncated"):
            ttk.Label(
                overview,
                text="⚠ This record set has more distinct fields than can be shown at once — "
                     "results below cover the first 200 fields only.",
                foreground=Theme.WARNING,
            ).pack(anchor="w", padx=8, pady=(4, 0))
        ttk.Label(overview, text="", style="Muted.TLabel").pack(pady=2)  # spacer

        # Per-collection record-count bar chart, if more than one collection
        if len(result["per_collection_counts"]) > 1:
            chart_frame = ttk.LabelFrame(f, text="Records per collection")
            chart_frame.pack(fill=tk.X, padx=6, pady=(0, 10))
            bars = [(COLLECTION_NAME_TO_LABEL.get(k, k), v) for k, v in result["per_collection_counts"].items()]
            self._draw_bar_chart(chart_frame, bars, height=max(120, 34 * len(bars) + 20))

        if schema_checks_by_collection:
            self._render_schema_section(f, schema_checks_by_collection)

        if graph_result is not None and graph_result["clusters"]:
            self._render_relationship_graph_section(f, graph_result, flat_origins, records_by_collection)

        # --- Per-field sections, grouped by type for readability ---
        fields = result["fields"]
        numeric_fields = sorted([k for k, v in fields.items() if v["type"] == "numeric"])
        date_fields = sorted([k for k, v in fields.items() if v["type"] == "date"])
        categorical_fields = sorted([k for k, v in fields.items() if v["type"] == "categorical"])
        text_fields = sorted([k for k, v in fields.items() if v["type"] == "text"])

        if len(numeric_fields) >= 2:
            self._render_correlations_section(f, fields, numeric_fields)
        if numeric_fields:
            self._render_numeric_fields_section(f, fields, numeric_fields, records_by_collection, date_fields)
        if categorical_fields:
            self._render_categorical_fields_section(f, fields, categorical_fields)
        if date_fields:
            self._render_date_fields_section(f, fields, date_fields)
        if text_fields:
            self._render_text_fields_section(f, fields, text_fields)

    def _render_schema_section(self, parent, schema_checks_by_collection):
        """Renders per-collection schema check results. HONESTY
        CONSTRAINT (see analysis_engine.COLLECTION_SCHEMAS docstring):
        only a small number of categories have a real, defensible
        starter schema defined. Every other checked collection reports
        'no schema defined' — collapsed into a single compact line
        rather than one block per un-scheme'd collection, so the
        section isn't dominated by restating the same honest disclaimer
        25+ times when only a couple of categories actually have
        anything to check."""
        scheme_d = {name: c for name, c in schema_checks_by_collection.items() if c["has_schema"]}
        un_scheme_d = [name for name, c in schema_checks_by_collection.items() if not c["has_schema"]]

        if not scheme_d and not un_scheme_d:
            return

        section = ttk.LabelFrame(parent, text="Collection Schema Check (informational)")
        section.pack(fill=tk.X, padx=6, pady=(0, 10))

        ttk.Label(
            section,
            text="Compares each collection's actual fields against a small, minimal starter schema "
                 "for that category, where one exists. This is informational only — it never blocks "
                 "a save or edits your data, and only a few categories have a schema defined at all "
                 "(guessing one for every category would risk flagging real data as \"wrong\" based "
                 "on an assumption that was never actually justified).",
            style="Muted.TLabel", wraplength=900, justify="left",
        ).pack(anchor="w", padx=8, pady=(6, 8))

        for coll_name, check in scheme_d.items():
            label = COLLECTION_NAME_TO_LABEL.get(coll_name, coll_name)
            coll_frame = ttk.Frame(section)
            coll_frame.pack(fill=tk.X, padx=8, pady=(4, 6))
            ttk.Label(coll_frame, text=label, font=Theme.FONT_UI_BOLD).pack(anchor="w")
            for c in check["checks"]:
                if c["status"] == "present_matching":
                    icon, color = "✓", Theme.SUCCESS
                    text = f"{c['field']} — present, {c['observed_type']} ({c['present_count']} record(s))"
                elif c["status"] == "present_type_mismatch":
                    icon, color = "⚠", Theme.WARNING
                    text = (f"{c['field']} — present, but looks like {c['observed_type']} rather than the "
                            f"expected {c['expected_type']} ({c['present_count']} record(s))")
                else:  # absent
                    icon, color = "○", Theme.TEXT_SECONDARY
                    text = f"{c['field']} — not present in any record here (expected {c['expected_type']}: {c['note']})"
                ttk.Label(coll_frame, text=f"  {icon} {text}", foreground=color).pack(anchor="w", padx=8)

        if un_scheme_d:
            names_str = ", ".join(COLLECTION_NAME_TO_LABEL.get(n, n) for n in un_scheme_d)
            ttk.Label(
                section,
                text=f"No schema defined for: {names_str} — showing structure only elsewhere in this "
                     "analysis, no expectations asserted for these categories.",
                style="Muted.TLabel", wraplength=900, justify="left",
            ).pack(anchor="w", padx=8, pady=(2, 8))

    def _render_relationship_graph_section(self, parent, graph_result, flat_origins, records_by_collection):
        """Renders record clusters found by analysis_engine's
        build_record_relationship_graph — real graph theory (an
        inverted index over shared field values, connected via
        union-find), not similarity scoring or anything ML-flavored.
        Deliberately doesn't attempt a node/edge canvas layout (that's
        a much bigger undertaking with real value only once there are
        enough clusters to make positions meaningful) — a structured
        list of clusters, what connects them, and which records are in
        each, is the clearer and more honest representation of "which
        records share an exact value with which other records" than a
        force-directed graph would be for what's fundamentally list
        data, not spatial data."""
        section = ttk.LabelFrame(
            parent,
            text=f"Record Relationships ({len(graph_result['clusters'])} cluster(s), "
                 f"{graph_result['edge_count']} connection(s) found)"
        )
        section.pack(fill=tk.X, padx=6, pady=(0, 10))

        ttk.Label(
            section,
            text="Records connected by sharing an EXACT value in some field — not by similarity or "
                 "AI matching. A value that's too common across the whole record set (e.g. a shared "
                 "category label) is excluded, since it wouldn't mean anything specific. "
                 f"{graph_result['isolated_count']} record(s) share no value with any other record shown here.",
            style="Muted.TLabel", wraplength=900, justify="left",
        ).pack(anchor="w", padx=8, pady=(6, 8))

        MAX_CLUSTERS_SHOWN = 15
        for cluster in graph_result["clusters"][:MAX_CLUSTERS_SHOWN]:
            cluster_frame = ttk.Frame(section, relief="groove", borderwidth=1)
            cluster_frame.pack(fill=tk.X, padx=8, pady=4)

            ttk.Label(
                cluster_frame, text=f"Cluster of {cluster['size']} records",
                font=Theme.FONT_UI_BOLD,
            ).pack(anchor="w", padx=6, pady=(4, 2))

            # What connects this cluster — top shared value(s) with their field(s)
            for sv in cluster["shared_values"][:3]:
                fields_str = ", ".join(sv["field_paths"][:3])
                more_fields = f" (+{len(sv['field_paths']) - 3} more field(s))" if len(sv["field_paths"]) > 3 else ""
                ttk.Label(
                    cluster_frame,
                    text=f"  🔗 shared value \"{sv['value']}\" in: {fields_str}{more_fields}  "
                         f"({len(sv['record_indices'])} of the {cluster['size']} record(s))",
                    style="Muted.TLabel",
                ).pack(anchor="w", padx=12)
            if len(cluster["shared_values"]) > 3:
                ttk.Label(
                    cluster_frame,
                    text=f"  … and {len(cluster['shared_values']) - 3} more shared value(s) in this cluster.",
                    style="Muted.TLabel",
                ).pack(anchor="w", padx=12, pady=(0, 2))

            # Which records, with a short, safe preview (a couple of
            # short field values — never the full decrypted record) and
            # which collection each came from.
            for idx in cluster["record_indices"]:
                coll_name = flat_origins[idx] if flat_origins and idx < len(flat_origins) else "?"
                coll_label = COLLECTION_NAME_TO_LABEL.get(coll_name, coll_name)
                rec = self._flat_record_at_global_index(idx, flat_origins, records_by_collection)
                preview = self._short_record_preview(rec)
                ttk.Label(
                    cluster_frame, text=f"    • [{coll_label}] {preview}", style="Muted.TLabel",
                ).pack(anchor="w", padx=6, pady=1)

            ttk.Label(cluster_frame, text="", style="Muted.TLabel").pack(pady=2)  # spacer

        if len(graph_result["clusters"]) > MAX_CLUSTERS_SHOWN:
            ttk.Label(
                section,
                text=f"… and {len(graph_result['clusters']) - MAX_CLUSTERS_SHOWN} more cluster(s), not shown "
                     "(largest clusters are shown first).",
                style="Muted.TLabel",
            ).pack(anchor="w", padx=8, pady=(2, 6))

    def _flat_record_at_global_index(self, idx, flat_origins, records_by_collection):
        """Recovers the actual record dict at position `idx` in the same
        flattened ordering run_analysis built (collection-by-collection,
        in records_by_collection's iteration order, records in each
        collection's own list order) — rebuilding the same flat list
        here rather than passing the whole thing through graph_result
        keeps the graph result itself free of the actual decrypted
        content, which stays exactly where it already lived."""
        pos = 0
        for records in records_by_collection.values():
            if idx < pos + len(records):
                return records[idx - pos]
            pos += len(records)
        return None

    def _short_record_preview(self, rec, max_fields=2, max_len=40):
        """A short, safe preview of a record for the relationship graph
        view — a couple of short field values, never the full decrypted
        record. Prefers short string/number leaf values (skips anything
        that looks like a large blob, e.g. base64 image data) so the
        preview stays genuinely short and useful for recognizing which
        record this is, not a wall of text."""
        if not isinstance(rec, dict):
            return "(unreadable record)"
        try:
            flat = dict(analysis_engine.flatten_record(rec))
        except Exception:
            return "(unreadable record)"

        parts = []
        for path, val in flat.items():
            if len(parts) >= max_fields:
                break
            if isinstance(val, bool) or val is None:
                continue
            if isinstance(val, (int, float)):
                parts.append(f"{path}={val}")
            elif isinstance(val, str) and 0 < len(val) <= 80:
                # Skip fields that look like embedded image/binary data
                # rather than human-readable content.
                if path.lower() in ("imagedata",) or val.startswith("data:image"):
                    continue
                shown = val if len(val) <= max_len else val[:max_len - 1] + "…"
                parts.append(f"{path}={shown}")
        return ", ".join(parts) if parts else "(no short preview available)"

    def _render_correlations_section(self, parent, fields, numeric_fields):
        """Shows pairwise Pearson correlation for every pair of numeric
        fields where it's computable. Deliberately only rendered when
        there are 2+ numeric fields (nothing to correlate with just
        one), and only shows pairs correlate_all_numeric_fields actually
        returned — undefined pairs (constant field, insufficient data)
        are already excluded by the engine rather than shown as a
        misleading 0.0."""
        field_values = {
            path: fields[path].get("raw_values", [])
            for path in numeric_fields
        }
        pairs = analysis_engine.correlate_all_numeric_fields(field_values)
        if not pairs:
            return

        section = ttk.LabelFrame(parent, text=f"Correlations ({len(pairs)} pair(s))")
        section.pack(fill=tk.X, padx=6, pady=(0, 10))

        ttk.Label(
            section,
            text="Pearson correlation between numeric fields — a standard statistic, "
                 "not a machine-learning output. Correlation is NOT causation: a "
                 "relationship here doesn't mean one field affects the other, only "
                 "that they tend to move together (or apart).",
            style="Muted.TLabel", wraplength=900, justify="left",
        ).pack(anchor="w", padx=8, pady=(6, 8))

        # Show the strongest relationships first; cap the list so an
        # enormous field set doesn't produce hundreds of rows — the
        # pairs themselves are already sorted by |r| descending, so
        # capping here means "show the strongest ones," not an
        # arbitrary or hidden filter.
        MAX_SHOWN = 25
        for a, b, r in pairs[:MAX_SHOWN]:
            row = ttk.Frame(section)
            row.pack(fill=tk.X, padx=8, pady=3)
            strength = "very weak" if abs(r) < 0.3 else "weak" if abs(r) < 0.5 else \
                       "moderate" if abs(r) < 0.7 else "strong" if abs(r) < 0.9 else "very strong"
            direction = "positive" if r > 0 else "negative"
            color = Theme.SUCCESS if abs(r) >= 0.7 else Theme.TEXT_PRIMARY if abs(r) >= 0.3 else Theme.TEXT_SECONDARY
            ttk.Label(row, text=f"{a}  ↔  {b}", font=Theme.FONT_UI_BOLD).pack(side=tk.LEFT)
            ttk.Label(row, text=f"  r = {r:+.3f}  ({strength} {direction})",
                      foreground=color).pack(side=tk.LEFT)
        if len(pairs) > MAX_SHOWN:
            ttk.Label(section, text=f"… and {len(pairs) - MAX_SHOWN} more pair(s), not shown.",
                      style="Muted.TLabel").pack(anchor="w", padx=8, pady=(2, 6))

    def _render_numeric_fields_section(self, parent, fields, numeric_fields, records_by_collection, date_fields):
        section = ttk.LabelFrame(parent, text=f"Numeric fields ({len(numeric_fields)})")
        section.pack(fill=tk.X, padx=6, pady=(0, 10))

        for path in numeric_fields:
            entry = fields[path]
            row = ttk.Frame(section)
            row.pack(fill=tk.X, padx=8, pady=6)
            ttk.Label(row, text=path, font=Theme.FONT_UI_BOLD).pack(anchor="w")
            stats_text = (
                f"count={entry['count']}, missing={entry['missing']}, "
                f"min={self._fmt_num(entry.get('min'))}, max={self._fmt_num(entry.get('max'))}, "
                f"mean={self._fmt_num(entry.get('mean'))}, median={self._fmt_num(entry.get('median'))}"
            )
            if "stdev" in entry:
                stats_text += f", stdev={self._fmt_num(entry['stdev'])}"
            ttk.Label(row, text=stats_text, style="Muted.TLabel").pack(anchor="w")

            # Outlier detection (IQR method — see analysis_engine's
            # find_outliers_iqr docstring for why this specific,
            # standard, explainable convention rather than a tuned
            # threshold). Only shown when there ARE outliers — an empty
            # "0 outliers found" line for most fields would be noise.
            outlier_result = analysis_engine.find_outliers_iqr(
                entry.get("raw_values", []), field_path=path)
            if outlier_result and outlier_result["outlier_count"] > 0:
                oc = outlier_result["outlier_count"]
                tc = outlier_result["total_count"]
                sample_vals = ", ".join(self._fmt_num(v) for _, v in outlier_result["outliers"][:5])
                more = f" (+{oc - 5} more)" if oc > 5 else ""
                outlier_lbl = ttk.Label(
                    row,
                    text=f"⚠ {oc} of {tc} value(s) fall outside the typical range "
                         f"(IQR method): {sample_vals}{more}",
                    foreground=Theme.WARNING,
                )
                outlier_lbl.pack(anchor="w", pady=(2, 0))

            # If there's a usable date field to pair this numeric field
            # against, offer a trend chart + basic projection. Prefers a
            # date field literally named similarly, but falls back to
            # ANY available date field — the pairing is a convenience,
            # not a claim that the two fields are causally related.
            if date_fields:
                trend_btn = ttk.Button(
                    row, text="📈 Show trend & basic projection",
                    command=lambda p=path, dfs=date_fields: self._show_trend_chart(
                        parent, p, dfs, records_by_collection)
                )
                trend_btn.pack(anchor="w", pady=(4, 0))

    def _show_trend_chart(self, parent, numeric_path, date_fields, records_by_collection):
        """Builds a small dialog picking which date field to use as the
        x-axis (if more than one is available), then draws the trend +
        projection chart."""
        if len(date_fields) == 1:
            self._render_trend_chart_window(numeric_path, date_fields[0], records_by_collection)
            return

        picker = tk.Toplevel(self.root)
        picker.title("Pick a date field for the x-axis")
        picker.configure(bg=Theme.BG_OBSIDIAN)
        ttk.Label(picker, text=f"Which date field should pair with '{numeric_path}'?",
                  padding=12).pack()
        for df in date_fields:
            ttk.Button(
                picker, text=df,
                command=lambda d=df: (picker.destroy(),
                                       self._render_trend_chart_window(numeric_path, d, records_by_collection))
            ).pack(fill=tk.X, padx=20, pady=4)
        ttk.Button(picker, text="Cancel", command=picker.destroy).pack(pady=(8, 12))

    def _render_trend_chart_window(self, numeric_path, date_path, records_by_collection):
        win = tk.Toplevel(self.root)
        win.title(f"Trend: {numeric_path} over {date_path}")
        win.configure(bg=Theme.BG_OBSIDIAN)
        win.geometry("760x520")

        ttk.Label(
            win, text=f"{numeric_path}  vs.  {date_path}",
            font=Theme.FONT_HEADER, padding=(12, 12, 12, 4)
        ).pack(anchor="w")

        # Gather (date, numeric) pairs across ALL selected collections'
        # records — flatten each record the same way aggregate_records
        # does, so nested field paths (e.g. "history[0].amount") work
        # here too.
        points = []
        for records in records_by_collection.values():
            for rec in records:
                if not isinstance(rec, dict):
                    continue
                flat = dict(analysis_engine.flatten_record(rec))
                raw_date = flat.get(date_path)
                raw_num = flat.get(numeric_path)
                dt = analysis_engine.try_parse_date(raw_date)
                num = analysis_engine.try_parse_number(raw_num)
                if dt is not None and num is not None:
                    points.append((dt, num))

        if len(points) < 2:
            ttk.Label(
                win, text="Not enough paired (date, number) values to chart a trend.",
                style="Muted.TLabel", padding=12
            ).pack()
            return

        points.sort(key=lambda p: p[0])
        xs_days = [analysis_engine.date_to_ordinal_days(dt) for dt, _ in points]
        ys = [num for _, num in points]

        proj = analysis_engine.linear_projection(xs_days, ys, steps_ahead=3)

        disclaimer_text = (
            "This is a simple straight-line projection from the data shown — "
            "not a forecast, and it carries no accuracy guarantee. "
            "Treat it as \"if this trend continued in a straight line,\" nothing more."
        )
        if proj is not None:
            r_squared = proj[2]
            # R² is shown right next to the disclaimer specifically so the
            # projection can never be read on its own without also seeing
            # how well the line actually fits the real data — a low R²
            # here means the "trend" is closer to scatter than a real
            # pattern, which is exactly the honesty check this exists for.
            fit_quality = "very weak" if r_squared < 0.3 else "weak" if r_squared < 0.5 else \
                          "moderate" if r_squared < 0.7 else "strong" if r_squared < 0.9 else "very strong"
            disclaimer_text += f"\n\nLine fit: R² = {r_squared:.3f} ({fit_quality}) — how much of the real data's variation this straight line actually explains, 0 = none, 1 = perfect fit."

        disclaimer = ttk.Label(
            win, text=disclaimer_text,
            style="Muted.TLabel", wraplength=720, justify="left", padding=(12, 0, 12, 8),
        )
        disclaimer.pack(anchor="w")

        chart_container = ttk.Frame(win)
        chart_container.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 12))
        self._draw_line_chart(chart_container, points, proj, height=380)

    def _render_categorical_fields_section(self, parent, fields, categorical_fields):
        section = ttk.LabelFrame(parent, text=f"Categorical fields ({len(categorical_fields)})")
        section.pack(fill=tk.X, padx=6, pady=(0, 10))

        for path in categorical_fields:
            entry = fields[path]
            row = ttk.Frame(section)
            row.pack(fill=tk.X, padx=8, pady=6)
            header_row = ttk.Frame(row)
            header_row.pack(fill=tk.X)
            ttk.Label(header_row, text=f"{path}  ({entry['distinct_count']} distinct values, {entry['count']} total)",
                      font=Theme.FONT_UI_BOLD).pack(side=tk.LEFT)
            if entry["distinct_count"] > 10:
                # Only offer the "view all values" button when there's
                # actually more to see than the top-10 chart already
                # shows inline — e.g. "gender" (2-3 values) never needs
                # this, "occupation" (dozens of distinct titles) does.
                ttk.Button(
                    header_row, text="📊 View full distribution",
                    command=lambda p=path, e=entry: self._show_full_categorical_chart(p, e),
                ).pack(side=tk.LEFT, padx=(10, 0))
            top_values = entry["top_values"]
            self._draw_bar_chart(row, top_values, height=max(90, 26 * len(top_values) + 20))
            if entry["distinct_count"] > len(top_values):
                ttk.Label(
                    row, text=f"Showing top {len(top_values)} of {entry['distinct_count']} distinct values.",
                    style="Muted.TLabel",
                ).pack(anchor="w", pady=(2, 0))

    def _show_full_categorical_chart(self, field_path, entry):
        """Standalone window with the FULL value distribution for one
        categorical field — not capped at the top-10 the inline chart
        shows. Uses the field's raw_values directly (already collected
        by aggregate_records' include_raw_values=True) rather than the
        capped top_values list, so a field like "occupation" with many
        distinct values is actually fully visible, not silently
        truncated the way the inline summary chart is."""
        raw_values = entry.get("raw_values", [])
        counts = Counter(str(v) for v in raw_values if v is not None and v != "")
        if not counts:
            messagebox.showinfo("No Data", f"No values available for '{field_path}'.")
            return
        all_values_sorted = counts.most_common()  # every distinct value, not just top 10

        win = tk.Toplevel(self.root)
        win.title(f"Data Vault — {field_path} distribution")
        win.configure(bg=Theme.BG_VOID)
        try:
            win.state("zoomed")
        except tk.TclError:
            win.attributes("-zoomed", True) if hasattr(win, "attributes") else None
        win.transient(self.root)

        def _on_close():
            try:
                self._analysis_fullscreen_windows.remove(win)
            except ValueError:
                pass
            win.destroy()
        win.protocol("WM_DELETE_WINDOW", _on_close)
        win.bind("<Escape>", lambda e: _on_close())
        self._analysis_fullscreen_windows.append(win)

        top_bar = ttk.Frame(win, padding=(16, 12))
        top_bar.pack(fill=tk.X)
        ttk.Label(
            top_bar, text=f"{field_path} — {len(all_values_sorted)} distinct value(s), "
                          f"{sum(counts.values())} total observation(s)",
            style="Muted.TLabel",
        ).pack(side=tk.LEFT)
        ttk.Button(top_bar, text="✕ Close", command=_on_close).pack(side=tk.RIGHT)

        chart_canvas = tk.Canvas(win, bg=Theme.BG_OBSIDIAN, highlightthickness=0)
        chart_vsb = ttk.Scrollbar(win, orient="vertical", command=chart_canvas.yview)
        chart_frame = ttk.Frame(chart_canvas)
        chart_frame.bind(
            "<Configure>",
            lambda e: chart_canvas.configure(scrollregion=chart_canvas.bbox("all"))
        )
        self._make_scrollable_canvas_window(chart_canvas, chart_frame)
        chart_canvas.configure(yscrollcommand=chart_vsb.set)
        chart_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(16, 0), pady=(0, 16))
        chart_vsb.pack(side=tk.RIGHT, fill=tk.Y, pady=(0, 16), padx=(0, 16))
        self._bind_mousewheel_to_canvas(chart_canvas)

        self._draw_bar_chart(chart_frame, all_values_sorted, height=max(200, 26 * len(all_values_sorted) + 20))

    def _render_date_fields_section(self, parent, fields, date_fields):
        section = ttk.LabelFrame(parent, text=f"Date fields ({len(date_fields)})")
        section.pack(fill=tk.X, padx=6, pady=(0, 10))
        for path in date_fields:
            entry = fields[path]
            row = ttk.Frame(section)
            row.pack(fill=tk.X, padx=8, pady=4)
            earliest = fmt_dt(entry["earliest"]) if entry.get("earliest") else "—"
            latest = fmt_dt(entry["latest"]) if entry.get("latest") else "—"
            ttk.Label(
                row, text=f"{path}:  {entry['count']} value(s), range {earliest} → {latest}",
            ).pack(anchor="w")

    def _render_text_fields_section(self, parent, fields, text_fields):
        section = ttk.LabelFrame(parent, text=f"Text / free-form fields ({len(text_fields)})")
        section.pack(fill=tk.X, padx=6, pady=(0, 10))
        summary = ", ".join(text_fields[:30])
        if len(text_fields) > 30:
            summary += f", … and {len(text_fields) - 30} more"
        ttk.Label(section, text=summary, style="Muted.TLabel", wraplength=900, justify="left").pack(
            anchor="w", padx=8, pady=6)

    @staticmethod
    def _fmt_num(n):
        if n is None:
            return "—"
        if abs(n) >= 1000:
            return f"{n:,.2f}"
        return f"{n:.2f}"

    def _draw_bar_chart(self, parent, label_value_pairs, height=160):
        """label_value_pairs: list of (label, numeric_value) tuples,
        already in the order they should be drawn. Draws a horizontal
        bar chart on a plain tk.Canvas — no external charting library —
        using the app's existing Theme colors."""
        if not label_value_pairs:
            return
        canvas = tk.Canvas(parent, bg=Theme.BG_INSET, height=height, highlightthickness=0)
        canvas.pack(fill=tk.X, padx=4, pady=4)

        max_val = max(v for _, v in label_value_pairs) or 1
        label_col_w = 160
        bar_area_pad = 20

        def _redraw(event=None):
            canvas.delete("all")
            w = canvas.winfo_width()
            if w <= 1:
                w = 600  # not yet laid out — draw with a reasonable default
            bar_max_w = max(20, w - label_col_w - bar_area_pad)
            row_h = height / max(1, len(label_value_pairs))
            for i, (label, val) in enumerate(label_value_pairs):
                y = i * row_h + row_h / 2
                bar_w = (val / max_val) * bar_max_w if max_val else 0
                display_label = label if len(str(label)) <= 22 else str(label)[:19] + "…"
                canvas.create_text(8, y, text=display_label, anchor="w",
                                    fill=Theme.TEXT_SECONDARY, font=Theme.FONT_UI)
                canvas.create_rectangle(
                    label_col_w, y - row_h * 0.3, label_col_w + bar_w, y + row_h * 0.3,
                    fill=Theme.EMBER, outline="")
                canvas.create_text(label_col_w + bar_w + 6, y, text=str(val), anchor="w",
                                    fill=Theme.TEXT_PRIMARY, font=Theme.FONT_UI)

        canvas.bind("<Configure>", _redraw)
        self.root.after(50, _redraw)  # initial draw once real width is known

    def _draw_line_chart(self, parent, points, projection, height=380):
        """points: sorted list of (datetime, float) tuples (real data).
        projection: (slope, intercept, [(x_days, y), ...]) from
        analysis_engine.linear_projection, or None. Draws a simple line
        chart with the real data as a solid line and the projected
        continuation as a dashed line in a different color, clearly
        distinguishable and separately labeled in a legend."""
        canvas = tk.Canvas(parent, bg=Theme.BG_INSET, height=height, highlightthickness=0)
        canvas.pack(fill=tk.BOTH, expand=True)

        xs_days = [analysis_engine.date_to_ordinal_days(dt) for dt, _ in points]
        ys = [v for _, v in points]
        all_xs = list(xs_days)
        all_ys = list(ys)
        if projection is not None:
            _, _, _, proj_points = projection
            all_xs += [p[0] for p in proj_points]
            all_ys += [p[1] for p in proj_points]

        min_x, max_x = min(all_xs), max(all_xs)
        min_y, max_y = min(all_ys), max(all_ys)
        if max_x == min_x:
            max_x = min_x + 1
        if max_y == min_y:
            max_y = min_y + 1 if min_y == 0 else min_y * 1.1

        pad_left, pad_right, pad_top, pad_bottom = 60, 30, 20, 40

        def _to_canvas_xy(x, y, w, h):
            cx = pad_left + (x - min_x) / (max_x - min_x) * (w - pad_left - pad_right)
            cy = h - pad_bottom - (y - min_y) / (max_y - min_y) * (h - pad_top - pad_bottom)
            return cx, cy

        def _redraw(event=None):
            canvas.delete("all")
            w = canvas.winfo_width() or 700
            h = canvas.winfo_height() or height

            # Axes
            canvas.create_line(pad_left, h - pad_bottom, w - pad_right, h - pad_bottom, fill=Theme.BORDER_LIGHT)
            canvas.create_line(pad_left, pad_top, pad_left, h - pad_bottom, fill=Theme.BORDER_LIGHT)

            # Y-axis min/max labels
            canvas.create_text(pad_left - 8, h - pad_bottom, text=self._fmt_num(min_y),
                                anchor="e", fill=Theme.TEXT_SECONDARY, font=Theme.FONT_STATUS)
            canvas.create_text(pad_left - 8, pad_top, text=self._fmt_num(max_y),
                                anchor="e", fill=Theme.TEXT_SECONDARY, font=Theme.FONT_STATUS)

            # Real-data line (solid, ember)
            coords = []
            for x, y in zip(xs_days, ys):
                cx, cy = _to_canvas_xy(x, y, w, h)
                coords.extend([cx, cy])
            if len(coords) >= 4:
                canvas.create_line(*coords, fill=Theme.EMBER_BRIGHT, width=2, smooth=False)
            for x, y in zip(xs_days, ys):
                cx, cy = _to_canvas_xy(x, y, w, h)
                canvas.create_oval(cx - 3, cy - 3, cx + 3, cy + 3, fill=Theme.EMBER_BRIGHT, outline="")

            # Projected continuation (dashed, muted crimson) — connects
            # from the LAST real point so it visually reads as a
            # continuation, not a disconnected second series.
            if projection is not None:
                _, _, _, proj_points = projection
                last_real_x, last_real_y = xs_days[-1], ys[-1]
                proj_coords = []
                lx, ly = _to_canvas_xy(last_real_x, last_real_y, w, h)
                proj_coords.extend([lx, ly])
                for px, py in proj_points:
                    cx, cy = _to_canvas_xy(px, py, w, h)
                    proj_coords.extend([cx, cy])
                if len(proj_coords) >= 4:
                    canvas.create_line(*proj_coords, fill=Theme.CRIMSON_BRIGHT, width=2, dash=(6, 4))
                for px, py in proj_points:
                    cx, cy = _to_canvas_xy(px, py, w, h)
                    canvas.create_oval(cx - 3, cy - 3, cx + 3, cy + 3, outline=Theme.CRIMSON_BRIGHT, width=2)

            # Legend
            legend_y = pad_top - 6
            canvas.create_line(w - 220, legend_y, w - 200, legend_y, fill=Theme.EMBER_BRIGHT, width=2)
            canvas.create_text(w - 195, legend_y, text="actual data", anchor="w",
                                fill=Theme.TEXT_SECONDARY, font=Theme.FONT_STATUS)
            if projection is not None:
                canvas.create_line(w - 220, legend_y + 16, w - 200, legend_y + 16,
                                    fill=Theme.CRIMSON_BRIGHT, width=2, dash=(6, 4))
                canvas.create_text(w - 195, legend_y + 16, text="basic projection", anchor="w",
                                    fill=Theme.TEXT_SECONDARY, font=Theme.FONT_STATUS)

        canvas.bind("<Configure>", _redraw)
        self.root.after(50, _redraw)

    def copy_editor_json(self):
        data = self.editor_text.get("1.0", tk.END).strip()
        if not data:
            messagebox.showwarning("Warning", "No JSON data to copy!")
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(data)
            self.set_status("Editor JSON copied to clipboard!", "success")
        except tk.TclError as e:
            messagebox.showerror("Clipboard Error", f"Could not access the system clipboard:\n{e}")
            self.set_status("Clipboard copy failed.", "error")

    def open_text_fullscreen(self):
        """Pop the current editor JSON out into its own large, maximized
        window — a clean, distraction-free way to read a long record when
        the embedded editor panel feels too small or cramped. If the record
        has an image (e.g. a passport-size photo), it's shown alongside the
        text at a proper readable size, not squeezed into a tiny thumbnail."""
        content = self.editor_text.get("1.0", tk.END)
        if not content.strip():
            messagebox.showwarning("Warning", "Nothing to show — select a record first.")
            return

        parsed = None
        has_image = False
        try:
            parsed = json.loads(content)
            has_image = self._has_image_field(parsed)
        except json.JSONDecodeError:
            pass  # not valid JSON right now — just show raw text, no image

        win = tk.Toplevel(self.root)
        win.title(" DATA MANAGEMENT SYSTEM — Full Screen View")
        win.configure(bg=Theme.BG_VOID)
        try:
            win.state("zoomed")  # Windows/most Linux WMs
        except tk.TclError:
            win.attributes("-zoomed", True) if hasattr(win, "attributes") else None
        win.transient(self.root)

        top_bar = ttk.Frame(win, padding=(16, 12))
        top_bar.pack(fill=tk.X)
        ttk.Label(top_bar, text=self.editor_meta_lbl.cget("text") or "Full Screen View",
                  style="Muted.TLabel").pack(side=tk.LEFT)

        # Body: split into text (left) + image (right) when there's an
        # image to show; text-only fills the whole width otherwise.
        body = ttk.PanedWindow(win, orient=tk.HORIZONTAL)
        body.pack(fill=tk.BOTH, expand=True, padx=16, pady=(0, 4))

        text_pane = ttk.Frame(body)
        body.add(text_pane, weight=3 if has_image else 1)

        text_zoom_pct = {"v": 150}  # start larger by default since this view is meant for reading
        text_widget = styled_text_widget(text_pane, height=10, font=(Theme.FONT_MONO[0], 15))
        text_widget.pack(fill=tk.BOTH, expand=True)
        text_widget.insert("1.0", content)
        text_widget.config(state="disabled")  # read-only viewer, editing stays in the main panel

        def apply_text_zoom(delta):
            text_zoom_pct["v"] = max(60, min(400, text_zoom_pct["v"] + delta))
            new_size = max(8, round(Theme.FONT_MONO[1] * text_zoom_pct["v"] / 100))
            text_widget.configure(font=(Theme.FONT_MONO[0], new_size))
            text_zoom_lbl.config(text=f"{text_zoom_pct['v']}%")

        image_zoom_pct = {"v": 100}
        image_pane = None
        image_inner = None
        if has_image:
            # Generous starting size — enough to clearly read a passport-style
            # photo, not a cramped thumbnail. Grows further with zoom.
            image_pane = ttk.LabelFrame(body, text="Image")
            body.add(image_pane, weight=2)
            image_inner = ttk.Frame(image_pane)
            image_inner.pack(fill=tk.BOTH, expand=True)

            def render_image():
                scale = image_zoom_pct["v"] / 100.0
                self._render_image_into(image_inner, parsed, password=self.session_password,
                                         max_w=int(420 * scale), max_h=int(560 * scale))

            def apply_image_zoom(delta):
                image_zoom_pct["v"] = max(50, min(300, image_zoom_pct["v"] + delta))
                image_zoom_lbl.config(text=f"{image_zoom_pct['v']}%")
                render_image()

            render_image()

        bottom_bar = ttk.Frame(win, padding=(16, 0, 16, 14))
        bottom_bar.pack(fill=tk.X)

        ttk.Label(bottom_bar, text="Text zoom:", style="Muted.TLabel").pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(bottom_bar, text="A-", width=4, command=lambda: apply_text_zoom(-15)).pack(side=tk.LEFT, padx=2)
        ttk.Button(bottom_bar, text="A+", width=4, command=lambda: apply_text_zoom(15)).pack(side=tk.LEFT, padx=2)
        text_zoom_lbl = ttk.Label(bottom_bar, text=f"{text_zoom_pct['v']}%", style="Muted.TLabel", width=6)
        text_zoom_lbl.pack(side=tk.LEFT, padx=(2, 16))

        if has_image:
            ttk.Label(bottom_bar, text="Image zoom:", style="Muted.TLabel").pack(side=tk.LEFT, padx=(0, 4))
            ttk.Button(bottom_bar, text="🔍-", width=4, command=lambda: apply_image_zoom(-15)).pack(side=tk.LEFT, padx=2)
            ttk.Button(bottom_bar, text="🔍+", width=4, command=lambda: apply_image_zoom(15)).pack(side=tk.LEFT, padx=2)
            image_zoom_lbl = ttk.Label(bottom_bar, text=f"{image_zoom_pct['v']}%", style="Muted.TLabel", width=6)
            image_zoom_lbl.pack(side=tk.LEFT, padx=(2, 16))

        def copy_content_safe():
            try:
                self.root.clipboard_clear()
                self.root.clipboard_append(content)
                self.set_status("Copied to clipboard!", "success")
            except tk.TclError as e:
                messagebox.showerror("Clipboard Error", f"Could not access the system clipboard:\n{e}")

        ttk.Button(bottom_bar, text="📋 Copy JSON", command=copy_content_safe).pack(side=tk.LEFT, padx=6)
        ttk.Button(bottom_bar, text="Close", style="Ember.TButton",
                   command=win.destroy).pack(side=tk.RIGHT)

        apply_text_zoom(0)  # apply initial 150% size
        win.bind("<Escape>", lambda e: win.destroy())
        win.focus_force()

    def save_image_from_editor(self):
        data = self.editor_text.get("1.0", tk.END).strip()
        if not data:
            messagebox.showwarning("Warning", "No JSON data in editor.")
            return
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError:
            messagebox.showerror("Error", "Editor content is not valid JSON.")
            return
        self._save_record_image_to_disk(parsed)

    def add_image_to_editor(self):
        """Pick an image file and inject it into the JSON currently in the
        editor — either embedded as Base64 (imageData) or uploaded to
        Cloudinary (imageCloudUrl + friends), per the 'Image storage'
        picker above. Does not save to MongoDB by itself — use 'Update
        in Place' after."""
        data = self.editor_text.get("1.0", tk.END).strip()
        if not data:
            messagebox.showwarning("Warning", "Select or type a record in the editor first.")
            return
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError as e:
            messagebox.showerror("Invalid JSON", f"Editor content is not valid JSON:\n{e}")
            return
        if not isinstance(parsed, dict):
            messagebox.showwarning("Warning", "Editor content must be a JSON object to attach an image to it.")
            return

        file_path = filedialog.askopenfilename(
            title="Select Image to Add to This Record",
            filetypes=[("Image Files", "*.png *.jpg *.jpeg *.gif *.bmp"), ("All Files", "*.*")]
        )
        if not file_path:
            return

        try:
            file_name = os.path.basename(file_path)
            file_ext = file_name.split('.')[-1].lower()
            file_size = os.path.getsize(file_path)

            if file_size > 10 * 1024 * 1024:
                messagebox.showerror("Size Error", "Image is too large. Maximum size is 10MB.")
                return

            replacing = self._has_image_field(parsed)
            with open(file_path, "rb") as img_file:
                img_bytes = img_file.read()
        except Exception as e:
            messagebox.showerror("Error", f"Failed to add image:\n{str(e)}")
            self.set_status("Error adding image.", "error")
            return

        parsed["imageName"] = file_name
        parsed["imageType"] = file_ext
        parsed["imageSizeBytes"] = file_size
        # Clear stale fields from whichever storage mode isn't being used
        # this time, so a record never ends up with both an embedded
        # copy AND leftover Cloudinary fields pointing at an old upload.
        for stale_key in ("imageData", "imageStorage", "imageCloudUrl", "imageCloudPublicId",
                           "imageCloudResourceType", "imageEncrypted"):
            parsed.pop(stale_key, None)

        def write_back_and_refresh():
            pretty = json.dumps(parsed, indent=4, ensure_ascii=False)
            self.editor_text.config(state="normal")
            self.editor_text.delete("1.0", tk.END)
            self.editor_text.insert("1.0", pretty)

            self._refresh_image_preview_from_editor_text()

            verb = "replaced" if replacing else "added"
            self.set_status(f"Image {verb} in editor — click 'Update in Place' to save.", "success")
            messagebox.showinfo(
                "Image Added",
                f"Image {verb} in the editor.\n\nThis is not saved yet — click "
                "'💾 Update in Place' to write it to the record."
            )

        if self.image_storage_mode.get() == "cloudinary":
            self._upload_image_to_cloudinary(img_bytes, parsed, write_back_and_refresh)
        else:
            parsed["imageData"] = base64.b64encode(img_bytes).decode('utf-8')
            write_back_and_refresh()

    def _refresh_image_preview_from_editor_text(self):
        """Re-render the image preview panel from whatever JSON is currently
        in the editor, honoring the current image zoom level. Safe to call
        after loading a record, adding an image, or changing zoom.

        The panel is only packed (i.e. takes up any layout space at all)
        when the record actually has an image — otherwise it's fully
        unpacked so it can never crowd out the text box above it."""
        for child in self.image_preview_frame.winfo_children():
            child.destroy()

        data = self.editor_text.get("1.0", tk.END).strip()
        parsed = None
        if data:
            try:
                parsed = json.loads(data)
            except json.JSONDecodeError:
                parsed = None

        has_image = self._has_image_field(parsed)
        if not has_image:
            if self._image_preview_visible:
                self.image_preview_frame.pack_forget()
                self._image_preview_visible = False
            return

        if not self._image_preview_visible:
            self.image_preview_frame.pack(fill=tk.X, side=tk.BOTTOM, pady=(10, 0))
            self._image_preview_visible = True

        scale = self._image_zoom_pct / 100.0
        w = max(80, int(self._base_image_max_w * scale))
        h = max(60, int(self._base_image_max_h * scale))
        self._render_image_into(self.image_preview_frame, parsed, password=self.session_password, max_w=w, max_h=h)

    # ----------------- ZOOM CONTROLS -----------------
    ZOOM_MIN_PCT = 50
    ZOOM_MAX_PCT = 250
    ZOOM_STEP_PCT = 15

    def zoom_text_in(self):
        self._set_text_zoom(self._text_zoom_pct + self.ZOOM_STEP_PCT)

    def zoom_text_out(self):
        self._set_text_zoom(self._text_zoom_pct - self.ZOOM_STEP_PCT)

    def _set_text_zoom(self, pct):
        pct = max(self.ZOOM_MIN_PCT, min(self.ZOOM_MAX_PCT, pct))
        self._text_zoom_pct = pct
        new_size = max(6, round(self._base_editor_font_size * pct / 100))
        family = Theme.FONT_MONO[0]
        self.editor_text.configure(font=(family, new_size))
        self.text_zoom_lbl.config(text=f"{pct}%")

    def zoom_image_in(self):
        self._set_image_zoom(self._image_zoom_pct + self.ZOOM_STEP_PCT)

    def zoom_image_out(self):
        self._set_image_zoom(self._image_zoom_pct - self.ZOOM_STEP_PCT)

    def _set_image_zoom(self, pct):
        pct = max(self.ZOOM_MIN_PCT, min(self.ZOOM_MAX_PCT, pct))
        self._image_zoom_pct = pct
        self.image_zoom_lbl.config(text=f"{pct}%")
        # Grow the reserved panel height along with zoom, but never past a
        # hard cap — this is what previously let the panel balloon large
        # enough to squeeze the text box down to nothing.
        scale = pct / 100.0
        panel_h = min(self._IMAGE_PANEL_MAX_H, max(260, int((self._base_image_max_h + 40) * scale)))
        self.image_preview_frame.configure(height=panel_h)
        self._refresh_image_preview_from_editor_text()


if __name__ == "__main__":
    print("[data_vault_converter] Starting…")

    try:
        root = tk.Tk()
    except tk.TclError as e:
        print(
            "\n[ERROR] Could not open a GUI window.\n"
            f"  Details: {e}\n\n"
            "This usually means the app is running somewhere without a display —\n"
            "common with some IDE 'Run' configurations (remote/SSH interpreters,\n"
            "headless containers, or WSL without an X server).\n\n"
            "Try instead:\n"
            "  1. Run it from a normal terminal on your desktop:\n"
            "       python3 data_vault_converter.py\n"
            "  2. If using an IDE, check its Run/Debug config isn't targeting a\n"
            "     remote or headless Python interpreter.\n"
            "  3. On WSL, install an X server (e.g. VcXsrv) or use 'wsl --version'\n"
            "     WSLg support, and make sure $DISPLAY is set.\n"
        )
        raise SystemExit(1)

    print("[data_vault_converter] Tk window object created.")

    install_global_error_guard(root)

    apply_theme(root)  # so the PIN dialog is themed even before the main app builds its own style

    # BUGFIX: the window used to be root.withdraw()'n here, then the PIN
    # gate dialog was made transient() to that hidden window before it was
    # ever shown again. On several window managers (notably Windows and some
    # Linux WMs), a Toplevel made transient() to a withdrawn parent inherits
    # the withdrawn state and collapses to an invisible 1x1 window — so the
    # app wasn't actually hanging, it was correctly waiting on a PIN dialog
    # that had been rendered invisible. Fix: keep root visible (small, fixed
    # position) from the start, so the PIN dialog always has a real, mapped
    # parent window to attach to.
    root.geometry("420x60+120+120")
    root.title(" DATA MANAGEMENT SYSTEM [X5] ")
    root.deiconify()
    root.lift()
    root.attributes("-topmost", True)
    root.after(300, lambda: root.attributes("-topmost", False))
    root.focus_force()
    root.update()

    print("[data_vault_converter] Checking PIN gate…")
    if not run_pin_gate(root):
        print("[data_vault_converter] PIN gate not passed — exiting.")
        root.destroy()
        raise SystemExit(0)

    print("[data_vault_converter] PIN gate passed. Building main window…")

    root.geometry("1200x800+100+100")
    root.lift()
    root.attributes("-topmost", True)
    root.after(300, lambda: root.attributes("-topmost", False))
    root.focus_force()
    root.update()

    print("[data_vault_converter] Window shown. Building UI…")

    app = DataVaultConverterApp(root)

    print("[data_vault_converter] UI built. Entering main loop — the window should be visible now.")

    # First run (no PIN set yet): offer to set one up now that the app is open.
    if not pin_lock.is_enabled():
        root.update()  # make sure the main window is actually drawn before a modal dialog opens on top of it
        if messagebox.askyesno(
            "Set Up App Lock",
            "No PIN is set for this app yet. A PIN adds a lightweight lock screen "
            "so the app can't be opened without it (separate from your MongoDB "
            "master password and per-record passwords).\n\nSet one up now?",
            parent=root
        ):
            app.open_pin_settings(initial_setup=True)

    root.mainloop()
    print("[data_vault_converter] Window closed. Exiting normally.")
