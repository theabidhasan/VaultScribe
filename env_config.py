"""
env_config.py
--------------
Optional, NON-SECRET settings loaded from a `.env` file.

What this is for
----------------
Tweaking harmless defaults (database name, default collection, idle-lock
timeout, minimum password length) without editing source code — handy
when you clone the repo on a second machine or want different defaults
per project.

What this deliberately is NOT for
---------------------------------
Secrets. The MongoDB URI, Cloudinary credentials, record passwords and
the app PIN are NEVER read from `.env` or from environment variables.
They live only in the master-password-encrypted store (secure_config.py)
or are typed at runtime. If a secret-looking key shows up in your `.env`
it is ignored and a warning is printed — a plaintext secret in a file
that sits next to the source code is exactly what this app is built to
avoid.

Design notes
------------
- Standard library only (no python-dotenv dependency).
- Every value is validated and clamped; a bad value falls back to the
  built-in default with a printed warning instead of crashing startup.
- Real environment variables take priority over the `.env` file, the
  usual convention.
- Lookup order for the file: $DV_ENV_FILE, then `.env` next to this
  module, then `.env` in the current working directory.
"""

import os
import re

_SETTING_PREFIX = "DV_"

# Keys that look like secrets. We never use these, and we say so loudly.
_SECRET_HINTS = ("URI", "PASSWORD", "PASSWD", "PIN", "SECRET", "API_KEY", "TOKEN", "CLOUDINARY")

_COLLECTION_NAME_OK = re.compile(r"^[A-Za-z0-9_\-]{1,100}$")

DEFAULTS = {
    "MONGO_DB_NAME": "data_db",
    "DEFAULT_COLLECTION": "json_records",
    "IDLE_LOCK_SECONDS": 300,
    "MIN_PASSWORD_LEN": 10,
}

# Security floors/ceilings. A .env must not be able to weaken the app.
_MIN_PASSWORD_FLOOR = 10          # can be raised, never lowered below the shipped default
_IDLE_LOCK_MIN, _IDLE_LOCK_MAX = 30, 3600


def _candidate_paths():
    explicit = os.environ.get("DV_ENV_FILE")
    if explicit:
        yield explicit
    yield os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    yield os.path.join(os.getcwd(), ".env")


def _parse_env_file(path):
    values = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            for lineno, raw in enumerate(f, 1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.lower().startswith("export "):
                    line = line[7:].strip()
                if "=" not in line:
                    print(f"[env_config] {path}:{lineno}: ignoring line without '='")
                    continue
                key, _, val = line.partition("=")
                key, val = key.strip(), val.strip()
                # strip matching surrounding quotes, and trailing inline comments on unquoted values
                if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                    val = val[1:-1]
                else:
                    val = val.split(" #", 1)[0].strip()
                values[key] = val
    except OSError:
        return None
    return values


_KNOWN_KEYS = {_SETTING_PREFIX + k for k in DEFAULTS} | {"DV_ENV_FILE"}


def _warn_on_secrets(values, source):
    for key in values:
        if key in _KNOWN_KEYS:
            continue  # our own non-secret settings (e.g. DV_MIN_PASSWORD_LEN is a length, not a password)
        upper = key.upper()
        if any(hint in upper for hint in _SECRET_HINTS):
            print(
                f"[env_config] WARNING: '{key}' in {source} looks like a secret and is IGNORED. "
                "Secrets are never read from .env — enter them in the app so they are stored "
                "encrypted (see README, 'Secrets').")


def _as_int(raw, default, lo, hi, name):
    try:
        n = int(str(raw).strip())
    except (TypeError, ValueError):
        print(f"[env_config] {name}={raw!r} is not an integer — using default {default}.")
        return default
    if n < lo or n > hi:
        clamped = max(lo, min(hi, n))
        print(f"[env_config] {name}={n} outside allowed range {lo}-{hi} — using {clamped}.")
        return clamped
    return n


def _as_collection(raw, default, name):
    raw = (raw or "").strip()
    if not _COLLECTION_NAME_OK.match(raw) or raw.startswith("system."):
        print(f"[env_config] {name}={raw!r} is not a safe name (letters, digits, _ and - only) — "
              f"using default {default!r}.")
        return default
    return raw


def load_settings():
    """Returns a dict with keys: MONGO_DB_NAME, DEFAULT_COLLECTION,
    IDLE_LOCK_SECONDS, MIN_PASSWORD_LEN. Never raises."""
    file_values = {}
    for path in _candidate_paths():
        if path and os.path.isfile(path):
            parsed = _parse_env_file(path)
            if parsed is not None:
                _warn_on_secrets(parsed, path)
                file_values = parsed
                break

    def get(name):
        key = _SETTING_PREFIX + name
        if key in os.environ:
            return os.environ[key]
        return file_values.get(key)

    settings = dict(DEFAULTS)

    raw = get("MONGO_DB_NAME")
    if raw is not None:
        settings["MONGO_DB_NAME"] = _as_collection(raw, DEFAULTS["MONGO_DB_NAME"], "DV_MONGO_DB_NAME")

    raw = get("DEFAULT_COLLECTION")
    if raw is not None:
        settings["DEFAULT_COLLECTION"] = _as_collection(
            raw, DEFAULTS["DEFAULT_COLLECTION"], "DV_DEFAULT_COLLECTION")

    raw = get("IDLE_LOCK_SECONDS")
    if raw is not None:
        settings["IDLE_LOCK_SECONDS"] = _as_int(
            raw, DEFAULTS["IDLE_LOCK_SECONDS"], _IDLE_LOCK_MIN, _IDLE_LOCK_MAX, "DV_IDLE_LOCK_SECONDS")

    raw = get("MIN_PASSWORD_LEN")
    if raw is not None:
        settings["MIN_PASSWORD_LEN"] = _as_int(
            raw, DEFAULTS["MIN_PASSWORD_LEN"], _MIN_PASSWORD_FLOOR, 128, "DV_MIN_PASSWORD_LEN")

    return settings
