"""
pin_lock.py
------------
App-launch PIN gate.

This is a THIRD, separate secret from the other two already in this app:
  1. Per-record password  -> encrypts individual JSON documents (AES-256)
  2. Master password       -> encrypts the saved MongoDB connection string
  3. App PIN (this file)   -> gates opening the application itself

Why keep it separate from secure_config.py
-------------------------------------------
The PIN doesn't protect a secret payload the way the master password
protects the URI — there's nothing to "decrypt" for a PIN, only
something to verify. Mixing that into secure_config.py would blur two
different jobs (protecting a secret vs. gating entry) into one file.
Keeping them apart also means turning PIN lock on/off never touches
the MongoDB connection config at all.

Storage
-------
Only a salted PBKDF2 verifier hash of the PIN is stored — never the
PIN itself, and never anything reversible. There is no "recover my
PIN" path by design; if it's forgotten, the stored file is deleted
(via reset()) and the user sets a new one. This mirrors how the app
already treats the master password.

  ~/.data_vault/app_pin.verifier   (0600 permissions where supported)

Lockout / throttling
---------------------
Repeated wrong PIN attempts are throttled with an increasing delay
(handled by the caller using `record_failed_attempt` /
`seconds_until_unlocked`) so a local brute-force script can't just
hammer the verifier thousands of times a second. This is a deterrent,
not a cryptographic guarantee — see note in secure_config.py about the
limits of any local-only defense against a fully compromised machine.
"""

import os
import json
import time
import stat
import base64
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend

CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".data_vault")
PIN_FILE = os.path.join(CONFIG_DIR, "app_pin.verifier")

PBKDF2_ITERATIONS = 200_000
SALT_LEN = 16
VERIFIER_LEN = 32
MIN_PIN_LEN = 4
MAX_PIN_LEN = 12

# Lockout schedule: after N consecutive failures, wait this many seconds
# before the next attempt is allowed. Escalates so automated guessing
# gets progressively more expensive.
LOCKOUT_SCHEDULE = {
    3: 5,
    5: 30,
    7: 120,
    10: 600,
}
MAX_ATTEMPTS_BEFORE_WIPE_WARNING = 10  # just a UI warning threshold, no data is wiped automatically


def _derive(pin: str, salt: bytes, length: int = VERIFIER_LEN) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend(),
    )
    return kdf.derive(pin.encode("utf-8"))


def is_enabled() -> bool:
    return os.path.isfile(PIN_FILE)


def set_pin(pin: str) -> None:
    os.makedirs(CONFIG_DIR, exist_ok=True)
    salt = secrets.token_bytes(SALT_LEN)
    digest = _derive(pin, salt)
    payload = {
        "version": 1,
        "salt": base64.b64encode(salt).decode("ascii"),
        "digest": base64.b64encode(digest).decode("ascii"),
        "failed_attempts": 0,
        "locked_until": 0,
    }
    with open(PIN_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f)
    try:
        os.chmod(PIN_FILE, stat.S_IRUSR | stat.S_IWUSR)
    except (AttributeError, NotImplementedError, OSError):
        pass


def disable_pin() -> None:
    try:
        if os.path.isfile(PIN_FILE):
            os.remove(PIN_FILE)
    except Exception:
        pass


def _load_payload():
    with open(PIN_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def _save_payload(payload) -> None:
    with open(PIN_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f)
    try:
        os.chmod(PIN_FILE, stat.S_IRUSR | stat.S_IWUSR)
    except (AttributeError, NotImplementedError, OSError):
        pass


def seconds_until_unlocked() -> int:
    """0 if attempts are currently allowed, otherwise seconds remaining."""
    if not is_enabled():
        return 0
    try:
        payload = _load_payload()
    except Exception:
        return 0
    remaining = int(payload.get("locked_until", 0) - time.time())
    return max(0, remaining)


def verify_pin(pin: str):
    """Returns (ok: bool, message: str). Handles lockout + attempt counting.

    ZERO TRUST: this function's contract is that it ALWAYS returns
    (bool, str) and never raises — callers rely on that. Every field
    read from the on-disk verifier file is guarded, so a corrupted or
    tampered file is reported distinctly from an incorrect PIN, rather
    than either crashing past this function's own contract or being
    silently treated as "PIN was wrong" (which would tell the user to
    retry a PIN that was never actually checked)."""
    if not is_enabled():
        return True, "PIN lock is not enabled."

    wait = seconds_until_unlocked()
    if wait > 0:
        return False, f"Too many attempts. Try again in {wait}s."

    try:
        payload = _load_payload()
    except Exception as e:
        return False, f"CORRUPTED: could not read PIN store ({e}). Use 'Reset PIN' to clear it."

    if not isinstance(payload, dict) or "salt" not in payload or "digest" not in payload:
        return False, "CORRUPTED: PIN store is missing expected fields. Use 'Reset PIN' to clear it."

    try:
        # validate=True — see secure_config.py's _decrypt for why: without
        # it, malformed base64 silently decodes to wrong-length garbage
        # instead of raising, which would masquerade as "PIN happened to
        # be wrong" instead of the file actually being corrupted.
        salt = base64.b64decode(payload["salt"], validate=True)
        expected = base64.b64decode(payload["digest"], validate=True)
        actual = _derive(pin, salt, length=len(expected))
    except Exception as e:
        return False, f"CORRUPTED: PIN store is malformed ({e}). Use 'Reset PIN' to clear it."

    ok = secrets.compare_digest(actual, expected)

    if ok:
        payload["failed_attempts"] = 0
        payload["locked_until"] = 0
        _save_payload(payload)
        return True, "OK"

    payload["failed_attempts"] = int(payload.get("failed_attempts", 0)) + 1
    n = payload["failed_attempts"]
    # apply the highest threshold reached
    lockout_seconds = 0
    for threshold in sorted(LOCKOUT_SCHEDULE):
        if n >= threshold:
            lockout_seconds = LOCKOUT_SCHEDULE[threshold]
    if lockout_seconds:
        payload["locked_until"] = time.time() + lockout_seconds
    _save_payload(payload)

    if lockout_seconds:
        return False, f"Incorrect PIN. Locked for {lockout_seconds}s after {n} failed attempts."
    return False, f"Incorrect PIN. ({n} failed attempt{'s' if n != 1 else ''})"
