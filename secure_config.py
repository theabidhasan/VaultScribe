"""
secure_config.py
-----------------
Handles the one-time "Connect to MongoDB" flow so the connection string
never lives in the source code or in plaintext on disk.

Also stores optional Cloudinary API credentials (see the "CLOUDINARY
CREDENTIALS" section near the bottom) — encrypted with the SAME master
password as the Mongo URI, in the same file, rather than introducing a
separate secret to remember.

How it works
------------
- On first run, the user is prompted for their MongoDB URI and a
  MASTER PASSWORD (separate from the per-record AES-256 password used
  to encrypt individual JSON documents).
- The URI is encrypted with AES-256-CBC using a key derived from the
  master password (PBKDF2-HMAC-SHA256, 200k iterations, random salt/IV
  — same primitives as the rest of the app).
- A separate, non-reversible VERIFIER (PBKDF2 hash with its own salt)
  is stored alongside it so the app can check "is this the right master
  password?" WITHOUT ever decrypting the URI just to test a guess.
  This avoids using decrypt-success/failure as an oracle and keeps the
  verification step and the actual secret cleanly separated.
- Everything is stored in the user's home directory, outside of any
  project/source folder, so it never accidentally ends up in git or a
  zipped copy of the code:

      ~/.data_vault/mongo_uri.enc   (0600 permissions where supported)

- The master password is NEVER written to disk. It only ever lives in
  memory for the duration of the running process.

Security notes / limitations (worth being upfront about)
----------------------------------------------------------
- This protects the URI from casual exposure (shoulder-surfing the
  source file, accidental git commits, grepping the repo, a coworker
  glancing at your screen while you edit code). It does NOT protect
  against an attacker who has full code-execution access to the same
  user account while the app is unlocked and the URI is in memory —
  no local desktop-app design fully solves that; OS-level secret
  stores (Keychain/Credential Manager/keyring) reduce but don't
  eliminate that exposure either.
- For real production secrets, prefer a proper secrets manager
  (AWS Secrets Manager, Vault, etc.) or at minimum the `keyring`
  package to hand off storage to the OS credential store. This
  module is a solid, dependency-light improvement over a hardcoded
  string in source, not a replacement for enterprise secret
  management.
"""

import os
import json
import base64
import secrets
import stat
import binascii

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend

CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".data_vault")
CONFIG_FILE = os.path.join(CONFIG_DIR, "mongo_uri.enc")

PBKDF2_ITERATIONS = 200_000
SALT_LEN = 16
IV_LEN = 16
KEY_LEN = 32
VERIFIER_LEN = 32  # separate PBKDF2 output used only to check the password


def _derive_key(password: str, salt: bytes, length: int = KEY_LEN) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend(),
    )
    return kdf.derive(password.encode("utf-8"))


def _encrypt(plaintext: str, password: str) -> dict:
    salt = secrets.token_bytes(SALT_LEN)
    iv = secrets.token_bytes(IV_LEN)
    key = _derive_key(password, salt)

    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()

    return {
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }


def _decrypt(blob: dict, password: str) -> str:
    # validate=True: without it, base64.b64decode silently drops invalid
    # characters instead of raising, which would let genuinely corrupted
    # ciphertext/salt/iv fields decode into wrong-length garbage bytes
    # rather than a clear, catchable error — undermining the corrupted-
    # vs-wrong-password distinction this module relies on elsewhere.
    salt = base64.b64decode(blob["salt"], validate=True)
    iv = base64.b64decode(blob["iv"], validate=True)
    ct = base64.b64decode(blob["ciphertext"], validate=True)
    key = _derive_key(password, salt)

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ct) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded) + unpadder.finalize()
    return plaintext.decode("utf-8")


def _make_verifier(password: str) -> dict:
    """A non-reversible check value, independent of the URI ciphertext,
    used only to confirm the master password is correct."""
    salt = secrets.token_bytes(SALT_LEN)
    digest = _derive_key(password, salt, length=VERIFIER_LEN)
    return {
        "salt": base64.b64encode(salt).decode("ascii"),
        "digest": base64.b64encode(digest).decode("ascii"),
    }


def _verify_password(password: str, verifier: dict) -> bool:
    # validate=True — see _decrypt for why this matters here specifically:
    # a corrupted verifier should raise (and get classified as CORRUPTED
    # by callers) rather than silently decode into garbage bytes that
    # just happen to make every password compare as "wrong."
    salt = base64.b64decode(verifier["salt"], validate=True)
    expected = base64.b64decode(verifier["digest"], validate=True)
    actual = _derive_key(password, salt, length=len(expected))
    # constant-time compare
    return secrets.compare_digest(actual, expected)


def config_exists() -> bool:
    return os.path.isfile(CONFIG_FILE)


def save_uri(uri: str, master_password: str) -> None:
    os.makedirs(CONFIG_DIR, exist_ok=True)
    payload = {
        "version": 1,
        "verifier": _make_verifier(master_password),
        "uri_enc": _encrypt(uri, master_password),
    }
    # Write then chmod — avoids a window where the file exists world-readable
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f)
    try:
        os.chmod(CONFIG_FILE, stat.S_IRUSR | stat.S_IWUSR)  # 0600, POSIX only
    except (AttributeError, NotImplementedError, OSError):
        pass  # best-effort on platforms without POSIX permission bits (e.g. some Windows setups)


def load_uri(master_password: str):
    """Returns (ok: bool, uri_or_error: str).

    ZERO TRUST: a wrong password and a damaged/tampered file are two
    different failure modes that call for different user action (retry
    the password vs. the file itself is untrustworthy and needs to be
    re-created). Nothing about the on-disk file is trusted implicitly —
    every field it's expected to have is checked for before use, rather
    than assumed present because the file opened and parsed as JSON."""
    if not config_exists():
        return False, "No saved MongoDB connection found."
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            payload = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        return False, f"CORRUPTED: saved connection file is unreadable/damaged ({e}). It will need to be re-created."
    except Exception as e:
        return False, f"CORRUPTED: could not read saved connection: {e}"

    if not isinstance(payload, dict) or "verifier" not in payload or "uri_enc" not in payload:
        return False, "CORRUPTED: saved connection file is missing expected fields. It will need to be re-created."

    try:
        password_ok = _verify_password(master_password, payload["verifier"])
    except (KeyError, TypeError, ValueError, binascii.Error) as e:
        return False, f"CORRUPTED: saved connection file's verifier is malformed ({e}). It will need to be re-created."

    if not password_ok:
        return False, "Incorrect master password."

    try:
        uri = _decrypt(payload["uri_enc"], master_password)
        return True, uri
    except (KeyError, TypeError, ValueError, binascii.Error) as e:
        return False, f"CORRUPTED: saved connection data is malformed and could not be decrypted ({e})."
    except Exception as e:
        return False, f"Could not decrypt saved connection: {e}"


def delete_saved_uri() -> None:
    try:
        if os.path.isfile(CONFIG_FILE):
            os.remove(CONFIG_FILE)
    except Exception:
        pass


# =====================================================================
# CLOUDINARY CREDENTIALS — same file, same master password
# ---------------------------------------------------------------------
# Rather than inventing a fourth secret, Cloudinary's cloud_name /
# api_key / api_secret are encrypted with the SAME master password
# that already protects the MongoDB URI, and live in the same
# CONFIG_FILE as one more field ("cloudinary_enc") alongside "uri_enc".
# They share the one "verifier" already stored there, so there is
# still only ONE password check, not two.
#
# This is intentionally a "second secret in the same box", not a
# separate box: it means turning Cloudinary on/off never asks for a
# new password to remember, and it can't get out of sync with the
# Mongo master password since there's only one password to begin with.
#
# A MongoDB connection must already be saved (i.e. the master password
# / verifier must already exist) before Cloudinary credentials can be
# added — see save_cloudinary_config() below.
# =====================================================================

def _load_full_payload():
    if not config_exists():
        return None
    with open(CONFIG_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def _save_full_payload(payload: dict) -> None:
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f)
    try:
        os.chmod(CONFIG_FILE, stat.S_IRUSR | stat.S_IWUSR)
    except (AttributeError, NotImplementedError, OSError):
        pass


def cloudinary_config_exists() -> bool:
    payload = _load_full_payload()
    return bool(payload and "cloudinary_enc" in payload)


def save_cloudinary_config(cloud_name: str, api_key: str, api_secret: str, master_password: str) -> None:
    """Encrypts {cloud_name, api_key, api_secret} as one JSON blob using
    the SAME master password that protects the Mongo URI, and stores it
    alongside it in CONFIG_FILE. Raises RuntimeError if no MongoDB
    connection has been configured yet (nothing to attach the same
    password to), and ValueError if master_password is wrong or the
    existing file is corrupted/missing expected fields."""
    payload = _load_full_payload()
    if payload is None:
        raise RuntimeError(
            "No MongoDB connection configured yet. Set that up first — "
            "Cloudinary credentials reuse that same master password."
        )
    if not isinstance(payload, dict) or "verifier" not in payload:
        raise ValueError(
            "CORRUPTED: saved connection file is missing its password verifier. "
            "The MongoDB connection will need to be re-saved before Cloudinary "
            "credentials can be attached to it."
        )
    try:
        password_ok = _verify_password(master_password, payload["verifier"])
    except (KeyError, TypeError, ValueError, binascii.Error) as e:
        raise ValueError(f"CORRUPTED: saved connection file's verifier is malformed ({e}).")
    if not password_ok:
        raise ValueError("Incorrect master password.")

    blob = json.dumps({
        "cloud_name": cloud_name,
        "api_key": api_key,
        "api_secret": api_secret,
    })
    payload["cloudinary_enc"] = _encrypt(blob, master_password)
    _save_full_payload(payload)


def load_cloudinary_config(master_password: str):
    """Returns (ok: bool, config_dict_or_error_str).

    ZERO TRUST: same discipline as load_uri — a wrong password and a
    corrupted/tampered file are distinguished rather than collapsed
    into one generic error, and no field is assumed present."""
    payload = _load_full_payload()
    if payload is None or "cloudinary_enc" not in payload:
        return False, "No saved Cloudinary configuration found."
    if "verifier" not in payload:
        return False, "CORRUPTED: saved connection file is missing its password verifier."
    try:
        password_ok = _verify_password(master_password, payload["verifier"])
    except (KeyError, TypeError, ValueError, binascii.Error) as e:
        return False, f"CORRUPTED: saved connection file's verifier is malformed ({e})."
    if not password_ok:
        return False, "Incorrect master password."
    try:
        raw = _decrypt(payload["cloudinary_enc"], master_password)
        return True, json.loads(raw)
    except (KeyError, TypeError, ValueError, binascii.Error) as e:
        return False, f"CORRUPTED: saved Cloudinary data is malformed and could not be decrypted ({e})."
    except Exception as e:
        return False, f"Could not decrypt saved Cloudinary config: {e}"


def delete_cloudinary_config() -> None:
    """Removes only the Cloudinary credentials. The Mongo URI (if any)
    and the shared master-password verifier are left untouched."""
    payload = _load_full_payload()
    if payload and "cloudinary_enc" in payload:
        payload.pop("cloudinary_enc", None)
        _save_full_payload(payload)
