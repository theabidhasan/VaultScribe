"""
cloud_storage.py
------------------
Thin transport wrapper around the Cloudinary upload API for the
"Upload to Cloudinary" image-storage option in Data Vault Converter.

This module deliberately knows NOTHING about encryption or where
credentials come from — it just uploads/downloads/deletes bytes once
configured. That keeps the responsibilities cleanly split:

  - secure_config.py    -> stores Cloudinary credentials, encrypted
                            with the same master password as the
                            Mongo URI.
  - data_vault_converter.py -> decides WHETHER to encrypt an image
                            before upload (reusing the app's existing
                            AES-256-CBC/PBKDF2 helpers) and calls this
                            module to move the bytes.
  - cloud_storage.py (here) -> only talks to Cloudinary's API.

Two upload shapes are used by the app:
  - resource_type="image"  Plaintext images. Cloudinary can generate
                            previews/thumbnails for these normally.
  - resource_type="raw"    AES-256 encrypted blobs (JSON: salt/iv/
                            ciphertext, same shape as an encrypted
                            record). Cloudinary stores these as opaque
                            files — it never sees a decodable image.

Credentials are supplied by the caller via configure() and are only
ever kept in the `cloudinary` SDK's in-memory config for this process.
Nothing is cached to disk here, and nothing is read from environment
variables — that would bypass the master-password-encrypted storage
in secure_config.py.
"""

import io

import cloudinary
import cloudinary.uploader
import cloudinary.api
import requests

DEFAULT_FOLDER = "data_vault"
DOWNLOAD_TIMEOUT_SECONDS = 20


def configure(cloud_name: str, api_key: str, api_secret: str) -> None:
    """Points the Cloudinary SDK at an account for this process. Cheap
    and safe to call again (e.g. once per session, lazily)."""
    cloudinary.config(
        cloud_name=cloud_name,
        api_key=api_key,
        api_secret=api_secret,
        secure=True,
    )


def upload_bytes(data: bytes, *, public_id: str = None, resource_type: str = "image",
                  folder: str = DEFAULT_FOLDER) -> dict:
    """Uploads raw bytes and returns the fields the app persists on the
    record: url, public_id, resource_type. Raises on failure — callers
    run this off the UI thread and catch exceptions themselves."""
    kwargs = {
        "resource_type": resource_type,
        "folder": folder,
        "overwrite": True,
    }
    if public_id:
        kwargs["public_id"] = public_id

    result = cloudinary.uploader.upload(io.BytesIO(data), **kwargs)

    return {
        "url": result.get("secure_url") or result.get("url"),
        "public_id": result.get("public_id"),
        "resource_type": result.get("resource_type", resource_type),
        "bytes": result.get("bytes"),
        "format": result.get("format"),
    }


def download_bytes(url: str, timeout: int = DOWNLOAD_TIMEOUT_SECONDS) -> bytes:
    """Fetches whatever is at `url` (the Cloudinary secure_url stored on
    a record) and returns the raw bytes — plaintext image bytes, or an
    encrypted JSON blob, depending on how it was uploaded."""
    resp = requests.get(url, timeout=timeout)
    resp.raise_for_status()
    return resp.content


def delete_asset(public_id: str, resource_type: str = "image") -> dict:
    """Best-effort delete of a Cloudinary asset. Raises on failure so
    callers can decide how to surface that (e.g. 'record deleted, but
    the Cloudinary image could not be removed automatically')."""
    return cloudinary.uploader.destroy(public_id, resource_type=resource_type)


def test_connection():
    """Lightweight credential check without uploading anything.
    Returns (ok: bool, message: str)."""
    try:
        cloudinary.api.ping()
        return True, "OK"
    except Exception as e:
        return False, str(e)
