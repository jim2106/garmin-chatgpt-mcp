"""Secrets stay outside the project: current-user DPAPI or a protected Linux file."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import re
import stat


class SecretError(Exception):
    pass


def private_directory() -> Path:
    if os.name == "nt":
        return Path(os.environ["LOCALAPPDATA"]) / "GarminHealthMCP"
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "garmin-health-mcp"


def _windows_decrypt(protected: bytes) -> str:
    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt.CryptUnprotectData.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                                        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
                                        ctypes.POINTER(Blob)]
    crypt.CryptUnprotectData.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    buffer = (ctypes.c_ubyte * len(protected)).from_buffer_copy(protected)
    source, target = Blob(len(protected), buffer), Blob()
    if not crypt.CryptUnprotectData(ctypes.byref(source), None, None, None, None, 1,
                                    ctypes.byref(target)):
        raise SecretError("Cannot decrypt key for this Windows user.")
    try:
        return ctypes.string_at(target.pbData, target.cbData).decode("utf-16-le")
    finally:
        ctypes.memset(target.pbData, 0, target.cbData)
        kernel.LocalFree(target.pbData)


def _protected_file(path: Path) -> str:
    # O_NOFOLLOW and fstat check the opened file, not a raceable path lookup.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "r", encoding="utf-8-sig") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise SecretError("Key file must be owned by the service user with mode 0400 or 0600.")
        return stream.read(4096).strip()


def load_key() -> str:
    try:
        if os.name == "nt":
            content = (private_directory() / "personal-api-key.dpapi").read_text(encoding="utf-8-sig").strip()
            value = _windows_decrypt(bytes.fromhex(content))
        else:
            path = Path(os.environ.get("GARMIN_API_KEY_FILE", private_directory() / "personal-api.key"))
            value = _protected_file(path)
        if not re.fullmatch(r"[A-Za-z0-9._~+/=-]{16,4096}", value):
            raise SecretError("Invalid key format; re-import using the local secure setup.")
        return value
    except SecretError:
        raise
    except Exception:
        raise SecretError("Cannot read protected Garmin key; check local setup and permissions.") from None


def load_metadata() -> dict:
    try:
        value = json.loads((private_directory() / "metadata.json").read_text(encoding="utf-8-sig"))
        # Never return arbitrary configuration values through MCP.
        return {k: value.get(k) for k in ("key_expires_on", "timezone", "renewal_reminder_on")}
    except (OSError, ValueError, TypeError, AttributeError):
        return {}
