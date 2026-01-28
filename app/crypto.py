"""
crypto.py - Local encryption utilities for the Local AI Assistant.

Security goals:
- Encrypt all sensitive payloads at rest and in transit.
- Use authenticated encryption (AEAD) so tampering is detected.
- Keep key material out of the repo.
- Plaintext should exist only in memory.
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class CryptoError(Exception):
    """Raised when encryption/decryption fails."""


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s.encode("ascii"))


def _secure_read(path: Path) -> bytes:
    # Read key bytes from disk. Caller controls permissions.
    try:
        return path.read_bytes()
    except FileNotFoundError as e:
        raise CryptoError(f"Key file not found: {path}") from e
    except Exception as e:
        raise CryptoError(f"Unable to read key file: {path}") from e


def load_master_key() -> bytes:
    """
    Load a 32-byte AES key (AES-256) from LOCAL_AI_MASTER_KEY_PATH.
    Keep key out of repo; store it in a user-protected location.
    """
    key_path = os.environ.get("LOCAL_AI_MASTER_KEY_PATH")
    if not key_path:
        raise CryptoError(
            "Missing environment variable LOCAL_AI_MASTER_KEY_PATH. "
            "Point it to a 32-byte key file created by scripts/init_key.py"
        )
    key = _secure_read(Path(key_path))

    # Allow either raw 32 bytes OR base64-encoded 32 bytes
    if len(key) == 32:
        return key

    # If it's a text file containing base64, try decoding
    try:
        key_str = key.decode("utf-8").strip()
        key_bytes = _b64d(key_str)
        if len(key_bytes) != 32:
            raise CryptoError("Decoded key is not 32 bytes (AES-256).")
        return key_bytes
    except UnicodeDecodeError:
        raise CryptoError("Key file is not 32 raw bytes and not valid base64 text.")
    except Exception as e:
        raise CryptoError("Failed to parse key file.") from e


@dataclass(frozen=True)
class Envelope:
    """
    Portable encrypted envelope.

    - alg: algorithm identifier
    - nonce: base64 nonce (12 bytes for AESGCM)
    - aad: optional base64 AAD (associated data) for context binding
    - ct: base64 ciphertext (includes auth tag)
    """
    alg: str
    nonce: str
    ct: str
    aad: Optional[str] = None


class CryptoBox:
    """
    Encrypt/decrypt JSON-safe payloads using AES-256-GCM.

    Usage:
        box = CryptoBox.from_env()
        token = box.encrypt_json({"hello": "world"}, aad={"purpose": "chat"})
        data = box.decrypt_json(token, aad={"purpose": "chat"})
    """

    def __init__(self, key: bytes):
        if len(key) != 32:
            raise CryptoError("AES-256 key must be exactly 32 bytes.")
        self._aead = AESGCM(key)

    @classmethod
    def from_env(cls) -> "CryptoBox":
        return cls(load_master_key())

    @staticmethod
    def _aad_bytes(aad: Optional[Dict[str, Any]]) -> Optional[bytes]:
        if aad is None:
            return None
        # Canonical JSON encoding for stable AAD
        return json.dumps(aad, separators=(",", ":"), sort_keys=True).encode("utf-8")

    def encrypt_json(self, payload: Dict[str, Any], aad: Optional[Dict[str, Any]] = None) -> str:
        try:
            nonce = os.urandom(12)  # AESGCM nonce must be 12 bytes
            pt = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            aad_b = self._aad_bytes(aad)
            ct = self._aead.encrypt(nonce, pt, aad_b)

            env = Envelope(
                alg="AES-256-GCM",
                nonce=_b64e(nonce),
                ct=_b64e(ct),
                aad=_b64e(aad_b) if aad_b is not None else None,
            )
            # Envelope is itself JSON; caller stores/transmits this token
            return json.dumps(env.__dict__, separators=(",", ":"), ensure_ascii=False)
        except Exception as e:
            raise CryptoError("Encryption failed.") from e

    def decrypt_json(self, token: str, aad: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        try:
            env_dict = json.loads(token)
            if env_dict.get("alg") != "AES-256-GCM":
                raise CryptoError("Unsupported algorithm in envelope.")

            nonce = _b64d(env_dict["nonce"])
            ct = _b64d(env_dict["ct"])

            # Prefer explicit AAD parameter; if not provided, use envelope's aad if present
            aad_b = self._aad_bytes(aad)
            if aad_b is None and env_dict.get("aad") is not None:
                aad_b = _b64d(env_dict["aad"])

            pt = self._aead.decrypt(nonce, ct, aad_b)
            data = json.loads(pt.decode("utf-8"))

            if not isinstance(data, dict):
                raise CryptoError("Decrypted payload is not a JSON object.")
            return data
        except CryptoError:
            raise
        except Exception as e:
            # Do not leak details (invalid tag, malformed JSON, etc.)
            raise CryptoError("Decryption failed.") from e
