"""
Kingdom Keychain - Cryptographic Layer
Implements Argon2id key derivation and AES-256-GCM encryption.

Design notes (from Technical Specification v3):
- Argon2id: 128 MiB memory, 4 iterations, 4 parallelism
- AES-256-GCM with 12-byte nonce per encryption
- Per-item random encryption keys wrapped with master-derived key
- Not zero-knowledge: the server handles plaintext while a user is signed in (see the note on sharing below)
"""

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from argon2 import PasswordHasher, exceptions as argon2_exceptions
import secrets
import base64
import json
from typing import Tuple, Dict, Any, Optional
from pathlib import Path

# Argon2id parameters (as per spec: 128 MiB, 4 iterations, 4 parallelism)
ARGON2_PARAMS = {
    "time_cost": 4,
    "memory_cost": 128 * 1024,  # 128 MiB in KiB
    "parallelism": 4,
    "hash_len": 32,
    "salt_len": 16
}

# Global Argon2 hasher instance
_ph = PasswordHasher(
    time_cost=ARGON2_PARAMS["time_cost"],
    memory_cost=ARGON2_PARAMS["memory_cost"],
    parallelism=ARGON2_PARAMS["parallelism"],
    hash_len=ARGON2_PARAMS["hash_len"],
    salt_len=ARGON2_PARAMS["salt_len"]
)


# ============================================================
# MASTER PASSWORD / KEY DERIVATION
# ============================================================

def hash_master_password(plain_password: str) -> str:
    """
    Hash the master password using Argon2id.
    Returns the full encoded hash (includes salt and parameters).
    This hash is stored in the database.
    """
    return _ph.hash(plain_password)


def verify_master_password(stored_hash: str, plain_password: str) -> bool:
    """
    Verify a master password against the stored Argon2id hash.
    """
    try:
        return _ph.verify(stored_hash, plain_password)
    except argon2_exceptions.VerifyMismatchError:
        return False
    except Exception:
        return False


def needs_rehash(stored_hash: str) -> bool:
    """Check if the stored hash needs rehashing due to parameter change."""
    return _ph.check_needs_rehash(stored_hash)


# ============================================================
# PER-ITEM KEY MANAGEMENT (AES-256-GCM)
# ============================================================

def generate_item_key() -> bytes:
    """Generate a new random 32-byte AES-256 key for an item."""
    return secrets.token_bytes(32)


def derive_master_key(plain_password: str, salt: bytes) -> bytes:
    """
    Derive a 32-byte master encryption key from the user's password + salt.
    Uses HKDF (deterministic, fast) instead of Argon2 (which generates a
    random salt each call, making it non-deterministic for key wrapping).
    """
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"kingdom-keychain-master-key",
    )
    return hkdf.derive(plain_password.encode())


def wrap_item_key(item_key: bytes, master_key: bytes) -> str:
    """
    Encrypt (wrap) a per-item key using the user's master key.
    Returns base64-encoded ciphertext.
    """
    aesgcm = AESGCM(master_key)
    nonce = secrets.token_bytes(12)
    ciphertext = aesgcm.encrypt(nonce, item_key, None)
    # Store nonce + ciphertext together
    combined = nonce + ciphertext
    return base64.b64encode(combined).decode()


def unwrap_item_key(wrapped_key: str, master_key: bytes) -> bytes:
    """
    Decrypt (unwrap) a per-item key using the master key.
    Returns the original 32-byte item key.
    """
    combined = base64.b64decode(wrapped_key)
    nonce = combined[:12]
    ciphertext = combined[12:]
    aesgcm = AESGCM(master_key)
    return aesgcm.decrypt(nonce, ciphertext, None)


# ============================================================
# ITEM DATA ENCRYPTION / DECRYPTION
# ============================================================

def encrypt_item_data(plaintext: str, item_key: bytes) -> str:
    """
    Encrypt arbitrary item data (JSON string) using AES-256-GCM.
    Returns base64-encoded nonce + ciphertext.
    """
    aesgcm = AESGCM(item_key)
    nonce = secrets.token_bytes(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
    combined = nonce + ciphertext
    return base64.b64encode(combined).decode()


def decrypt_item_data(ciphertext_b64: str, item_key: bytes) -> str:
    """
    Decrypt item data and return the original plaintext.
    """
    combined = base64.b64decode(ciphertext_b64)
    nonce = combined[:12]
    ciphertext = combined[12:]
    aesgcm = AESGCM(item_key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext.decode()


# ============================================================
# CONVENIENCE / TESTING HELPERS
# ============================================================

def generate_test_master_key(password: str = "test-password") -> Tuple[bytes, str]:
    """Helper for testing. Returns (master_key, hash)."""
    salt = secrets.token_bytes(16)
    master_key = derive_master_key(password, salt)
    password_hash = hash_master_password(password)
    return master_key, password_hash


def get_argon2_params() -> Dict[str, Any]:
    """Return the current Argon2id parameters used by the system."""
    return ARGON2_PARAMS.copy()


# ============================================================
# SERVER-LEVEL KEY FOR SHARING
# ============================================================
# The server stores a persistent Fernet key at
# /app/data/server_encryption.key. This key is used to encrypt
# each user's derived master key at rest, so the server can
# re-wrap item keys when sharing between users.
#
# NOTE: This is NOT zero-knowledge — the server CAN technically
# decrypt user data. This is an acceptable trade-off for a
# small household password manager on a private network
# (max 6 users). A future client-side sharing flow using
# per-user Ed25519 keypairs could make it truly zero-knowledge.

import os as _os

_SERVER_KEY_PATH = _os.getenv("SERVER_KEY_PATH", "/app/data/server_encryption.key")


def _get_server_key() -> bytes:
    """Load or generate the persistent server encryption key (32 bytes)."""
    key_file = Path(_SERVER_KEY_PATH)
    if key_file.exists():
        return key_file.read_bytes()
    key = secrets.token_bytes(32)
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.write_bytes(key)
    return key


def encrypt_with_server_key(plaintext: bytes) -> str:
    """Encrypt data (e.g. a derived master key) with the persistent server key.
    Returns base64 nonce+ciphertext."""
    key = _get_server_key()
    aesgcm = AESGCM(key)
    nonce = secrets.token_bytes(12)
    ct = aesgcm.encrypt(nonce, plaintext, None)
    return base64.b64encode(nonce + ct).decode()


def decrypt_with_server_key(ciphertext_b64: str) -> bytes:
    """Decrypt data that was encrypted with encrypt_with_server_key."""
    key = _get_server_key()
    raw = base64.b64decode(ciphertext_b64)
    nonce = raw[:12]
    ct = raw[12:]
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ct, None)


def rewrap_item_key_for_recipient(
    item_key: bytes,
    recipient_master_key: bytes,
) -> str:
    """Re-wrap an item key with the recipient's master key.
    Returns base64 nonce+ciphertext ready to store in shared_items.re_wrapped_key."""
    return wrap_item_key(item_key, recipient_master_key)