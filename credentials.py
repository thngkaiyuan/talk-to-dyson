"""Credentials vault for Dyson Controller.

Supports two storage backends, selected on first run:

  [1] Plaintext  — credentials.json (chmod 0600, OS-level security)
  [2] YubiKey    — Fernet-encrypted credentials.enc, key wrapped with ECIES/ECCP384

YubiKey backend encryption scheme:
  Encryption (vault setup — no touch required, uses public key only):
    ephemeral_priv, ephemeral_pub ← generate_private_key(SECP384R1)  [software]
    shared_secret ← ECDH(ephemeral_priv, yubikey_pub)
    aes_key ← HKDF-SHA384(shared_secret, info=b"dyson-controller vault key v1")
    vault_key.enc ← ephemeral_pub (97 B) || nonce (12 B) || AES-256-GCM(aes_key, fernet_key)

  Decryption (each run — requires physical YubiKey touch):
    ephemeral_pub, nonce, ct ← parse vault_key.enc
    shared_secret ← PivSession.calculate_secret(SLOT.KEY_MANAGEMENT, ephemeral_pub)
    aes_key ← HKDF-SHA384(shared_secret, info=b"dyson-controller vault key v1")
    fernet_key ← AES-256-GCM decrypt(aes_key, nonce, ct)

The Fernet key and decrypted credentials are cached in memory after the first
read, so each YubiKey session requires exactly one touch.
"""

import json
import os
from pathlib import Path

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ec import (
    SECP384R1, ECDH, EllipticCurvePublicKey,
    EllipticCurvePublicNumbers, generate_private_key,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_DIR = Path(__file__).parent
_CREDS_FILE = _DIR / "credentials.enc"
_VAULT_KEY_FILE = _DIR / "vault_key.enc"
_PUBLIC_KEY_FILE = _DIR / "piv_public_key.pem"
_CREDS_JSON_FILE = _DIR / "credentials.json"

_HKDF_INFO = b"dyson-controller vault key v1"
_EPHEMERAL_PUB_SIZE = 97   # uncompressed P-384 point: 0x04 || x (48 B) || y (48 B)
_NONCE_SIZE = 12

# In-process caches — avoids re-touching YubiKey or re-reading disk within a session.
_key_cache: bytes | None = None
_data_cache: dict | None = None
_backend_cache: str | None = None  # "plaintext" | "yubikey"


# ---------------------------------------------------------------------------
# Backend selection
# ---------------------------------------------------------------------------

def _prompt_backend() -> str:
    print("\n--- Credential storage ---")
    print("  [1] Plaintext  (credentials.json — trust your OS security)")
    print("  [2] YubiKey    (ECIES-encrypted vault — requires YubiKey in slot 9d)")
    choice = input("Choose [1/2]: ").strip()
    if choice == "2":
        return "yubikey"
    return "plaintext"


def _get_backend() -> str:
    global _backend_cache
    if _backend_cache is not None:
        return _backend_cache
    if _CREDS_JSON_FILE.exists():
        _backend_cache = "plaintext"
    elif _VAULT_KEY_FILE.exists():
        _backend_cache = "yubikey"
    else:
        _backend_cache = _prompt_backend()
    return _backend_cache


# ---------------------------------------------------------------------------
# Plaintext backend
# ---------------------------------------------------------------------------

def _plaintext_load_raw() -> dict:
    if not _CREDS_JSON_FILE.exists():
        return {}
    with open(_CREDS_JSON_FILE) as f:
        return json.load(f)


def _plaintext_save_raw(data: dict) -> None:
    with open(_CREDS_JSON_FILE, "w") as f:
        json.dump(data, f, indent=2)
    os.chmod(_CREDS_JSON_FILE, 0o600)


# ---------------------------------------------------------------------------
# YubiKey backend helpers
# ---------------------------------------------------------------------------

def _piv_slot():
    from yubikit.piv import SLOT
    return SLOT.KEY_MANAGEMENT  # slot 9d


def _export_yubikey_public_key() -> None:
    """Export the ECCP384 public key from YubiKey slot 9d and save to piv_public_key.pem.

    Tries two methods in order:
      1. get_slot_metadata()  — firmware 5.3.0+
      2. get_certificate()    — any firmware, if a certificate is stored in the slot
    """
    from ykman.device import list_all_devices
    from yubikit.core.smartcard import SmartCardConnection
    from yubikit.piv import PivSession

    devices = list(list_all_devices())
    if not devices:
        raise RuntimeError("YubiKey not found — make sure it's plugged in.")
    yk, _ = devices[0]

    public_key = None
    conn = yk.open_connection(SmartCardConnection)
    try:
        piv = PivSession(conn)
        try:
            public_key = piv.get_slot_metadata(_piv_slot()).public_key
        except Exception:
            pass
        if public_key is None:
            try:
                public_key = piv.get_certificate(_piv_slot()).public_key()
            except Exception:
                pass
    finally:
        conn.close()

    if public_key is None:
        raise RuntimeError(
            "Could not auto-export public key from YubiKey slot 9d.\n"
            "Your firmware may be too old for automatic export. Run this once manually:\n"
            "  ykman piv keys export 9d piv_public_key.pem\n"
            "then re-run this script."
        )

    pub_bytes = public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(_PUBLIC_KEY_FILE, "wb") as f:
        f.write(pub_bytes)
    print(f"YubiKey public key exported to {_PUBLIC_KEY_FILE}")


def _load_yubikey_public_key() -> EllipticCurvePublicKey:
    if not _PUBLIC_KEY_FILE.exists():
        raise RuntimeError(
            f"YubiKey PIV public key not found at {_PUBLIC_KEY_FILE}.\n"
            "Make sure your YubiKey is plugged in and re-run to trigger auto-export."
        )
    with open(_PUBLIC_KEY_FILE, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def _hkdf_derive(shared_secret: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA384(),
        length=32,
        salt=None,
        info=_HKDF_INFO,
    ).derive(shared_secret)


def _ecies_encrypt(fernet_key: bytes, yubikey_pub: EllipticCurvePublicKey) -> bytes:
    """Wrap fernet_key with ECIES using the YubiKey's public key. No touch required."""
    ephemeral_priv = generate_private_key(SECP384R1())
    ephemeral_pub = ephemeral_priv.public_key()

    shared_secret = ephemeral_priv.exchange(ECDH(), yubikey_pub)
    aes_key = _hkdf_derive(shared_secret)

    nonce = os.urandom(_NONCE_SIZE)
    ct_and_tag = AESGCM(aes_key).encrypt(nonce, fernet_key, None)

    ephemeral_pub_bytes = ephemeral_pub.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return ephemeral_pub_bytes + nonce + ct_and_tag


def _ecies_decrypt_yubikey(vault_key_enc: bytes) -> bytes:
    """Unwrap fernet_key via YubiKey ECDH. Requires physical touch."""
    from ykman.device import list_all_devices
    from yubikit.core.smartcard import SmartCardConnection
    from yubikit.piv import PivSession

    # Parse vault_key.enc: ephemeral_pub || nonce || ciphertext+tag
    ephemeral_pub_bytes = vault_key_enc[:_EPHEMERAL_PUB_SIZE]
    nonce = vault_key_enc[_EPHEMERAL_PUB_SIZE:_EPHEMERAL_PUB_SIZE + _NONCE_SIZE]
    ct_and_tag = vault_key_enc[_EPHEMERAL_PUB_SIZE + _NONCE_SIZE:]

    # Deserialize uncompressed P-384 point
    if ephemeral_pub_bytes[0] != 0x04:
        raise ValueError("vault_key.enc is corrupt: expected uncompressed EC point")
    x = int.from_bytes(ephemeral_pub_bytes[1:49], "big")
    y = int.from_bytes(ephemeral_pub_bytes[49:97], "big")
    ephemeral_pub = EllipticCurvePublicNumbers(x, y, SECP384R1()).public_key()

    devices = list(list_all_devices())
    if not devices:
        raise RuntimeError("YubiKey not found — make sure it's plugged in.")
    yk, _ = devices[0]

    print("\a", end="", flush=True)  # terminal bell
    print("┌─────────────────────────────────────────┐")
    print("│  👆  Touch your YubiKey to continue…   │")
    print("└─────────────────────────────────────────┘", flush=True)
    conn = yk.open_connection(SmartCardConnection)
    try:
        piv = PivSession(conn)
        shared_secret = piv.calculate_secret(_piv_slot(), ephemeral_pub)
    finally:
        conn.close()

    aes_key = _hkdf_derive(shared_secret)
    return AESGCM(aes_key).decrypt(nonce, ct_and_tag, None)


def _yubikey_load_raw() -> dict:
    global _key_cache
    if _key_cache is None:
        if _VAULT_KEY_FILE.exists():
            with open(_VAULT_KEY_FILE, "rb") as f:
                _key_cache = _ecies_decrypt_yubikey(f.read())
        else:
            _key_cache = _initialize_vault()
    if not _CREDS_FILE.exists():
        return {}
    fernet = Fernet(_key_cache)
    with open(_CREDS_FILE, "rb") as fp:
        return json.loads(fernet.decrypt(fp.read()))


def _yubikey_save_raw(data: dict) -> None:
    global _key_cache
    if _key_cache is None:
        if _VAULT_KEY_FILE.exists():
            with open(_VAULT_KEY_FILE, "rb") as f:
                _key_cache = _ecies_decrypt_yubikey(f.read())
        else:
            _key_cache = _initialize_vault()
    fernet = Fernet(_key_cache)
    with open(_CREDS_FILE, "wb") as fp:
        fp.write(fernet.encrypt(json.dumps(data).encode()))
    os.chmod(_CREDS_FILE, 0o600)


def _initialize_vault() -> bytes:
    """
    First-time YubiKey vault setup: generate a Fernet key and wrap it with the
    YubiKey public key. Returns the new Fernet key.
    """
    if not _PUBLIC_KEY_FILE.exists():
        print("Exporting YubiKey public key from slot 9d…")
        _export_yubikey_public_key()
    yubikey_pub = _load_yubikey_public_key()
    if _CREDS_FILE.exists():
        raise RuntimeError(
            "vault_key.enc is missing but credentials.enc exists — "
            "credentials are unrecoverable without the vault key. "
            "Delete credentials.enc to start fresh (you will need to re-run first-time setup)."
        )
    new_fernet_key = Fernet.generate_key()
    vault_key_enc = _ecies_encrypt(new_fernet_key, yubikey_pub)
    with open(_VAULT_KEY_FILE, "wb") as f:
        f.write(vault_key_enc)
    os.chmod(_VAULT_KEY_FILE, 0o600)
    return new_fernet_key


# ---------------------------------------------------------------------------
# Unified load / save (dispatch on backend)
# ---------------------------------------------------------------------------

def _load() -> dict:
    global _data_cache
    if _data_cache is not None:
        return _data_cache
    if _get_backend() == "plaintext":
        _data_cache = _plaintext_load_raw()
    else:
        _data_cache = _yubikey_load_raw()
    return _data_cache


def _save(data: dict) -> None:
    global _data_cache
    if _get_backend() == "plaintext":
        _plaintext_save_raw(data)
    else:
        _yubikey_save_raw(data)
    _data_cache = data


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def get(key: str) -> "str | None":
    """Return a stored secret, or None if not found."""
    return _load().get(key)


def set(key: str, value: str) -> None:
    """Store or update a secret."""
    data = _load()
    data[key] = value
    _save(data)


def delete(key: str) -> None:
    """Remove a stored secret (no-op if absent)."""
    data = _load()
    if key in data:
        data.pop(key)
        _save(data)
