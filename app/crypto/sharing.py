"""Kriptografi untuk fitur berbagi data antar warga (Tugas 2).

Ringkasan desain:

* Setiap pembagian memakai kunci simetris acak ``K`` (256 bit) milik satu share.
* ``K`` dikirim ke pemohon di luar aplikasi sebagai *key package*:
  RSA-OAEP-SHA256(public key pemohon, K). Package aman dikirim lewat kanal
  tidak tepercaya karena hanya private key pemohon yang bisa membukanya.
* ``K`` disimpan di server hanya dalam bentuk terbungkus (AES-GCM) memakai
  kunci turunan master key (HKDF) yang berbeda dari kunci kolom/file lain.
* Salinan dokumen dienkripsi dengan ``K`` memakai ``aes.encrypt`` yang sudah
  ada, dengan AAD yang mengikat share, pemilik, pemohon, dan dokumen.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import uuid
from pathlib import Path
from typing import Any, Mapping

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import aes
from ._utils import canonical_json, decode_b64, encode_b64
from .errors import CryptoError

RSA_KEY_SIZE = 3072
SHARE_KEY_SIZE = 32
_NONCE_SIZE = 12

_OAEP = padding.OAEP(
    mgf=padding.MGF1(hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)
_KEK_SALT = b"secure-rt/share-kek/v1"
_KEK_INFO = b"share-key-wrap"
_AAD_DOMAIN = b"secure-rt/share/v1\x00"


# ---------------------------------------------------------------- keypair ---


def generate_keypair(
    passphrase: bytes, key_size: int = RSA_KEY_SIZE
) -> tuple[bytes, bytes]:
    """Buat keypair RSA. Private key PKCS#8 dienkripsi passphrase.

    Mengembalikan ``(private_pem, public_pem)``. Pemanggil bertanggung jawab
    tidak menyimpan private key maupun passphrase.
    """
    if not isinstance(passphrase, bytes) or not passphrase:
        raise ValueError("passphrase must be non-empty bytes")
    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=key_size
    )
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase),
    )
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def fingerprint(public_pem: bytes) -> str:
    """SHA-256 dari DER SubjectPublicKeyInfo, dalam hex huruf kecil."""
    try:
        der = serialization.load_pem_public_key(public_pem).public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except (ValueError, TypeError):
        raise CryptoError("invalid public key") from None
    return hashlib.sha256(der).hexdigest()


def format_fingerprint(hex_digest: str) -> str:
    """Tampilkan fingerprint berkelompok 4 karakter agar mudah dibandingkan."""
    return " ".join(hex_digest[i : i + 4] for i in range(0, len(hex_digest), 4))


# ------------------------------------------------- K untuk pemohon (RSA) ---


def wrap_for_recipient(public_pem: bytes, share_key: bytes) -> bytes:
    """RSA-OAEP(public key pemohon, K)."""
    _require_share_key(share_key)
    try:
        public_key = serialization.load_pem_public_key(public_pem)
        return public_key.encrypt(share_key, _OAEP)
    except (ValueError, TypeError, AttributeError):
        raise CryptoError("encryption failed") from None


def unwrap_with_private(
    private_pem: bytes, passphrase: bytes, blob: bytes
) -> bytes:
    """Buka key package. Semua kegagalan menghasilkan error seragam."""
    try:
        private_key = serialization.load_pem_private_key(private_pem, passphrase)
        share_key = private_key.decrypt(blob, _OAEP)
    except (ValueError, TypeError, AttributeError):
        raise CryptoError("decryption failed") from None
    if len(share_key) != SHARE_KEY_SIZE:
        raise CryptoError("decryption failed")
    return share_key


# ------------------------------------------------- K di server (at rest) ---


def _kek(master_key: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_KEK_SALT,
        info=_KEK_INFO,
    ).derive(master_key)


def wrap_at_rest(master_key: bytes, share_key: bytes, share_uid: str) -> bytes:
    """Bungkus K dengan KEK turunan master key; ``share_uid`` jadi AAD."""
    _require_share_key(share_key)
    nonce = os.urandom(_NONCE_SIZE)
    sealed = AESGCM(_kek(master_key)).encrypt(
        nonce, share_key, share_uid.encode("utf-8")
    )
    return nonce + sealed


def unwrap_at_rest(master_key: bytes, blob: bytes, share_uid: str) -> bytes:
    try:
        return AESGCM(_kek(master_key)).decrypt(
            blob[:_NONCE_SIZE], blob[_NONCE_SIZE:], share_uid.encode("utf-8")
        )
    except Exception:
        raise CryptoError("decryption failed") from None


# --------------------------------------------------- salinan dokumen (K) ---


def new_share_key() -> bytes:
    return os.urandom(SHARE_KEY_SIZE)


def parse_share_key(value: object) -> bytes:
    """Decode K (Base64 ketat) dari input pemohon; error seragam bila salah."""
    if not isinstance(value, str):
        raise CryptoError("decryption failed")
    key = decode_b64(value.strip(), expected_length=SHARE_KEY_SIZE)
    return key


def share_aad(
    share_uid: str,
    owner_user_id: int,
    requester_user_id: int,
    document_id: int,
) -> bytes:
    """AAD deterministik, dibentuk dari data server (bukan input bebas)."""
    if not isinstance(share_uid, str) or not share_uid:
        raise ValueError("share_uid must be a non-empty string")
    for name, value in (
        ("owner_user_id", owner_user_id),
        ("requester_user_id", requester_user_id),
        ("document_id", document_id),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"{name} must be a positive integer")
    return _AAD_DOMAIN + canonical_json(
        {
            "version": 1,
            "share_uid": share_uid,
            "owner_user_id": owner_user_id,
            "requester_user_id": requester_user_id,
            "document_id": document_id,
        }
    )


def _require_share_key(share_key: object) -> None:
    if not isinstance(share_key, bytes) or len(share_key) != SHARE_KEY_SIZE:
        raise ValueError("share key must be exactly 32 bytes")


def _safe_path(storage_root: str | os.PathLike[str], name: str) -> Path:
    root = Path(storage_root).resolve()
    relative = Path(name)
    if (
        relative.is_absolute()
        or len(relative.parts) != 1
        or relative.suffix != ".bin"
        or not relative.name.startswith("share-")
    ):
        raise CryptoError("decryption failed")
    resolved = (root / relative).resolve()
    if not resolved.is_relative_to(root):
        raise CryptoError("decryption failed")
    return resolved


def encrypt_share_copy(
    plaintext: bytes,
    share_key: bytes,
    *,
    storage_root: str | os.PathLike[str],
    aad: bytes,
) -> tuple[str, str]:
    """Enkripsi salinan dengan K lalu tulis atomik ke private storage.

    Mengembalikan ``(nama_file, metadata_json)``.
    """
    _require_share_key(share_key)
    ciphertext, metadata = aes.encrypt(plaintext, share_key, aad=aad)
    root = Path(storage_root).resolve()
    root.mkdir(parents=True, exist_ok=True)

    name = f"share-{uuid.uuid4().hex}.bin"
    destination = root / name
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=root,
            prefix=".encrypted-share-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary = Path(handle.name)
            handle.write(ciphertext)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return name, json.dumps(
        metadata, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


def decrypt_share_copy(
    *,
    ciphertext_path: str,
    storage_root: str | os.PathLike[str],
    share_key: bytes,
    metadata: Mapping[str, Any] | str,
    aad: bytes,
) -> bytes:
    """Autentikasi dan dekripsi salinan. K salah/data diubah → CryptoError."""
    try:
        _require_share_key(share_key)
        parsed = json.loads(metadata) if isinstance(metadata, str) else dict(metadata)
        path = _safe_path(storage_root, ciphertext_path)
        if not path.is_file():
            raise CryptoError("decryption failed")
        return aes.decrypt(path.read_bytes(), share_key, parsed, aad=aad)
    except CryptoError:
        raise
    except (OSError, TypeError, ValueError):
        raise CryptoError("decryption failed") from None


def delete_share_copy(
    *, ciphertext_path: str, storage_root: str | os.PathLike[str]
) -> None:
    _safe_path(storage_root, ciphertext_path).unlink(missing_ok=True)


def b64(value: bytes) -> str:
    return encode_b64(value)


def unb64(value: str) -> bytes:
    return base64.b64decode(value, validate=True)
