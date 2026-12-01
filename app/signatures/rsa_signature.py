"""Encode RSASSA-PKCS1-v1_5 and delegate raw RSA to PyCryptodome."""

from hashlib import sha256
from hmac import compare_digest

from Crypto.PublicKey import RSA

# DER DigestInfo prefix for SHA-256, including the OCTET STRING length, RFC 8017 §9.2.
_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def _encode(message: bytes, size: int) -> bytes:
    digest_info = _SHA256_DIGEST_INFO + sha256(message).digest()
    padding_size = size - len(digest_info) - 3
    if padding_size < 8:
        raise ValueError("RSA modulus too short for SHA-256 DigestInfo")
    return b"\x00\x01" + b"\xff" * padding_size + b"\x00" + digest_info


def sign_sha256(message: bytes, key: RSA.RsaKey) -> bytes:
    size = key.size_in_bytes()
    encoded = _encode(message, size)
    # RSASP1 uses the same integer transform as RSA decryption. The library
    # performs the private operation with blinding; never exponentiate d here.
    signature = key._decrypt_to_bytes(int.from_bytes(encoded, "big"))
    if not verify_sha256(message, signature, key.public_key()):
        raise ValueError("RSA private operation failed its public check")
    return signature


def verify_sha256(message: bytes, signature: bytes, key: RSA.RsaKey) -> bool:
    size = key.size_in_bytes()
    integer = int.from_bytes(signature, "big")
    if len(signature) != size or integer >= key.n:
        return False
    # RSAVP1: recover the full encoding and require an exact match.
    decoded = key._encrypt(integer).to_bytes(size, "big")
    return compare_digest(decoded, _encode(message, size))
