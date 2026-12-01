"""Issue a signing key and an account-specific self-signed certificate."""

from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

RSA_BITS = 3072
MIN_PASSPHRASE = 12
MAX_PASSPHRASE = 256
MAX_PEM_BYTES = 16 * 1024


def generate_signing_key(user_id: int, passphrase: bytes) -> tuple[bytes, bytes]:
    """Return encrypted PKCS#8 PEM and the public certificate in DER."""
    if not MIN_PASSPHRASE <= len(passphrase.decode("utf-8")) <= MAX_PASSPHRASE:
        raise ValueError("Invalid passphrase length")

    key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Secure RT Warga {user_id}")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365 * 5))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=True, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=None, decipher_only=None,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return (
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(passphrase),
        ),
        certificate.public_bytes(serialization.Encoding.DER),
    )
