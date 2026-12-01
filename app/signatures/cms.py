"""Build and check the detached, single-signer CMS profile used by Secure RT."""

from hashlib import sha256
from hmac import compare_digest

from asn1crypto import cms, parser, x509 as asn1_x509
from Crypto.PublicKey import RSA
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import rsa

from .rsa_signature import sign_sha256, verify_sha256


class InvalidCms(ValueError):
    """The CMS container or signature could not be verified."""


def certificate_fingerprint(certificate_der: bytes) -> str:
    return sha256(certificate_der).hexdigest()


def _signer_id(certificate):
    return cms.SignerIdentifier({"issuer_and_serial_number": {
        "issuer": certificate.issuer,
        "serial_number": certificate.serial_number,
    }})


def _signed_attributes(digest: bytes):
    return cms.CMSAttributes([
        {"type": "content_type", "values": ["data"]},
        {"type": "message_digest", "values": [digest]},
    ])


def build_cms(digest: bytes, private_key: RSA.RsaKey, certificate_der: bytes) -> bytes:
    """Sign the DER attributes that bind the detached PDF digest to the signer."""
    certificate = asn1_x509.Certificate.load(certificate_der, strict=True)
    attributes = _signed_attributes(digest)
    signature = sign_sha256(attributes.dump(), private_key)
    return cms.ContentInfo({
        "content_type": "signed_data",
        "content": {
            "version": "v1",
            "digest_algorithms": [{"algorithm": "sha256"}],
            "encap_content_info": {"content_type": "data"},
            "certificates": [certificate],
            "signer_infos": [{
                "version": "v1",
                "sid": _signer_id(certificate),
                "digest_algorithm": {"algorithm": "sha256"},
                "signed_attrs": attributes,
                "signature_algorithm": {"algorithm": "sha256_rsa"},
                "signature": signature,
            }],
        },
    }).dump()


def verify_cms(padded_cms: bytes, digest: bytes) -> str:
    """Independently verify digests and RSA and return the certificate fingerprint."""
    try:
        _, _, _, header, body, padding_bytes = parser.parse(padded_cms)
        if any(padding_bytes):
            raise InvalidCms()
        der = header + body
        container = cms.ContentInfo.load(der, strict=True)
        if container["content_type"].native != "signed_data" or container.dump(force=True) != der:
            raise InvalidCms()

        signed = container["content"]
        content = signed["encap_content_info"]
        if (
            signed["version"].native != "v1"
            or content["content_type"].native != "data"
            or content["content"].native is not None
            or [alg["algorithm"].native for alg in signed["digest_algorithms"]] != ["sha256"]
            or signed["crls"].native is not None
            or len(signed["certificates"]) != 1
            or len(signed["signer_infos"]) != 1
            or signed["certificates"][0].name != "certificate"
        ):
            raise InvalidCms()

        signer = signed["signer_infos"][0]
        certificate = signed["certificates"][0].chosen
        if (
            signer["version"].native != "v1"
            or signer["sid"].dump() != _signer_id(certificate).dump()
            or signer["digest_algorithm"]["algorithm"].native != "sha256"
            or signer["signature_algorithm"]["algorithm"].native != "sha256_rsa"
            or signer["unsigned_attrs"].native is not None
        ):
            raise InvalidCms()

        # RFC 5652 signs DER SET OF with the universal tag, not the [0] field tag.
        received_attributes = signer["signed_attrs"].untag().dump()
        if not compare_digest(received_attributes, _signed_attributes(digest).dump()):
            raise InvalidCms()

        certificate_der = certificate.dump()
        public_key = x509.load_der_x509_certificate(certificate_der).public_key()
        if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 2048:
            raise InvalidCms()
        numbers = public_key.public_numbers()
        rsa_key = RSA.construct((numbers.n, numbers.e))
        if not verify_sha256(received_attributes, signer["signature"].native, rsa_key):
            raise InvalidCms()
        return certificate_fingerprint(certificate_der)
    except (UnsupportedAlgorithm, ValueError, TypeError, KeyError, IndexError, OverflowError, RecursionError) as exc:
        raise InvalidCms("Tanda tangan CMS tidak valid.") from exc
