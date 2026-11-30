"""Embed and verify Secure RT's one-signature PDF profile."""

import re
from hashlib import sha256
from io import BytesIO

from Crypto.PublicKey import RSA
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from pypdf import PdfReader, PdfWriter
from pypdf.errors import PyPdfError
from pypdf.generic import (
    ArrayObject, ByteStringObject, DictionaryObject, IndirectObject, NameObject,
    NumberObject, TextStringObject,
)

from .cms import InvalidCms, build_cms, verify_cms
from .keys import MAX_PEM_BYTES

MAX_PDF_BYTES = 6 * 1024 * 1024
FIELD_NAME = "SecureRTSignature"
_CMS_CAPACITY = 8192
_RANGE_PLACEHOLDER = 9_999_999_999
_SIGNATURE_LAYOUT = re.compile(
    rb"<<\n/Type /Sig\n/Filter /Adobe\.PPKLite\n/SubFilter /adbe\.pkcs7\.detached\n"
    rb"/ByteRange \[ 0 (?P<first>[0-9]{10}) (?P<second>[0-9]{10}) (?P<tail>[0-9]{10}) \]\n"
    rb"/Contents (?P<contents><[0-9a-f]{%d}>)\n>>\nendobj\b" % (2 * _CMS_CAPACITY)
)
_DOC_ERRORS = (PyPdfError, ValueError, TypeError, KeyError, IndexError, AttributeError, OverflowError, RecursionError)


class PdfSignatureError(ValueError):
    """The file could not be signed or its signature could not be validated."""


class UnsignedPdf(PdfSignatureError):
    """The PDF has no filled digital signature field."""


def _read_pdf(data: bytes) -> PdfReader:
    if not data.startswith(b"%PDF-") or len(data) > MAX_PDF_BYTES:
        raise PdfSignatureError("Ukuran atau format PDF tidak didukung.")
    reader = PdfReader(BytesIO(data), strict=True)
    if reader.is_encrypted or not len(reader.pages):
        raise PdfSignatureError("PDF terkunci atau tidak memiliki halaman.")
    form = reader.root_object.get("/AcroForm")
    if form is not None and "/XFA" in form.get_object():
        raise PdfSignatureError("Formulir PDF dinamis tidak didukung.")
    return reader


def _add_signature_field(writer: PdfWriter) -> IndirectObject:
    signature = DictionaryObject({
        NameObject("/Type"): NameObject("/Sig"),
        NameObject("/Filter"): NameObject("/Adobe.PPKLite"),
        NameObject("/SubFilter"): NameObject("/adbe.pkcs7.detached"),
        NameObject("/ByteRange"): ArrayObject([
            NumberObject(value) for value in (0, *([_RANGE_PLACEHOLDER] * 3))
        ]),
        NameObject("/Contents"): ByteStringObject(bytes(_CMS_CAPACITY)),
    })
    reference = writer._add_object(signature)
    widget = writer.add_annotation(0, {
        "/Type": NameObject("/Annot"),
        "/Subtype": NameObject("/Widget"),
        "/FT": NameObject("/Sig"),
        "/T": TextStringObject(FIELD_NAME),
        "/Rect": ArrayObject([NumberObject(0) for _ in range(4)]),
        "/V": reference,
    })
    form = writer.root_object.setdefault(NameObject("/AcroForm"), DictionaryObject()).get_object()
    form.setdefault(NameObject("/Fields"), ArrayObject()).get_object().append(widget.indirect_reference)
    form[NameObject("/SigFlags")] = NumberObject(3)
    return reference


def _signature_layout(data: bytes, offset: int, reference: IndirectObject) -> re.Match:
    # Tie the skipped bytes to the exact resolved /Sig object, not a textual
    # /Contents occurrence that could be inside a different object or stream.
    header = f"{reference.idnum} {reference.generation} obj\n".encode("ascii")
    if not data.startswith(header, offset):
        raise PdfSignatureError("Objek tanda tangan PDF tidak valid.")
    match = _SIGNATURE_LAYOUT.match(data, offset + len(header))
    if match is None:
        raise PdfSignatureError("Format tanda tangan PDF tidak didukung.")
    return match


def _byte_range_digest(data: bytes | bytearray, start: int, end: int) -> bytes:
    view = memoryview(data)
    digest = sha256(view[:start])
    digest.update(view[end:])
    return digest.digest()


def sign_pdf(data: bytes, private_pem: bytes, passphrase: bytes, certificate_der: bytes) -> bytes:
    """Create an incremental revision and bind every byte except its CMS slot."""
    try:
        if not private_pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----") or len(private_pem) > MAX_PEM_BYTES:
            raise PdfSignatureError("Gunakan file private key PEM terenkripsi dari Secure RT.")
        try:
            private_key = RSA.import_key(private_pem, passphrase=passphrase)
        except (ValueError, IndexError, TypeError) as exc:
            raise PdfSignatureError("Private key atau passphrase tidak cocok.") from exc
        registered_key = x509.load_der_x509_certificate(certificate_der).public_key()
        if not private_key.has_private() or not isinstance(registered_key, rsa.RSAPublicKey):
            raise PdfSignatureError("Private key atau passphrase tidak cocok.")
        numbers = registered_key.public_numbers()
        if (private_key.n, private_key.e) != (numbers.n, numbers.e):
            raise PdfSignatureError("Private key atau passphrase tidak cocok.")

        reader = _read_pdf(data)
        fields = reader.get_fields() or {}
        if FIELD_NAME in fields or any(field.field_type == "/Sig" for field in fields.values()):
            raise PdfSignatureError("PDF sudah memiliki field tanda tangan.")

        writer = PdfWriter(reader, incremental=True, strict=True)
        reference = _add_signature_field(writer)
        buffer = BytesIO()
        writer.write(buffer)
        output = bytearray(buffer.getvalue())
        if len(output) > MAX_PDF_BYTES or not output.startswith(data):
            raise PdfSignatureError("Revisi PDF melebihi batas atau gagal dibuat.")

        header = f"{reference.idnum} {reference.generation} obj\n".encode("ascii")
        offset = output.find(b"\n" + header, len(data) - 1) + 1
        if offset <= len(data) - 1:
            raise PdfSignatureError("Objek tanda tangan tidak ditemukan pada revisi PDF.")
        match = _signature_layout(output, offset, reference)
        start, end = match.span("contents")
        for group, value in (("first", start), ("second", end), ("tail", len(output) - end)):
            left, right = match.span(group)
            output[left:right] = f"{value:010d}".encode("ascii")

        cms = build_cms(_byte_range_digest(output, start, end), private_key, certificate_der)
        if len(cms) > _CMS_CAPACITY:
            raise PdfSignatureError("Ruang tanda tangan PDF tidak cukup.")
        output[start + 1:end - 1] = cms.ljust(_CMS_CAPACITY, b"\0").hex().encode("ascii")
        return bytes(output)
    except PdfSignatureError:
        raise
    except _DOC_ERRORS as exc:
        raise PdfSignatureError("Struktur PDF tidak dapat diproses untuk tanda tangan.") from exc


def verify_pdf(data: bytes) -> str:
    """Verify the entire current file and return the embedded certificate fingerprint."""
    try:
        reader = _read_pdf(data)
        fields = reader.get_fields() or {}
        signatures = [field for field in fields.values() if field.field_type == "/Sig" and field.value is not None]
        if not signatures:
            if _SIGNATURE_LAYOUT.search(data) is not None:
                raise PdfSignatureError("Revisi PDF tidak lagi merujuk ke tanda tangan yang disematkan.")
            raise UnsignedPdf("PDF belum memiliki tanda tangan digital.")
        if len(signatures) != 1 or fields.get(FIELD_NAME) is not signatures[0]:
            raise PdfSignatureError("Format tanda tangan PDF tidak didukung.")

        reference = signatures[0].indirect_reference.get_object().raw_get("/V")
        if not isinstance(reference, IndirectObject):
            raise PdfSignatureError("Referensi tanda tangan PDF tidak valid.")
        offset = reader.xref.get(reference.generation, {}).get(reference.idnum)
        if offset is None:
            raise PdfSignatureError("Objek tanda tangan tidak ditemukan.")

        match = _signature_layout(data, offset, reference)
        start, end = match.span("contents")
        expected = [0, start, end, len(data) - end]
        declared = [0, *(int(match[group]) for group in ("first", "second", "tail"))]
        if declared != expected or list(reference.get_object()["/ByteRange"]) != expected:
            raise PdfSignatureError("Cakupan tanda tangan tidak cocok dengan PDF utuh.")

        cms_bytes = bytes.fromhex(match["contents"][1:-1].decode("ascii"))
        return verify_cms(cms_bytes, _byte_range_digest(data, start, end))
    except PdfSignatureError:
        raise
    except InvalidCms as exc:
        raise PdfSignatureError("Tanda tangan tidak valid atau isi PDF sudah berubah.") from exc
    except _DOC_ERRORS as exc:
        raise PdfSignatureError("Struktur tanda tangan PDF tidak dapat diproses.") from exc
