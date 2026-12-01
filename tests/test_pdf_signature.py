import re
import shutil
import subprocess
from io import BytesIO

import pytest
from asn1crypto import parser
from pypdf import PdfReader, PdfWriter

from app.signatures.cms import certificate_fingerprint
from app.signatures.keys import generate_signing_key
from app.signatures.pdf import PdfSignatureError, UnsignedPdf, sign_pdf, verify_pdf

PASSPHRASE = b"passphrase-demo-only"


@pytest.fixture(scope="module")
def original_pdf():
    writer = PdfWriter()
    writer.add_blank_page(595, 842)
    writer.add_metadata({"/Title": "Pernyataan domisili dummy"})
    buffer = BytesIO()
    writer.write(buffer)
    return buffer.getvalue()


@pytest.fixture(scope="module")
def signing_key():
    return generate_signing_key(1, PASSPHRASE)


@pytest.fixture(scope="module")
def signed_pdf(original_pdf, signing_key):
    private_pem, certificate = signing_key
    return sign_pdf(original_pdf, private_pem, PASSPHRASE, certificate)


def _embedded_signature(data):
    field = PdfReader(BytesIO(data), strict=True).get_fields()["SecureRTSignature"]
    return field.value


def test_signed_pdf_preserves_original_revision_and_embeds_cms(original_pdf, signed_pdf, signing_key):
    assert signed_pdf.startswith(original_pdf)
    assert len(PdfReader(BytesIO(signed_pdf), strict=True).pages) == 1
    assert _embedded_signature(signed_pdf)["/SubFilter"] == "/adbe.pkcs7.detached"
    assert verify_pdf(signed_pdf) == certificate_fingerprint(signing_key[1])


def test_verify_rejects_changed_document_even_if_it_still_parses(signed_pdf):
    modified = signed_pdf.replace(b"domisili", b"Domisili", 1)
    assert modified != signed_pdf
    assert len(PdfReader(BytesIO(modified), strict=True).pages) == 1
    with pytest.raises(PdfSignatureError, match="isi PDF sudah berubah"):
        verify_pdf(modified)


def test_verify_rejects_changed_rsa_signature(signed_pdf):
    _, start, end, _ = map(int, _embedded_signature(signed_pdf)["/ByteRange"])
    contents = bytearray.fromhex(signed_pdf[start + 1:end - 1].decode("ascii"))
    _, _, _, header, body, _ = parser.parse(bytes(contents))
    contents[len(header) + len(body) - 1] ^= 1
    modified = signed_pdf[:start + 1] + contents.hex().encode("ascii") + signed_pdf[end - 1:]
    with pytest.raises(PdfSignatureError, match="Tanda tangan tidak valid"):
        verify_pdf(modified)


def test_verify_rejects_incorrect_byte_range(signed_pdf):
    position = re.search(rb"/ByteRange \[ 0 ([0-9]{10})", signed_pdf)
    start, end = position.span(1)
    modified = signed_pdf[:start] + b"0000000001" + signed_pdf[end:]
    with pytest.raises(PdfSignatureError, match="Cakupan tanda tangan"):
        verify_pdf(modified)


def test_verify_rejects_an_appended_revision(signed_pdf):
    writer = PdfWriter(BytesIO(signed_pdf), incremental=True)
    writer.add_metadata({"/Title": "Perubahan setelah tanda tangan"})
    buffer = BytesIO()
    writer.write(buffer)
    modified = buffer.getvalue()
    assert modified.startswith(signed_pdf)
    with pytest.raises(PdfSignatureError, match="Revisi PDF|Cakupan tanda tangan"):
        verify_pdf(modified)
    with pytest.raises(PdfSignatureError, match="Cakupan tanda tangan"):
        verify_pdf(signed_pdf + b"\n")


def test_sign_rejects_bad_passphrase_and_unregistered_key(original_pdf, signing_key):
    private_pem, certificate = signing_key
    with pytest.raises(PdfSignatureError, match="Private key atau passphrase"):
        sign_pdf(original_pdf, private_pem, b"passphrase-wrong", certificate)
    _, other_cert = generate_signing_key(2, PASSPHRASE)
    with pytest.raises(PdfSignatureError, match="Private key atau passphrase"):
        sign_pdf(original_pdf, private_pem, PASSPHRASE, other_cert)


def test_unsigned_malformed_and_already_signed_pdfs(original_pdf, signed_pdf, signing_key):
    with pytest.raises(UnsignedPdf):
        verify_pdf(original_pdf)
    with pytest.raises(PdfSignatureError):
        verify_pdf(b"%PDF-1.4\ndummy rusak")
    private_pem, certificate = signing_key
    with pytest.raises(PdfSignatureError, match="sudah memiliki field"):
        sign_pdf(signed_pdf, private_pem, PASSPHRASE, certificate)


@pytest.mark.skipif(shutil.which("openssl") is None, reason="OpenSSL belum tersedia")
def test_cms_is_verified_by_openssl(signed_pdf, tmp_path):
    _, start, end, _ = map(int, _embedded_signature(signed_pdf)["/ByteRange"])
    padded_cms = bytes.fromhex(signed_pdf[start + 1:end - 1].decode("ascii"))
    _, _, _, header, body, _ = parser.parse(padded_cms)
    cms_path = tmp_path / "signature.der"
    content_path = tmp_path / "signed-bytes.bin"
    cms_path.write_bytes(header + body)
    signed_bytes = signed_pdf[:start] + signed_pdf[end:]
    content_path.write_bytes(signed_bytes)
    result = subprocess.run(
        ["openssl", "cms", "-verify", "-binary", "-noverify", "-inform", "DER",
         "-in", str(cms_path), "-content", str(content_path)],
        capture_output=True, check=True, timeout=15,
    )
    assert result.stdout == signed_bytes
