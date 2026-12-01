from hashlib import sha256
from io import BytesIO
from pathlib import Path

import pytest
from flask import request
from pypdf import PdfWriter
from sqlalchemy.exc import SQLAlchemyError

from app import db
from app.crypto import sharing
from app.models import AuditLog, Document, Resident, ShareGrant, ShareRequest, Ticket, UserKey
from app.signatures.keys import generate_signing_key
from app.signatures.models import PdfSignature, SigningKey
from app.signatures.pdf import sign_pdf

PASSPHRASE = "passphrase-dummy-pdf"
KEYS = "/tanda-tangan/kunci"
VERIFY = "/tanda-tangan/verifikasi"


@pytest.fixture
def attachment(app, client, login):
    with app.app_context():
        resident = Resident.query.join(Resident.user).filter_by(username="warga_b").one()
        ticket = Ticket(resident_id=resident.id, service_type="Surat Keterangan Domisili", description="Uji dummy")
        db.session.add(ticket)
        db.session.commit()
        ticket_id = ticket.id
    writer = PdfWriter()
    writer.add_blank_page(595, 842)
    writer.add_metadata({"/Title": "Surat domisili dummy"})
    buffer = BytesIO()
    writer.write(buffer)
    original = buffer.getvalue()
    login("warga_b")
    response = client.post(
        f"/tiket/{ticket_id}/lampiran", data={"attachment": (BytesIO(original), "domisili.pdf")},
    )
    assert response.status_code == 302
    with app.app_context():
        document_id = Document.query.filter_by(ticket_id=ticket_id).one().id
    return ticket_id, document_id, original


def _sign_url(ticket_id, document_id):
    return f"/tanda-tangan/tiket/{ticket_id}/lampiran/{document_id}"


def _make_key(client, version=0):
    response = client.post(KEYS, data={"version": version, "passphrase": PASSPHRASE, "confirmation": PASSPHRASE})
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert response.data.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    return response.data


def _sign(client, ticket_id, document_id, pem, passphrase=PASSPHRASE, version=1):
    return client.post(_sign_url(ticket_id, document_id), data={
        "private_key": (BytesIO(pem), "kunci-demo.pem"), "passphrase": passphrase,
        "version": version, "consent": "yes",
    })


def _download(client, ticket_id, document_id):
    response = client.get(f"/tiket/{ticket_id}/lampiran/{document_id}/unduh")
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    return response.data


def test_owner_signs_real_attachment_and_admin_verifies(app, client, login, attachment):
    ticket_id, document_id, original = attachment
    sign_url = _sign_url(ticket_id, document_id)
    assert b"Buat kunci tanda tangan" in client.get(sign_url).data
    pem = _make_key(client)
    assert _sign(client, ticket_id, document_id, pem, passphrase="passphrase-salah").status_code == 400
    response = _sign(client, ticket_id, document_id, pem)
    assert response.status_code == 302
    with app.app_context():
        record = PdfSignature.query.one()
        signed_id = record.signed_document_id
        key = SigningKey.query.one()
        stored = record.signed_document
        assert record.source_document_id == document_id
        assert record.signing_key_id == key.id
        assert stored.algorithm == "AES-256-GCM"
        assert not (Path(app.config["PRIVATE_STORAGE_DIR"]) / stored.ciphertext_path).read_bytes().startswith(b"%PDF-")
        assert AuditLog.query.filter_by(action="tandatangani_pdf", resource_id=str(signed_id)).count() == 1
        assert UserKey.query.count() == 0
        key_id, fingerprint, signed_digest = key.id, key.fingerprint, record.sha256
    assert client.get(f"{KEYS}/{key_id}/sertifikat").data
    assert client.get(response.location).headers["Cache-Control"] == "no-store"
    assert b'data-verification-status="valid"' in client.get(response.location).data
    assert _download(client, ticket_id, document_id) == original
    assert sha256(_download(client, ticket_id, signed_id)).hexdigest() == signed_digest
    assert _sign(client, ticket_id, document_id, pem).status_code == 409

    _make_key(client, 1)
    assert fingerprint.encode() in client.get(response.location).data
    admin = app.test_client()
    admin.post("/auth/login", data={"username": "admin", "password": "rahasia"})
    assert admin.get(sign_url).status_code == 403
    assert b'data-verification-status="valid"' in admin.get(response.location).data
    assert b"Verifikasi PDF" in admin.get(f"/admin/tiket/{ticket_id}").data


def test_third_party_cannot_sign_or_verify_another_tickets_attachment(app, attachment):
    ticket_id, document_id, _ = attachment
    sign_url = _sign_url(ticket_id, document_id)
    assert app.test_client().get(sign_url).status_code == 302
    other = app.test_client()
    other.post("/auth/login", data={"username": "warga_a", "password": "rahasia"})
    assert other.post(sign_url).status_code == 404
    assert other.get(sign_url + "/verifikasi").status_code == 404
    assert other.get(_sign_url(ticket_id + 1, document_id)).status_code == 404
    with app.app_context():
        assert PdfSignature.query.count() == 0


def test_external_verifier_distinguishes_unsigned_unknown_and_modified_pdfs(client, attachment):
    _, _, original = attachment
    pem, cert = generate_signing_key(99, PASSPHRASE.encode())
    unknown = sign_pdf(original, pem, PASSPHRASE.encode(), cert)
    different = unknown.replace(b"domisili", b"Domisili", 1)
    for data, status in [(original, b"unsigned"), (unknown, b"unknown"), (different, b"invalid")]:
        response = client.post(VERIFY, data={"pdf": (BytesIO(data), "dokumen.pdf")})
        assert response.status_code == 200
        assert b'data-verification-status="' + status + b'"' in response.data


def test_verification_upload_stays_in_memory_above_werkzeug_spool_threshold(app):
    with app.test_request_context(VERIFY, method="POST", data={
        "pdf": (BytesIO(b"x" * 600_000), "dummy.pdf"),
    }):
        assert isinstance(request.files["pdf"].stream, BytesIO)


def test_signing_cleans_up_ciphertext_on_database_failure(app, client, attachment, monkeypatch):
    ticket_id, document_id, _ = attachment
    pem = _make_key(client)
    storage = Path(app.config["PRIVATE_STORAGE_DIR"])
    before = set(storage.glob("*.bin"))

    def fail_commit():
        raise SQLAlchemyError("Simulasi gagal commit")

    with monkeypatch.context() as patch:
        patch.setattr(db.session, "commit", fail_commit)
        assert _sign(client, ticket_id, document_id, pem).status_code == 500

    assert set(storage.glob("*.bin")) == before
    with app.app_context():
        assert PdfSignature.query.count() == 0
        assert Document.query.filter_by(ticket_id=ticket_id).count() == 1


def test_shared_signed_attachment_retains_identical_bytes_and_verifies(app, client, attachment):
    app.config["SHARE_RSA_BITS"] = 2048
    ticket_id, document_id, _ = attachment
    result = _sign(client, ticket_id, document_id, _make_key(client))
    assert result.status_code == 302
    with app.app_context():
        signed_id = PdfSignature.query.one().signed_document_id
    expected = _download(client, ticket_id, signed_id)

    recipient = app.test_client()
    recipient.post("/auth/login", data={"username": "warga_a", "password": "rahasia"})
    recipient_key = recipient.post("/berbagi/kunci", data={
        "passphrase": PASSPHRASE, "passphrase_confirm": PASSPHRASE,
    })
    assert recipient_key.status_code == 200
    request = recipient.post("/berbagi/minta", data={"username": "warga_b", "purpose": "Uji berbagi PDF"})
    assert request.status_code == 302
    with app.app_context():
        request_id = ShareRequest.query.one().id
    approve = f"/berbagi/{request_id}/setujui"
    assert "bertanda tangan" in client.get(approve).get_data(as_text=True)
    assert client.post(approve, data={
        "document_id": signed_id, "expiry_days": "3", "max_downloads": "3", "fingerprint_confirmed": "yes",
    }).status_code == 302
    with app.app_context():
        package = ShareGrant.query.one().key_package_b64
    key = sharing.unwrap_with_private(recipient_key.data, PASSPHRASE.encode(), sharing.unb64(package))
    shared = recipient.post(f"/berbagi/{request_id}/akses", data={"share_key": sharing.b64(key)})
    assert shared.status_code == 200
    assert shared.data == expected
    assert recipient.get(result.location).status_code == 404
    verification = recipient.post(VERIFY, data={"pdf": (BytesIO(shared.data), "signed.pdf")})
    assert b'data-verification-status="valid"' in verification.data
