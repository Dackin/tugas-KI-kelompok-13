"""Tes alur berbagi data: otorisasi lintas-user, serangan, dan siklus hidup grant.

Peran dalam tes:
    warga_b = pemilik data, warga_a = pemohon, warga_c = pihak ketiga,
    admin   = pengurus (tidak boleh memakai fitur berbagi).
"""

import base64
import io
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from werkzeug.security import generate_password_hash

from app import db
from app.crypto import get_master_key, sharing
from app.crypto.storage import encrypt_file
from app.models import (
    AuditLog,
    Document,
    Resident,
    ShareGrant,
    ShareRequest,
    Ticket,
    User,
    UserKey,
    utcnow,
)

PASSPHRASE = "passphrase-uji-1234"
PDF_B = b"%PDF-1.4 KK_RAHASIA_WARGA_B"
PDF_C = b"%PDF-1.4 DOKUMEN_WARGA_C"
ROOT = Path(__file__).resolve().parents[1]

_KEYPAIRS = {}


def _keypair(name):
    """Keypair 2048-bit di-cache agar tes cepat."""
    if name not in _KEYPAIRS:
        _KEYPAIRS[name] = sharing.generate_keypair(
            PASSPHRASE.encode(), key_size=2048
        )
    return _KEYPAIRS[name]


def _uid(app, username):
    with app.app_context():
        return User.query.filter_by(username=username).one().id


def _make_doc(app, username, filename, data):
    with app.app_context():
        user = User.query.filter_by(username=username).one()
        resident = Resident.query.filter_by(user_id=user.id).one()
        ticket = Ticket(
            resident_id=resident.id, service_type="Lainnya", description="uji"
        )
        db.session.add(ticket)
        db.session.flush()
        stored = encrypt_file(
            data,
            storage_root=app.config["PRIVATE_STORAGE_DIR"],
            key=get_master_key(app.config),
            context={
                "ticket_id": ticket.id,
                "uploaded_by_user_id": user.id,
                "original_filename": filename,
            },
        )
        doc = Document(
            ticket_id=ticket.id,
            uploaded_by_user_id=user.id,
            original_filename=filename,
            ciphertext_path=stored.ciphertext_path,
            algorithm=stored.algorithm,
            crypto_metadata_json=stored.crypto_metadata_json,
            content_type="application/pdf",
            size_bytes=len(data),
        )
        db.session.add(doc)
        db.session.commit()
        return doc.id


def _give_key(app, username):
    private_pem, public_pem = _keypair(username)
    with app.app_context():
        db.session.add(
            UserKey(
                user_id=User.query.filter_by(username=username).one().id,
                public_key_pem=public_pem.decode(),
                fingerprint=sharing.fingerprint(public_pem),
            )
        )
        db.session.commit()
    return private_pem


def _client(app, username):
    c = app.test_client()
    r = c.post("/auth/login", data={"username": username, "password": "rahasia"})
    assert r.status_code == 302
    return c


@pytest.fixture
def world(app):
    """warga_c + dokumen B dan C + kunci A dan B, di atas fixture app."""
    with app.app_context():
        c = User(
            username="warga_c",
            password_hash=generate_password_hash("rahasia"),
            role="warga",
        )
        db.session.add(c)
        db.session.flush()
        db.session.add(Resident(user_id=c.id, full_name="Warga C", address="Jl. C"))
        db.session.commit()
    doc_b = _make_doc(app, "warga_b", "kk_b.pdf", PDF_B)
    doc_c = _make_doc(app, "warga_c", "kk_c.pdf", PDF_C)
    _give_key(app, "warga_a")
    _give_key(app, "warga_b")
    return {"doc_b": doc_b, "doc_c": doc_c}


def _request(app, doc_id=None):
    """A meminta ke B. Mengembalikan request_id."""
    a = _client(app, "warga_a")
    r = a.post("/berbagi/minta", data={"username": "warga_b", "purpose": "KK untuk surat"})
    assert r.status_code == 302
    with app.app_context():
        return ShareRequest.query.order_by(ShareRequest.id.desc()).first().id


def _approve(app, request_id, doc_id, **overrides):
    data = {
        "document_id": doc_id,
        "expiry_days": "3",
        "max_downloads": "3",
        "fingerprint_confirmed": "yes",
    }
    data.update(overrides)
    return _client(app, "warga_b").post(f"/berbagi/{request_id}/setujui", data=data)


def _grant(app, request_id):
    with app.app_context():
        return ShareGrant.query.filter_by(request_id=request_id).one()


def _real_share_key(app, request_id):
    """Alur pemohon sungguhan: buka key package dengan private key A."""
    with app.app_context():
        package = ShareGrant.query.filter_by(request_id=request_id).one().key_package_b64
    private_pem, _ = _keypair("warga_a")
    return sharing.b64(
        sharing.unwrap_with_private(private_pem, PASSPHRASE.encode(), base64.b64decode(package))
    )


def _approved(app, world):
    rid = _request(app)
    assert _approve(app, rid, world["doc_b"]).status_code == 302
    return rid


# ------------------------------------------------------------ kunci saya ---


def test_generate_key_stores_only_public_key(app, world):
    app.config["SHARE_RSA_BITS"] = 2048
    c = _client(app, "warga_c")
    r = c.post(
        "/berbagi/kunci",
        data={"passphrase": PASSPHRASE, "passphrase_confirm": PASSPHRASE},
    )
    assert r.status_code == 200
    assert "attachment" in r.headers["Content-Disposition"]
    assert r.headers["Cache-Control"] == "no-store"
    private_pem = r.data
    assert b"ENCRYPTED PRIVATE KEY" in private_pem
    with app.app_context():
        row = UserKey.query.filter_by(user_id=_uid(app, "warga_c")).one()
        assert "PRIVATE" not in row.public_key_pem
        assert row.public_key_pem.startswith("-----BEGIN PUBLIC KEY-----")
        # Private key hanya terbuka dengan passphrase yang benar.
        sharing.unwrap_with_private  # noqa: B018 (dokumentasi)
        from cryptography.hazmat.primitives import serialization

        serialization.load_pem_private_key(private_pem, PASSPHRASE.encode())
        with pytest.raises(ValueError):
            serialization.load_pem_private_key(private_pem, b"salah-salah-salah")


def test_generate_key_rejects_weak_or_mismatched_passphrase(app, world):
    c = _client(app, "warga_c")
    assert c.post("/berbagi/kunci", data={"passphrase": "pendek", "passphrase_confirm": "pendek"}).status_code == 400
    assert c.post(
        "/berbagi/kunci",
        data={"passphrase": PASSPHRASE, "passphrase_confirm": PASSPHRASE + "x"},
    ).status_code == 400
    with app.app_context():
        assert UserKey.query.filter_by(user_id=_uid(app, "warga_c")).count() == 0


def test_rotating_key_revokes_old_one(app, world):
    app.config["SHARE_RSA_BITS"] = 2048
    c = _client(app, "warga_a")
    c.post("/berbagi/kunci", data={"passphrase": PASSPHRASE, "passphrase_confirm": PASSPHRASE})
    with app.app_context():
        keys = UserKey.query.filter_by(user_id=_uid(app, "warga_a")).order_by(UserKey.id).all()
        assert len(keys) == 2
        assert keys[0].revoked_at is not None and keys[1].revoked_at is None


# --------------------------------------------------------------- permintaan ---


def test_request_creates_pending_and_is_audited(app, world):
    rid = _request(app)
    with app.app_context():
        req = db.session.get(ShareRequest, rid)
        assert (req.status, req.purpose) == ("pending", "KK untuk surat")
        assert AuditLog.query.filter_by(action="minta_akses").count() == 1


def test_request_to_self_or_unknown_or_admin_creates_nothing(app, world):
    a = _client(app, "warga_a")
    for target in ("warga_a", "tidak_ada", "admin"):
        r = a.post("/berbagi/minta", data={"username": target, "purpose": "uji"})
        assert r.status_code == 302  # respons seragam: tidak membocorkan username
    with app.app_context():
        assert ShareRequest.query.count() == 0


def test_duplicate_pending_request_is_ignored(app, world):
    _request(app)
    _request(app)
    with app.app_context():
        assert ShareRequest.query.count() == 1


def test_requester_cannot_choose_document(app, world):
    """Form permintaan tidak punya field dokumen; input tambahan diabaikan."""
    a = _client(app, "warga_a")
    a.post(
        "/berbagi/minta",
        data={"username": "warga_b", "purpose": "uji", "document_id": world["doc_b"]},
    )
    with app.app_context():
        assert ShareGrant.query.count() == 0


# ------------------------------------------------------------------ setujui ---


def test_full_happy_path_requester_gets_identical_bytes(app, world):
    rid = _approved(app, world)
    k = _real_share_key(app, rid)
    r = _client(app, "warga_a").post(f"/berbagi/{rid}/akses", data={"share_key": k})
    assert r.status_code == 200
    assert r.data == PDF_B
    assert 'filename="kk_b.pdf"' in r.headers["Content-Disposition"] or "kk_b.pdf" in r.headers["Content-Disposition"]
    with app.app_context():
        assert db.session.get(ShareRequest, rid).status == "approved"
        assert ShareGrant.query.one().download_count == 1
        assert AuditLog.query.filter_by(action="akses_berhasil").count() == 1


def test_stored_materials_do_not_contain_plaintext_key_or_data(app, world):
    rid = _approved(app, world)
    k_b64 = _real_share_key(app, rid)
    k = base64.b64decode(k_b64)
    g = _grant(app, rid)
    storage = Path(app.config["PRIVATE_STORAGE_DIR"])
    for value in (g.wrapped_key_at_rest, (g.key_package_b64 or "").encode(), g.crypto_metadata_json.encode()):
        assert k not in value and k_b64.encode() not in value
    share_file = (storage / g.ciphertext_path).read_bytes()
    assert PDF_B not in share_file and k not in share_file
    # K di server hanya bisa dibuka dengan master key + share_uid yang benar.
    assert sharing.unwrap_at_rest(get_master_key(app.config), g.wrapped_key_at_rest, g.share_uid) == k


def test_approve_requires_fingerprint_confirmation(app, world):
    rid = _request(app)
    r = _approve(app, rid, world["doc_b"], fingerprint_confirmed="")
    assert r.status_code == 400
    with app.app_context():
        assert ShareGrant.query.count() == 0
        assert db.session.get(ShareRequest, rid).status == "pending"


def test_owner_cannot_share_document_not_theirs(app, world):
    rid = _request(app)
    r = _approve(app, rid, world["doc_c"])  # dokumen milik C
    assert r.status_code == 400
    with app.app_context():
        assert ShareGrant.query.count() == 0


def test_owner_cannot_share_nonexistent_or_garbage_document(app, world):
    rid = _request(app)
    assert _approve(app, rid, 99999).status_code == 400
    assert _approve(app, rid, "abc").status_code == 400
    assert _approve(app, rid, world["doc_b"], expiry_days="9999").status_code == 400
    assert _approve(app, rid, world["doc_b"], max_downloads="0").status_code == 400


def test_approve_fails_if_requester_has_no_key(app):
    # Fixture 'world' tidak dipakai: tidak ada yang punya kunci.
    with app.app_context():
        pass
    doc = _make_doc(app, "warga_b", "kk_b.pdf", PDF_B)
    rid = _request(app)
    assert _approve(app, rid, doc).status_code == 400


def test_third_party_cannot_view_or_approve_someone_elses_request(app, world):
    rid = _request(app)
    c = _client(app, "warga_c")
    assert c.get(f"/berbagi/{rid}/setujui").status_code == 404
    assert c.post(f"/berbagi/{rid}/setujui", data={"document_id": world["doc_c"], "expiry_days": "1", "max_downloads": "1", "fingerprint_confirmed": "yes"}).status_code == 404
    assert c.post(f"/berbagi/{rid}/tolak").status_code == 404
    # Pemohon sendiri juga tidak boleh menyetujui permintaannya.
    a = _client(app, "warga_a")
    assert a.post(f"/berbagi/{rid}/setujui", data={}).status_code == 404


def test_reject_closes_request(app, world):
    rid = _request(app)
    assert _client(app, "warga_b").post(f"/berbagi/{rid}/tolak").status_code == 302
    with app.app_context():
        assert db.session.get(ShareRequest, rid).status == "rejected"
    assert _approve(app, rid, world["doc_b"]).status_code == 302  # redirect: sudah diproses
    with app.app_context():
        assert ShareGrant.query.count() == 0


# --------------------------------------------------------------------- IDOR ---


def test_third_party_cannot_access_or_see_package(app, world):
    rid = _approved(app, world)
    k = _real_share_key(app, rid)
    c = _client(app, "warga_c")
    assert c.post(f"/berbagi/{rid}/akses", data={"share_key": k}).status_code == 404
    assert c.get(f"/berbagi/{rid}/paket").status_code == 404
    assert c.post(f"/berbagi/{rid}/cabut").status_code == 404
    # Pemohon pun bukan pemilik: tidak boleh melihat paket/mencabut.
    a = _client(app, "warga_a")
    assert a.get(f"/berbagi/{rid}/paket").status_code == 404
    assert a.post(f"/berbagi/{rid}/cabut").status_code == 404


def test_owner_cannot_use_access_route(app, world):
    rid = _approved(app, world)
    k = _real_share_key(app, rid)
    assert _client(app, "warga_b").post(f"/berbagi/{rid}/akses", data={"share_key": k}).status_code == 404


def test_access_via_get_is_not_allowed(app, world):
    """Kunci tidak boleh lewat URL: route akses hanya menerima POST."""
    rid = _approved(app, world)
    r = _client(app, "warga_a").get(f"/berbagi/{rid}/akses?share_key=abc")
    assert r.status_code == 405


def test_share_copy_of_one_requester_does_not_open_for_another(app, world):
    """AAD mengikat pemohon: salinan A tidak bisa dibuka lewat permintaan lain."""
    rid = _approved(app, world)
    k_b64 = _real_share_key(app, rid)
    g = _grant(app, rid)
    aad_wrong = sharing.share_aad(g.share_uid, _uid(app, "warga_b"), _uid(app, "warga_c"), g.document_id)
    with pytest.raises(Exception):
        sharing.decrypt_share_copy(
            ciphertext_path=g.ciphertext_path,
            storage_root=app.config["PRIVATE_STORAGE_DIR"],
            share_key=base64.b64decode(k_b64),
            metadata=g.crypto_metadata_json,
            aad=aad_wrong,
        )


# ------------------------------------------------------------------ serangan ---


def test_wrong_key_rejected_and_counted(app, world):
    rid = _approved(app, world)
    a = _client(app, "warga_a")
    wrong = sharing.b64(sharing.new_share_key())
    r = a.post(f"/berbagi/{rid}/akses", data={"share_key": wrong})
    assert r.status_code == 400
    assert PDF_B not in r.data
    assert a.post(f"/berbagi/{rid}/akses", data={"share_key": "bukan base64!"}).status_code == 400
    with app.app_context():
        assert ShareGrant.query.one().failed_attempts == 2
        assert AuditLog.query.filter_by(action="akses_gagal").count() == 2


def test_grant_locks_after_too_many_wrong_keys(app, world):
    rid = _approved(app, world)
    a = _client(app, "warga_a")
    for _ in range(5):
        assert a.post(f"/berbagi/{rid}/akses", data={"share_key": sharing.b64(sharing.new_share_key())}).status_code == 400
    # Setelah terkunci, bahkan K yang benar ditolak dan salinan terhapus.
    with app.app_context():
        g = ShareGrant.query.one()
        assert db.session.get(ShareRequest, rid).status == "revoked"
        assert g.ciphertext_path is None and g.wrapped_key_at_rest is None
        assert AuditLog.query.filter_by(action="akses_terkunci").count() == 1
    assert len(list(Path(app.config["PRIVATE_STORAGE_DIR"]).glob("share-*.bin"))) == 0


def test_error_response_is_uniform_for_wrong_key_and_garbage(app, world):
    rid = _approved(app, world)
    a = _client(app, "warga_a")
    r1 = a.post(f"/berbagi/{rid}/akses", data={"share_key": sharing.b64(sharing.new_share_key())})
    r2 = a.post(f"/berbagi/{rid}/akses", data={"share_key": "###"})
    assert r1.status_code == r2.status_code == 400
    assert r1.data == r2.data


def test_tampered_share_copy_rejected(app, world):
    rid = _approved(app, world)
    k = _real_share_key(app, rid)
    g = _grant(app, rid)
    path = Path(app.config["PRIVATE_STORAGE_DIR"]) / g.ciphertext_path
    raw = bytearray(path.read_bytes())
    raw[len(raw) // 2] ^= 0x01
    path.write_bytes(bytes(raw))
    r = _client(app, "warga_a").post(f"/berbagi/{rid}/akses", data={"share_key": k})
    assert r.status_code == 400
    assert PDF_B not in r.data


def test_tampered_metadata_rejected(app, world):
    rid = _approved(app, world)
    k = _real_share_key(app, rid)
    with app.app_context():
        g = ShareGrant.query.one()
        g.crypto_metadata_json = g.crypto_metadata_json.replace('"version":1', '"version":2')
        db.session.commit()
    assert _client(app, "warga_a").post(f"/berbagi/{rid}/akses", data={"share_key": k}).status_code == 400


def test_swapping_ciphertext_between_grants_rejected(app, world):
    """Menukar file salinan antar grant gagal karena AAD berbeda."""
    rid1 = _approved(app, world)
    doc2 = _make_doc(app, "warga_b", "lain.pdf", b"%PDF-1.4 LAIN")
    rid2 = _request(app)
    assert _approve(app, rid2, doc2).status_code == 302
    with app.app_context():
        g1 = ShareGrant.query.filter_by(request_id=rid1).one()
        g2 = ShareGrant.query.filter_by(request_id=rid2).one()
        g1.ciphertext_path, g2.ciphertext_path = g2.ciphertext_path, g1.ciphertext_path
        g1.crypto_metadata_json, g2.crypto_metadata_json = g2.crypto_metadata_json, g1.crypto_metadata_json
        db.session.commit()
    k1 = _real_share_key(app, rid1)
    assert _client(app, "warga_a").post(f"/berbagi/{rid1}/akses", data={"share_key": k1}).status_code == 400


def test_key_package_useless_without_requesters_private_key(app, world):
    """Paket yang bocor di WhatsApp tidak bisa dibuka private key orang lain."""
    rid = _approved(app, world)
    with app.app_context():
        package = base64.b64decode(ShareGrant.query.one().key_package_b64)
    other_private, _ = _keypair("warga_b")  # bukan pasangan kunci A
    with pytest.raises(Exception):
        sharing.unwrap_with_private(other_private, PASSPHRASE.encode(), package)


def test_public_key_substitution_is_visible_via_fingerprint(app, world):
    """Jika kunci pemohon diganti, fingerprint yang ditampilkan ikut berubah."""
    rid = _request(app)
    b = _client(app, "warga_b")
    before = b.get(f"/berbagi/{rid}/setujui").get_data(as_text=True)
    _, fake_pub = sharing.generate_keypair(PASSPHRASE.encode(), key_size=2048)
    with app.app_context():
        db.session.add(
            UserKey(
                user_id=_uid(app, "warga_a"),
                public_key_pem=fake_pub.decode(),
                fingerprint=sharing.fingerprint(fake_pub),
            )
        )
        db.session.commit()
    after = b.get(f"/berbagi/{rid}/setujui").get_data(as_text=True)
    real_fp = sharing.format_fingerprint(sharing.fingerprint(_keypair("warga_a")[1]))
    fake_fp = sharing.format_fingerprint(sharing.fingerprint(fake_pub))
    assert real_fp in before and fake_fp not in before
    assert fake_fp in after and real_fp not in after


# ------------------------------------------------------- siklus hidup grant ---


def test_revoke_deletes_copy_and_blocks_access(app, world):
    rid = _approved(app, world)
    k = _real_share_key(app, rid)
    g = _grant(app, rid)
    path = Path(app.config["PRIVATE_STORAGE_DIR"]) / g.ciphertext_path
    assert path.exists()
    assert _client(app, "warga_b").post(f"/berbagi/{rid}/cabut").status_code == 302
    assert not path.exists()
    with app.app_context():
        g = ShareGrant.query.one()
        assert g.wrapped_key_at_rest is None and g.key_package_b64 is None
        assert db.session.get(ShareRequest, rid).status == "revoked"
    assert _client(app, "warga_a").post(f"/berbagi/{rid}/akses", data={"share_key": k}).status_code == 403
    # Dokumen asli milik pemilik tidak terpengaruh.
    with app.app_context():
        assert db.session.get(Document, world["doc_b"]) is not None


def test_expired_grant_is_denied_and_cleaned(app, world):
    rid = _approved(app, world)
    k = _real_share_key(app, rid)
    with app.app_context():
        db.session.get(ShareRequest, rid).expires_at = utcnow() - timedelta(minutes=1)
        db.session.commit()
    assert _client(app, "warga_a").post(f"/berbagi/{rid}/akses", data={"share_key": k}).status_code == 403
    with app.app_context():
        assert db.session.get(ShareRequest, rid).status == "expired"
        assert ShareGrant.query.one().ciphertext_path is None
    assert len(list(Path(app.config["PRIVATE_STORAGE_DIR"]).glob("share-*.bin"))) == 0


def test_download_limit_enforced_and_copy_removed(app, world):
    rid = _request(app)
    assert _approve(app, rid, world["doc_b"], max_downloads="2").status_code == 302
    k = _real_share_key(app, rid)
    a = _client(app, "warga_a")
    assert a.post(f"/berbagi/{rid}/akses", data={"share_key": k}).data == PDF_B
    assert a.post(f"/berbagi/{rid}/akses", data={"share_key": k}).data == PDF_B
    assert a.post(f"/berbagi/{rid}/akses", data={"share_key": k}).status_code == 403
    with app.app_context():
        assert ShareGrant.query.one().download_count == 2
        assert db.session.get(ShareRequest, rid).status == "expired"
    assert len(list(Path(app.config["PRIVATE_STORAGE_DIR"]).glob("share-*.bin"))) == 0


def test_pending_request_has_no_access(app, world):
    rid = _request(app)
    r = _client(app, "warga_a").post(f"/berbagi/{rid}/akses", data={"share_key": sharing.b64(sharing.new_share_key())})
    assert r.status_code == 403


def test_reissue_package_after_requester_rotates_key(app, world):
    rid = _approved(app, world)
    k_before = _real_share_key(app, rid)
    # A merotasi kunci: public key baru, private key baru.
    new_private, new_public = sharing.generate_keypair(PASSPHRASE.encode(), key_size=2048)
    with app.app_context():
        for key in UserKey.query.filter_by(user_id=_uid(app, "warga_a")):
            key.revoked_at = utcnow()
        db.session.add(
            UserKey(
                user_id=_uid(app, "warga_a"),
                public_key_pem=new_public.decode(),
                fingerprint=sharing.fingerprint(new_public),
            )
        )
        db.session.commit()
    b = _client(app, "warga_b")
    assert b.post(f"/berbagi/{rid}/paket-ulang", data={}).status_code == 302  # tanpa konfirmasi
    assert _grant(app, rid).recipient_fingerprint != sharing.fingerprint(new_public)
    b.post(f"/berbagi/{rid}/paket-ulang", data={"fingerprint_confirmed": "yes"})
    g = _grant(app, rid)
    assert g.recipient_fingerprint == sharing.fingerprint(new_public)
    k_after = sharing.unwrap_with_private(new_private, PASSPHRASE.encode(), base64.b64decode(g.key_package_b64))
    assert k_after == base64.b64decode(k_before)  # K sama, hanya bungkusnya yang baru


# --------------------------------------------------------------------- admin ---


def test_admin_cannot_use_sharing_routes(app, world):
    rid = _approved(app, world)
    k = _real_share_key(app, rid)
    admin = _client(app, "admin")
    assert admin.post(f"/berbagi/{rid}/akses", data={"share_key": k}).status_code == 403
    for path in ("/berbagi/saya", "/berbagi/masuk", "/berbagi/minta", "/berbagi/kunci", f"/berbagi/{rid}/paket", f"/berbagi/{rid}/setujui"):
        assert admin.get(path).status_code == 403, path
    assert admin.post(f"/berbagi/{rid}/cabut").status_code == 403


def test_anonymous_is_redirected_to_login(client):
    for path in ("/berbagi/saya", "/berbagi/masuk", "/berbagi/kunci"):
        r = client.get(path)
        assert r.status_code == 302 and "/auth/login" in r.headers["Location"]
    assert client.post("/berbagi/1/akses", data={}).status_code == 302


# ------------------------------------------------------------ halaman & skrip ---


def test_pages_render_for_warga(app, world):
    rid = _approved(app, world)
    a, b = _client(app, "warga_a"), _client(app, "warga_b")
    for c, path in (
        (a, "/berbagi/saya"),
        (a, "/berbagi/minta"),
        (a, "/berbagi/kunci"),
        (b, "/berbagi/masuk"),
        (b, f"/berbagi/{rid}/paket"),
    ):
        assert c.get(path).status_code == 200, path
    page = b.get(f"/berbagi/{rid}/paket").get_data(as_text=True)
    assert _grant(app, rid).key_package_b64 in page


def test_sharing_responses_disable_browser_caching(app, world):
    rid = _approved(app, world)
    k = _real_share_key(app, rid)
    pending = _request(app)  # permintaan baru agar halaman setujui bisa dirender
    a, b = _client(app, "warga_a"), _client(app, "warga_b")

    responses = (
        a.get("/berbagi/saya"),
        a.get("/berbagi/minta"),
        a.get("/berbagi/kunci"),
        b.get("/berbagi/masuk"),
        b.get(f"/berbagi/{rid}/paket"),
        b.get(f"/berbagi/{pending}/setujui"),
        a.post(f"/berbagi/{rid}/akses", data={"share_key": k}),
    )
    for response in responses:
        assert response.status_code == 200
        assert response.headers["Cache-Control"] == "no-store"
        assert response.headers["Pragma"] == "no-cache"
        assert response.headers["Expires"] == "0"


def test_unwrap_script_matches_server_package(app, world, tmp_path):
    """Skrip pemohon menghasilkan K yang sama dengan yang dipakai server."""
    rid = _approved(app, world)
    private_pem, _ = _keypair("warga_a")
    key_file = tmp_path / "kunci.pem"
    key_file.write_bytes(private_pem)
    pkg_file = tmp_path / "paket.txt"
    pkg_file.write_text(_grant(app, rid).key_package_b64)

    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import unwrap_key
    finally:
        sys.path.pop(0)
    k = unwrap_key.unwrap(private_pem, PASSPHRASE.encode(), pkg_file.read_text())
    assert sharing.b64(k) == _real_share_key(app, rid)
    r = _client(app, "warga_a").post(f"/berbagi/{rid}/akses", data={"share_key": sharing.b64(k)})
    assert r.data == PDF_B
    with pytest.raises(ValueError):
        unwrap_key.unwrap(private_pem, b"salah-salah-salah", pkg_file.read_text())
