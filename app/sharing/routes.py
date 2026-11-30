# Tugas 2: berbagi data privat antar warga dengan kunci simetris per-share.
#
# Prinsip:
#   * Semua route hanya untuk role "warga" (admin tidak bisa mengakses share).
#   * Kepemilikan selalu dicek lewat query berbasis current_user, bukan input.
#   * Private key dan passphrase tidak pernah disimpan, dicatat, atau masuk session.
#   * Kunci simetris K tidak pernah lewat URL; hanya lewat body POST.

import io
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_login import current_user

from app.auth.utils import normalize_username, role_required
from app.crypto import get_master_key
from app.crypto import sharing as share_crypto
from app.crypto.errors import CryptoError
from app.crypto.storage import decrypt_file
from app.extensions import db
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

sharing_bp = Blueprint("sharing", __name__, url_prefix="/berbagi")
logger = logging.getLogger(__name__)


@sharing_bp.after_request
def _disable_browser_caching(response):
    """Jangan simpan halaman/paket/unduhan berbagi di cache browser atau proxy."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


MAX_PURPOSE_LENGTH = 500
MIN_PASSPHRASE_LENGTH = 12
MAX_FAILED_ATTEMPTS = 5
EXPIRY_CHOICES = (1, 3, 7)  # hari
DOWNLOAD_CHOICES = (1, 2, 3, 5)

warga_required = role_required("warga")


# ---------------------------------------------------------------- helpers ---


def _aware(value):
    """SQLite mengembalikan datetime naif; anggap UTC."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _audit(action, resource_id, detail=None):
    db.session.add(
        AuditLog(
            actor_user_id=current_user.id,
            action=action,
            resource_type="share",
            resource_id=str(resource_id),
            detail=json.dumps(detail, ensure_ascii=False) if detail else None,
        )
    )


def _active_key(user_id):
    return (
        UserKey.query.filter_by(user_id=user_id, revoked_at=None)
        .order_by(UserKey.id.desc())
        .first()
    )


def _incoming_or_404(request_id):
    """Permintaan yang ditujukan ke pengguna yang login (pemilik data)."""
    share_request = ShareRequest.query.filter_by(
        id=request_id, owner_user_id=current_user.id
    ).first()
    if share_request is None:
        abort(404)
    return share_request


def _outgoing_or_404(request_id):
    """Permintaan yang diajukan oleh pengguna yang login (pemohon)."""
    share_request = ShareRequest.query.filter_by(
        id=request_id, requester_user_id=current_user.id
    ).first()
    if share_request is None:
        abort(404)
    return share_request


def _owned_documents():
    return (
        Document.query.join(Ticket, Document.ticket_id == Ticket.id)
        .join(Resident, Ticket.resident_id == Resident.id)
        .filter(Resident.user_id == current_user.id)
        .order_by(Document.id.desc())
        .all()
    )


def _owned_document(document_id):
    """Dokumen hanya valid jika terhubung ke tiket milik pengguna yang login."""
    return (
        Document.query.join(Ticket, Document.ticket_id == Ticket.id)
        .join(Resident, Ticket.resident_id == Resident.id)
        .filter(Document.id == document_id, Resident.user_id == current_user.id)
        .first()
    )


def _purge_grant(share_request):
    """Hapus salinan terenkripsi dan semua materi kunci milik grant."""
    grant = share_request.grant
    if grant is None:
        return
    if grant.ciphertext_path:
        try:
            share_crypto.delete_share_copy(
                ciphertext_path=grant.ciphertext_path,
                storage_root=current_app.config["PRIVATE_STORAGE_DIR"],
            )
        except Exception:
            logger.exception("Gagal menghapus salinan share %s", grant.share_uid)
    grant.ciphertext_path = None
    grant.wrapped_key_at_rest = None
    grant.key_package_b64 = None


def _close(share_request, status):
    _purge_grant(share_request)
    share_request.status = status


def _render_approve(share_request, key, status=200):
    return (
        render_template(
            "sharing/approve.html",
            req=share_request,
            key=key,
            fingerprint=(
                share_crypto.format_fingerprint(key.fingerprint) if key else None
            ),
            documents=_owned_documents(),
            expiry_choices=EXPIRY_CHOICES,
            download_choices=DOWNLOAD_CHOICES,
        ),
        status,
    )


# ------------------------------------------------------------ kunci saya ---


@sharing_bp.route("/kunci", methods=["GET", "POST"])
@warga_required
def my_key():
    """Buat keypair. Private key dikirim sekali sebagai unduhan, tidak disimpan."""
    active = _active_key(current_user.id)
    if request.method == "GET":
        return render_template(
            "sharing/keys.html",
            key=active,
            fingerprint=(
                share_crypto.format_fingerprint(active.fingerprint)
                if active
                else None
            ),
            min_length=MIN_PASSPHRASE_LENGTH,
        )

    passphrase = request.form.get("passphrase", "")
    confirm = request.form.get("passphrase_confirm", "")
    if len(passphrase) < MIN_PASSPHRASE_LENGTH or passphrase != confirm:
        flash(
            f"Passphrase minimal {MIN_PASSPHRASE_LENGTH} karakter dan harus sama "
            "dengan konfirmasinya.",
            "danger",
        )
        return (
            render_template(
                "sharing/keys.html",
                key=active,
                fingerprint=(
                    share_crypto.format_fingerprint(active.fingerprint)
                    if active
                    else None
                ),
                min_length=MIN_PASSPHRASE_LENGTH,
            ),
            400,
        )

    private_pem, public_pem = share_crypto.generate_keypair(
        passphrase.encode("utf-8"),
        current_app.config.get("SHARE_RSA_BITS", share_crypto.RSA_KEY_SIZE),
    )
    new_key = UserKey(
        user_id=current_user.id,
        public_key_pem=public_pem.decode("ascii"),
        fingerprint=share_crypto.fingerprint(public_pem),
    )
    if active is not None:
        active.revoked_at = utcnow()  # rotasi: key lama tidak dipakai lagi
    db.session.add(new_key)
    db.session.flush()
    _audit("buat_kunci", new_key.id, {"fingerprint": new_key.fingerprint})
    db.session.commit()

    response = send_file(
        io.BytesIO(private_pem),
        mimetype="application/x-pem-file",
        as_attachment=True,
        download_name=f"kunci_privat_{current_user.username}.pem",
        max_age=0,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


# ------------------------------------------------------------- pemohon ---


@sharing_bp.route("/minta", methods=["GET", "POST"])
@warga_required
def request_access():
    if request.method == "GET":
        return render_template(
            "sharing/request.html", max_purpose=MAX_PURPOSE_LENGTH
        )

    username = normalize_username(request.form.get("username"))
    purpose = request.form.get("purpose", "").strip()
    if not username or not purpose or len(purpose) > MAX_PURPOSE_LENGTH:
        flash(
            f"Username dan keperluan wajib diisi (keperluan maks {MAX_PURPOSE_LENGTH} karakter).",
            "danger",
        )
        return render_template(
            "sharing/request.html", max_purpose=MAX_PURPOSE_LENGTH
        ), 400

    target = User.query.filter_by(username=username).first()
    valid_target = (
        target is not None
        and target.is_active
        and target.role == "warga"
        and target.id != current_user.id
    )
    if valid_target:
        duplicate = ShareRequest.query.filter_by(
            requester_user_id=current_user.id,
            owner_user_id=target.id,
            status="pending",
        ).first()
        if duplicate is None:
            share_request = ShareRequest(
                requester_user_id=current_user.id,
                owner_user_id=target.id,
                purpose=purpose,
            )
            db.session.add(share_request)
            db.session.flush()
            _audit("minta_akses", share_request.id, {"owner_id": target.id})
            db.session.commit()

    # Pesan seragam agar daftar username warga tidak bisa dienumerasi.
    flash(
        "Jika pengguna tersebut terdaftar sebagai warga, permintaan Anda sudah dikirim.",
        "info",
    )
    return redirect(url_for("sharing.mine"))


@sharing_bp.get("/saya")
@warga_required
def mine():
    requests_out = (
        ShareRequest.query.filter_by(requester_user_id=current_user.id)
        .order_by(ShareRequest.id.desc())
        .all()
    )
    return render_template(
        "sharing/mine.html",
        requests=requests_out,
        has_key=_active_key(current_user.id) is not None,
        aware=_aware,
    )


@sharing_bp.post("/<int:request_id>/akses")
@warga_required
def access(request_id):
    """Unduh salinan memakai K yang dikirim pemohon lewat body POST."""
    share_request = _outgoing_or_404(request_id)
    grant = share_request.grant
    if share_request.status != "approved" or grant is None:
        abort(403)

    expires_at = _aware(share_request.expires_at)
    if expires_at is not None and expires_at <= _aware(utcnow()):
        _close(share_request, "expired")
        _audit("akses_kedaluwarsa", share_request.id)
        db.session.commit()
        abort(403)
    if grant.download_count >= grant.max_downloads:
        _close(share_request, "expired")
        db.session.commit()
        abort(403)

    aad = share_crypto.share_aad(
        grant.share_uid,
        share_request.owner_user_id,
        share_request.requester_user_id,
        grant.document_id,
    )
    try:
        share_key = share_crypto.parse_share_key(request.form.get("share_key", ""))
        plaintext = share_crypto.decrypt_share_copy(
            ciphertext_path=grant.ciphertext_path,
            storage_root=current_app.config["PRIVATE_STORAGE_DIR"],
            share_key=share_key,
            metadata=grant.crypto_metadata_json,
            aad=aad,
        )
    except CryptoError:
        grant.failed_attempts += 1
        _audit("akses_gagal", share_request.id, {"attempt": grant.failed_attempts})
        if grant.failed_attempts >= MAX_FAILED_ATTEMPTS:
            _close(share_request, "revoked")
            _audit("akses_terkunci", share_request.id)
        db.session.commit()
        abort(400, description="Kunci salah atau data tidak dapat dibuka.")

    grant.download_count += 1
    _audit("akses_berhasil", share_request.id, {"n": grant.download_count})
    if grant.download_count >= grant.max_downloads:
        _close(share_request, "expired")  # batas tercapai: salinan dihapus
    db.session.commit()

    return send_file(
        io.BytesIO(plaintext),
        mimetype=grant.content_type or "application/octet-stream",
        as_attachment=True,
        download_name=grant.original_filename,
        max_age=0,
    )


# --------------------------------------------------------------- pemilik ---


@sharing_bp.get("/masuk")
@warga_required
def inbox():
    incoming = (
        ShareRequest.query.filter_by(owner_user_id=current_user.id)
        .order_by(ShareRequest.id.desc())
        .all()
    )
    return render_template("sharing/inbox.html", requests=incoming)


@sharing_bp.route("/<int:request_id>/setujui", methods=["GET", "POST"])
@warga_required
def approve(request_id):
    share_request = _incoming_or_404(request_id)
    if share_request.status != "pending":
        flash("Permintaan ini sudah diproses.", "warning")
        return redirect(url_for("sharing.inbox"))

    key = _active_key(share_request.requester_user_id)
    if request.method == "GET":
        return _render_approve(share_request, key)

    def fail(message):
        flash(message, "danger")
        return _render_approve(share_request, key, 400)

    if key is None:
        return fail("Pemohon belum membuat kunci. Minta ia membuatnya di menu Kunci Saya.")
    if request.form.get("fingerprint_confirmed") != "yes":
        return fail("Konfirmasi fingerprint pemohon lewat jalur lain terlebih dahulu.")
    try:
        document_id = int(request.form.get("document_id", ""))
        expiry_days = int(request.form.get("expiry_days", ""))
        max_downloads = int(request.form.get("max_downloads", ""))
    except ValueError:
        return fail("Input tidak valid.")
    if expiry_days not in EXPIRY_CHOICES or max_downloads not in DOWNLOAD_CHOICES:
        return fail("Input tidak valid.")

    # Pencegahan IDOR: dokumen harus milik pengguna yang login.
    document = _owned_document(document_id)
    if document is None:
        return fail("Dokumen tidak ditemukan.")

    master_key = get_master_key(current_app.config)
    storage_root = current_app.config["PRIVATE_STORAGE_DIR"]
    share_uid = uuid.uuid4().hex
    stored_name = None
    try:
        plaintext = decrypt_file(
            ciphertext_path=document.ciphertext_path,
            storage_root=storage_root,
            key=master_key,
            context={
                "ticket_id": document.ticket_id,
                "uploaded_by_user_id": document.uploaded_by_user_id,
                "original_filename": document.original_filename,
            },
            algorithm=document.algorithm,
            metadata=document.crypto_metadata_json,
        )
        share_key = share_crypto.new_share_key()
        aad = share_crypto.share_aad(
            share_uid, current_user.id, share_request.requester_user_id, document.id
        )
        stored_name, metadata_json = share_crypto.encrypt_share_copy(
            plaintext, share_key, storage_root=storage_root, aad=aad
        )
        grant = ShareGrant(
            share_uid=share_uid,
            request_id=share_request.id,
            document_id=document.id,
            original_filename=document.original_filename,
            content_type=document.content_type,
            size_bytes=document.size_bytes,
            ciphertext_path=stored_name,
            algorithm="AES-256-GCM",
            crypto_metadata_json=metadata_json,
            wrapped_key_at_rest=share_crypto.wrap_at_rest(
                master_key, share_key, share_uid
            ),
            key_package_b64=share_crypto.b64(
                share_crypto.wrap_for_recipient(
                    key.public_key_pem.encode("ascii"), share_key
                )
            ),
            recipient_fingerprint=key.fingerprint,
            max_downloads=max_downloads,
        )
        share_request.status = "approved"
        share_request.decided_at = utcnow()
        share_request.expires_at = utcnow() + timedelta(days=expiry_days)
        db.session.add(grant)
        _audit(
            "setujui_akses",
            share_request.id,
            {"document_id": document.id, "recipient_fingerprint": key.fingerprint},
        )
        db.session.commit()
    except Exception:
        db.session.rollback()
        if stored_name:
            try:
                share_crypto.delete_share_copy(
                    ciphertext_path=stored_name, storage_root=storage_root
                )
            except Exception:
                logger.exception("Pembersihan salinan yatim gagal")
        logger.exception("Gagal menyetujui permintaan berbagi.")
        abort(500, description="Permintaan tidak dapat disetujui saat ini.")
    finally:
        share_key = None  # K tidak disimpan lebih lama dari yang perlu

    return redirect(url_for("sharing.package", request_id=share_request.id))


@sharing_bp.get("/<int:request_id>/paket")
@warga_required
def package(request_id):
    """Tampilkan key package (RSA-OAEP) untuk dikirim lewat WA/email."""
    share_request = _incoming_or_404(request_id)
    grant = share_request.grant
    if share_request.status != "approved" or grant is None or not grant.key_package_b64:
        abort(404)
    return render_template(
        "sharing/package.html",
        req=share_request,
        grant=grant,
        fingerprint=share_crypto.format_fingerprint(grant.recipient_fingerprint),
    )


@sharing_bp.post("/<int:request_id>/paket-ulang")
@warga_required
def reissue_package(request_id):
    """Bungkus ulang K untuk public key aktif pemohon (mis. ia merotasi kunci)."""
    share_request = _incoming_or_404(request_id)
    grant = share_request.grant
    if share_request.status != "approved" or grant is None:
        abort(404)
    key = _active_key(share_request.requester_user_id)
    if key is None or request.form.get("fingerprint_confirmed") != "yes":
        flash("Konfirmasi fingerprint pemohon terlebih dahulu.", "danger")
        return redirect(url_for("sharing.package", request_id=share_request.id))

    master_key = get_master_key(current_app.config)
    try:
        share_key = share_crypto.unwrap_at_rest(
            master_key, grant.wrapped_key_at_rest, grant.share_uid
        )
        grant.key_package_b64 = share_crypto.b64(
            share_crypto.wrap_for_recipient(
                key.public_key_pem.encode("ascii"), share_key
            )
        )
    except CryptoError:
        abort(500, description="Paket kunci tidak dapat dibuat ulang.")
    grant.recipient_fingerprint = key.fingerprint
    _audit("paket_ulang", share_request.id, {"fingerprint": key.fingerprint})
    db.session.commit()
    flash("Paket kunci baru dibuat untuk kunci terbaru pemohon.", "success")
    return redirect(url_for("sharing.package", request_id=share_request.id))


@sharing_bp.post("/<int:request_id>/tolak")
@warga_required
def reject(request_id):
    share_request = _incoming_or_404(request_id)
    if share_request.status != "pending":
        abort(400)
    share_request.status = "rejected"
    share_request.decided_at = utcnow()
    _audit("tolak_akses", share_request.id)
    db.session.commit()
    flash("Permintaan ditolak.", "info")
    return redirect(url_for("sharing.inbox"))


@sharing_bp.post("/<int:request_id>/cabut")
@warga_required
def revoke(request_id):
    """Cabut akses: hapus salinan terenkripsi, wrapped key, dan key package."""
    share_request = _incoming_or_404(request_id)
    if share_request.status != "approved":
        abort(400)
    _close(share_request, "revoked")
    _audit("cabut_akses", share_request.id)
    db.session.commit()
    flash("Akses dicabut dan salinan dihapus.", "success")
    return redirect(url_for("sharing.inbox"))
