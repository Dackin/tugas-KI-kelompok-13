from hashlib import sha256
from io import BytesIO
from pathlib import PurePath

from flask import Blueprint, Request, abort, current_app, flash, redirect, render_template, request, send_file, url_for
from flask_login import current_user, login_required
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app import db
from app.auth.utils import role_required
from app.crypto.errors import CryptoError
from app.crypto.keys import KeyConfigurationError, get_master_key
from app.crypto.storage import decrypt_file, delete_file, encrypt_file
from app.models import AuditLog, Document, Resident, Ticket

from .cms import certificate_fingerprint
from .keys import MAX_PASSPHRASE, MAX_PEM_BYTES, MIN_PASSPHRASE, generate_signing_key
from .models import PdfSignature, SigningKey
from .pdf import MAX_PDF_BYTES, PdfSignatureError, UnsignedPdf, sign_pdf, verify_pdf

signatures_bp = Blueprint("signatures", __name__, url_prefix="/tanda-tangan")


class SignatureRequest(Request):
    """Keep signature uploads in bounded memory, including multipart parsing."""

    @Request.max_content_length.getter
    def max_content_length(self):
        limit = super().max_content_length
        if self.blueprint == "signatures":
            signature_limit = MAX_PDF_BYTES + 64 * 1024
            return signature_limit if limit is None else min(signature_limit, limit)
        return limit

    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        if self.blueprint == "signatures":
            return BytesIO()
        return super()._get_file_stream(total_content_length, content_type, filename, content_length)


@signatures_bp.after_request
def _disable_caching(response):
    response.headers["Cache-Control"] = "no-store"
    return response


def _keys_for_user():
    return SigningKey.query.filter_by(user_id=current_user.id).order_by(SigningKey.version.desc())


def _audit(action, resource_type, resource_id):
    db.session.add(AuditLog(
        actor_user_id=current_user.id, action=action,
        resource_type=resource_type, resource_id=str(resource_id),
    ))


def _read_upload(field, max_size):
    upload = request.files.get(field)
    if upload is None or not upload.filename:
        raise ValueError("Pilih file terlebih dahulu.")
    data = upload.stream.read(max_size + 1)
    if not data or len(data) > max_size:
        raise ValueError("File kosong atau ukurannya melebihi batas.")
    return data


def _pdf_document(ticket_id, document_id, *, signing=False):
    query = Document.query.filter_by(id=document_id, ticket_id=ticket_id, content_type="application/pdf")
    if current_user.role == "warga":
        query = query.join(Ticket).join(Resident).filter(Resident.user_id == current_user.id)
    elif current_user.role != "admin" or signing:
        abort(403)
    if signing:
        query = query.filter(Document.uploaded_by_user_id == current_user.id)
    return query.first_or_404()


def _context(ticket_id, user_id, filename):
    return {"ticket_id": ticket_id, "uploaded_by_user_id": user_id, "original_filename": filename}


def _decrypt_attachment(document, master_key):
    return decrypt_file(
        ciphertext_path=document.ciphertext_path,
        storage_root=current_app.config["PRIVATE_STORAGE_DIR"], key=master_key,
        context=_context(document.ticket_id, document.uploaded_by_user_id, document.original_filename),
        algorithm=document.algorithm, metadata=document.crypto_metadata_json,
    )


def _verification_result(data, record=None):
    if record is not None and sha256(data).hexdigest() != record.sha256:
        return {"status": "invalid", "message": "Isi file tidak cocok dengan versi lampiran ini."}
    try:
        fingerprint = verify_pdf(data)
    except UnsignedPdf as exc:
        return {"status": "unsigned", "message": str(exc)}
    except PdfSignatureError as exc:
        return {"status": "invalid", "message": str(exc)}

    signer = SigningKey.query.filter_by(fingerprint=fingerprint).first()
    if record is not None and (signer is None or signer.id != record.signing_key_id):
        return {"status": "invalid", "message": "Sertifikat tidak cocok dengan versi lampiran ini."}
    if signer is None:
        return {
            "status": "unknown", "fingerprint": fingerprint,
            "message": "Tanda tangan cocok. Penandatangan belum dikenal di Secure RT.",
        }
    return {
        "status": "valid", "fingerprint": fingerprint, "signer": signer,
        "message": "Tanda tangan valid. Sertifikat terdaftar di Secure RT.",
    }


@signatures_bp.route("/kunci", methods=["GET", "POST"])
@role_required("warga")
def keys():
    keys = _keys_for_user().all()
    latest_version = keys[0].version if keys else 0
    if request.method == "GET":
        return render_template("signatures/keys.html", keys=keys, minimum=MIN_PASSPHRASE, version=latest_version)

    passphrase = request.form.get("passphrase", "")
    if (
        not MIN_PASSPHRASE <= len(passphrase) <= MAX_PASSPHRASE
        or passphrase != request.form.get("confirmation", "")
    ):
        flash("Passphrase terlalu pendek, terlalu panjang, atau konfirmasinya berbeda.", "warning")
        return render_template("signatures/keys.html", keys=keys, minimum=MIN_PASSPHRASE, version=latest_version), 400
    if request.form.get("version", type=int) != latest_version:
        abort(409, description="Versi kunci berubah. Muat ulang halaman sebelum membuat kunci.")

    private_pem, certificate_der = generate_signing_key(current_user.id, passphrase.encode("utf-8"))
    key = SigningKey(
        user_id=current_user.id, version=latest_version + 1, certificate_der=certificate_der,
        fingerprint=certificate_fingerprint(certificate_der),
    )
    try:
        db.session.add(key)
        db.session.flush()
        _audit("buat_kunci_tanda_tangan", "pdf_signing_key", key.id)
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        abort(409, description="Versi kunci berubah. Muat ulang halaman sebelum membuat kunci.")

    return send_file(
        BytesIO(private_pem), mimetype="application/x-pem-file", as_attachment=True,
        download_name=f"kunci-tanda-tangan-v{key.version}.pem",
    )


@signatures_bp.get("/kunci/<int:key_id>/sertifikat")
@role_required("warga")
def certificate(key_id):
    key = _keys_for_user().filter_by(id=key_id).first_or_404()
    return send_file(
        BytesIO(key.certificate_der), mimetype="application/pkix-cert", as_attachment=True,
        download_name=f"sertifikat-secure-rt-v{key.version}.cer",
    )


@signatures_bp.route("/tiket/<int:ticket_id>/lampiran/<int:document_id>", methods=["GET", "POST"])
@role_required("warga")
def sign_attachment(ticket_id, document_id):
    source = _pdf_document(ticket_id, document_id, signing=True)
    if source.pdf_signature is not None or source.signed_revision is not None:
        abort(409, description="Lampiran sudah memiliki versi bertanda tangan.")

    key = _keys_for_user().first()
    if request.method == "GET":
        return render_template("signatures/sign.html", document=source, key=key)
    if key is None or request.form.get("version", type=int) != key.version:
        abort(409, description="Buat kunci tanda tangan atau muat ulang halaman sebelum melanjutkan.")
    if request.form.get("consent") != "yes":
        flash("Konfirmasi dokumen yang ingin ditandatangani terlebih dahulu.", "warning")
        return render_template("signatures/sign.html", document=source, key=key), 400

    try:
        pem = _read_upload("private_key", MAX_PEM_BYTES)
        passphrase = request.form.get("passphrase", "")
        if not MIN_PASSPHRASE <= len(passphrase) <= MAX_PASSPHRASE:
            raise ValueError("Private key atau passphrase tidak cocok.")
        master_key = get_master_key(current_app.config)
        data = _decrypt_attachment(source, master_key)
        signed_pdf = sign_pdf(data, pem, passphrase.encode("utf-8"), key.certificate_der)
    except CryptoError:
        abort(400, description="Lampiran tidak dapat dibuka.")
    except KeyConfigurationError:
        abort(503, description="Penyimpanan dokumen belum tersedia.")
    except ValueError as exc:
        flash(str(exc), "warning")
        return render_template("signatures/sign.html", document=source, key=key), 400

    suffix = "-bertanda-tangan.pdf"
    filename = PurePath(source.original_filename).stem[:255 - len(suffix)] + suffix
    storage_root = current_app.config["PRIVATE_STORAGE_DIR"]
    try:
        stored = encrypt_file(
            signed_pdf, storage_root=storage_root, key=master_key,
            context=_context(ticket_id, current_user.id, filename),
        )
    except (CryptoError, OSError):
        abort(500, description="Versi bertanda tangan gagal disimpan.")

    artifact = Document(
        ticket_id=ticket_id, uploaded_by_user_id=current_user.id, original_filename=filename,
        content_type="application/pdf", size_bytes=len(signed_pdf), algorithm=stored.algorithm,
        ciphertext_path=stored.ciphertext_path, crypto_metadata_json=stored.crypto_metadata_json,
    )
    try:
        db.session.add(PdfSignature(
            source_document=source, signed_document=artifact,
            signing_key=key, sha256=sha256(signed_pdf).hexdigest(),
        ))
        db.session.flush()
        _audit("tandatangani_pdf", "document", artifact.id)
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        try:
            delete_file(ciphertext_path=stored.ciphertext_path, storage_root=storage_root)
        except (CryptoError, OSError):
            current_app.logger.error("Gagal membersihkan ciphertext revisi PDF; source_id=%s", document_id)
        if PdfSignature.query.filter_by(source_document_id=document_id).first() is not None:
            abort(409, description="Lampiran sudah memiliki versi bertanda tangan.")
        abort(500, description="Versi bertanda tangan gagal disimpan.")

    flash("PDF bertanda tangan disimpan sebagai lampiran baru.", "success")
    return redirect(url_for("signatures.verify_attachment", ticket_id=ticket_id, document_id=artifact.id))


@signatures_bp.get("/tiket/<int:ticket_id>/lampiran/<int:document_id>/verifikasi")
@login_required
def verify_attachment(ticket_id, document_id):
    document = _pdf_document(ticket_id, document_id)
    try:
        data = _decrypt_attachment(document, get_master_key(current_app.config))
    except CryptoError:
        abort(400, description="Lampiran tidak dapat dibuka.")
    except KeyConfigurationError:
        abort(503, description="Penyimpanan dokumen belum tersedia.")

    return render_template(
        "signatures/verify.html", document=document, result=_verification_result(data, document.pdf_signature),
    )


@signatures_bp.route("/verifikasi", methods=["GET", "POST"])
@login_required
def verify_upload():
    if request.method == "GET":
        return render_template("signatures/verify.html")
    try:
        data = _read_upload("pdf", MAX_PDF_BYTES)
    except ValueError as exc:
        flash(str(exc), "warning")
        return render_template("signatures/verify.html"), 400
    return render_template("signatures/verify.html", result=_verification_result(data))
