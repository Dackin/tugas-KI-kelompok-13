from app import db
from app.models import utcnow


class SigningKey(db.Model):
    """Public signing certificate. A user's highest version is used for signing."""

    __tablename__ = "pdf_signing_keys"
    __table_args__ = (db.UniqueConstraint("user_id", "version", name="uq_pdf_key_version"),)

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.ForeignKey("users.id"), nullable=False)
    version = db.Column(db.Integer, nullable=False)
    certificate_der = db.Column(db.LargeBinary, nullable=False)
    fingerprint = db.Column(db.String(64), unique=True, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    user = db.relationship("User")


class PdfSignature(db.Model):
    """Associate a stored signed revision with its source and public key version."""

    __tablename__ = "pdf_signatures"

    id = db.Column(db.Integer, primary_key=True)
    source_document_id = db.Column(
        db.ForeignKey("documents.id", ondelete="CASCADE"), unique=True, nullable=False,
    )
    signed_document_id = db.Column(
        db.ForeignKey("documents.id", ondelete="CASCADE"), unique=True, nullable=False,
    )
    signing_key_id = db.Column(db.ForeignKey("pdf_signing_keys.id"), nullable=False)
    sha256 = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    source_document = db.relationship(
        "Document", foreign_keys=[source_document_id],
        backref=db.backref("signed_revision", uselist=False, passive_deletes=True),
    )
    signed_document = db.relationship(
        "Document", foreign_keys=[signed_document_id],
        backref=db.backref("pdf_signature", uselist=False, passive_deletes=True),
    )
    signing_key = db.relationship("SigningKey")
