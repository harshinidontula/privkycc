import enum
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum as SAEnum,
    ForeignKey,
    Index,
    String,
    Text,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

if __package__:
    from .database import Base
else:
    from database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UserRole(str, enum.Enum):
    USER = "USER"
    IDENTITY_ISSUER = "IDENTITY_ISSUER"
    BANK = "BANK"


class CredentialStatus(str, enum.Enum):
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


class VerificationStatus(str, enum.Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    COMPLETED = "COMPLETED"
    REJECTED = "REJECTED"
    VERIFIED = "VERIFIED"
    EXPIRED = "EXPIRED"


class ConsentDecision(str, enum.Enum):
    GRANTED = "GRANTED"
    DENIED = "DENIED"
    REVOKED = "REVOKED"


class ProofVerificationStatus(str, enum.Enum):
    PENDING = "PENDING"
    VERIFIED = "VERIFIED"
    INVALID = "INVALID"


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(150), nullable=False)
    organization_name: Mapped[Optional[str]] = mapped_column(String(180), nullable=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[UserRole] = mapped_column(
        SAEnum(UserRole, name="user_role", native_enum=False),
        nullable=False,
        index=True,
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    credentials: Mapped[list["Credential"]] = relationship(
        back_populates="user", foreign_keys="Credential.user_id"
    )
    issued_credentials: Mapped[list["Credential"]] = relationship(
        back_populates="issuer", foreign_keys="Credential.issuer_id"
    )
    verification_requests: Mapped[list["VerificationRequest"]] = relationship(
        back_populates="user", foreign_keys="VerificationRequest.user_id"
    )
    bank_requests: Mapped[list["VerificationRequest"]] = relationship(
        back_populates="bank", foreign_keys="VerificationRequest.bank_id"
    )
    consent_records: Mapped[list["ConsentRecord"]] = relationship(back_populates="user")
    proof_records: Mapped[list["ProofRecord"]] = relationship(back_populates="user")
    audit_logs: Mapped[list["AuditLog"]] = relationship(back_populates="actor")


class Credential(Base):
    __tablename__ = "credentials"
    __table_args__ = (
        Index("ix_credentials_user_status", "user_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    credential_id: Mapped[Optional[str]] = mapped_column(
        String(64), unique=True, index=True, nullable=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    issuer_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    credential_type: Mapped[str] = mapped_column(String(100), nullable=False)
    commitment_hash: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    schema_version: Mapped[str] = mapped_column(String(32), default="1.0", nullable=False)
    status: Mapped[CredentialStatus] = mapped_column(
        SAEnum(CredentialStatus, name="credential_status", native_enum=False),
        default=CredentialStatus.ACTIVE,
        nullable=False,
    )
    signature_ed25519: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    issuer_public_key: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    signature_algorithm: Mapped[str] = mapped_column(String(32), default="Ed25519", nullable=False)
    poseidon_version: Mapped[str] = mapped_column(
        String(64), default="circomlib-bn254-poseidon-v1", nullable=False
    )
    metadata_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revocation_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    @property
    def effective_status(self) -> str:
        """Compute accurate status accounting for revocation and expiration."""
        if self.status == CredentialStatus.REVOKED or self.revoked_at is not None:
            return CredentialStatus.REVOKED.value
        if self.expires_at is not None:
            exp = self.expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp <= utcnow():
                return CredentialStatus.EXPIRED.value
        return CredentialStatus.ACTIVE.value

    user: Mapped["User"] = relationship(back_populates="credentials", foreign_keys=[user_id])
    issuer: Mapped["User"] = relationship(
        back_populates="issued_credentials", foreign_keys=[issuer_id]
    )
    proof_records: Mapped[list["ProofRecord"]] = relationship(back_populates="credential")


class VerificationRequest(Base):
    __tablename__ = "verification_requests"
    __table_args__ = (
        Index("ix_verification_requests_user_status", "user_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    bank_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    request_type: Mapped[str] = mapped_column(String(100), nullable=False)
    purpose: Mapped[str] = mapped_column(Text, nullable=False)
    required_claims_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    nonce: Mapped[Optional[str]] = mapped_column(String(120), nullable=True, index=True)
    nonce_expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    nonce_consumed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    nonce_consumed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    verification_result: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    status: Mapped[VerificationStatus] = mapped_column(
        SAEnum(VerificationStatus, name="verification_status", native_enum=False),
        default=VerificationStatus.PENDING,
        nullable=False,
    )
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    bank: Mapped["User"] = relationship(back_populates="bank_requests", foreign_keys=[bank_id])
    user: Mapped["User"] = relationship(
        back_populates="verification_requests", foreign_keys=[user_id]
    )
    consent_records: Mapped[list["ConsentRecord"]] = relationship(
        back_populates="verification_request"
    )
    proof_records: Mapped[list["ProofRecord"]] = relationship(
        back_populates="verification_request"
    )


class ConsentRecord(Base):
    __tablename__ = "consent_records"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    verification_request_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("verification_requests.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    decision: Mapped[ConsentDecision] = mapped_column(
        SAEnum(ConsentDecision, name="consent_decision", native_enum=False),
        nullable=False,
    )
    disclosed_claims_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    granted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    user: Mapped["User"] = relationship(back_populates="consent_records")
    verification_request: Mapped["VerificationRequest"] = relationship(
        back_populates="consent_records"
    )


class ProofRecord(Base):
    __tablename__ = "proof_records"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    verification_request_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("verification_requests.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    credential_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid, ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True, index=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    circuit_name: Mapped[str] = mapped_column(String(120), nullable=False)
    proof_hash: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    public_signals_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    verification_status: Mapped[ProofVerificationStatus] = mapped_column(
        SAEnum(
            ProofVerificationStatus,
            name="proof_verification_status",
            native_enum=False,
        ),
        default=ProofVerificationStatus.PENDING,
        nullable=False,
    )
    verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    verification_request: Mapped["VerificationRequest"] = relationship(
        back_populates="proof_records"
    )
    credential: Mapped[Optional["Credential"]] = relationship(back_populates="proof_records")
    user: Mapped["User"] = relationship(back_populates="proof_records")


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_actor_created", "actor_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    actor_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    actor_role: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(80), nullable=False)
    resource_id: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    details_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    actor: Mapped[Optional["User"]] = relationship(back_populates="audit_logs")
