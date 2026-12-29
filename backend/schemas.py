from datetime import datetime, timezone
from typing import Any, Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

if __package__:
    from .models import UserRole
else:
    from models import UserRole

KycTier = Literal["TIER_1", "TIER_2", "TIER_3"]


class RegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=150)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=72)
    role: UserRole = UserRole.USER
    organization_name: Optional[str] = Field(default=None, max_length=180)

    @field_validator("full_name")
    @classmethod
    def strip_full_name(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Full name must be at least 2 characters.")
        return cleaned

    @field_validator("organization_name")
    @classmethod
    def clean_org(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return value.lower().strip()


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=72)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return value.lower().strip()


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: str
    full_name: str
    organization_name: Optional[str] = None
    role: UserRole
    is_active: bool
    created_at: datetime


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserResponse


class CredentialSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    credential_id: Optional[str] = None
    credential_type: str
    schema_version: str
    status: str
    commitment_hash: str
    signature_algorithm: Optional[str] = "Ed25519"
    poseidon_version: Optional[str] = "circomlib-bn254-poseidon-v1"
    kyc_tier: Optional[str] = None
    holder_name: Optional[str] = None
    holder_email: Optional[str] = None
    mock_id_number: Optional[str] = None
    citizenship: Optional[str] = None
    issued_at: datetime
    expires_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None


class VerificationRequestSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    request_type: str
    purpose: str
    required_claims_json: list[str]
    status: str
    created_at: datetime
    expires_at: Optional[datetime] = None


class ConsentRecordSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    verification_request_id: UUID
    decision: str
    disclosed_claims_json: list[str]
    granted_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    created_at: datetime


class ProofRecordSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    verification_request_id: UUID
    circuit_name: str
    proof_hash: str
    verification_status: str
    verified_at: Optional[datetime] = None
    created_at: datetime


class AuditLogSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    actor_role: Optional[str] = None
    action: str
    resource_type: str
    resource_id: Optional[str] = None
    details_json: Optional[dict[str, Any]] = None
    created_at: datetime


class UserDashboardResponse(BaseModel):
    user: UserResponse
    stats: dict[str, int]
    credentials: list[CredentialSummary]
    verification_requests: list[VerificationRequestSummary]
    consent_records: list[ConsentRecordSummary]
    proof_records: list[ProofRecordSummary]
    audit_logs: list[AuditLogSummary]


class IssuerDashboardResponse(BaseModel):
    user: UserResponse
    stats: dict[str, int]
    issued_credentials: list[CredentialSummary]
    audit_logs: list[AuditLogSummary]
    issuer_key_id: Optional[str] = None
    issuer_public_key: Optional[str] = None


class BankDashboardResponse(BaseModel):
    user: UserResponse
    stats: dict[str, int]
    verification_requests: list[VerificationRequestSummary]
    proof_records: list[ProofRecordSummary]
    audit_logs: list[AuditLogSummary]


class DatabaseHealthResponse(BaseModel):
    status: str
    connected: bool
    dialect: Optional[str] = None
    driver: Optional[str] = None
    select_one: Optional[int] = None
    config_source: Optional[str] = None
    latency_ms: Optional[float] = None
    existing_tables: list[str] = []
    missing_tables: list[str] = []
    error: Optional[str] = None


# ---------------------------------------------------------------------------
# Phase 2: Identity Issuer Schemas (Mock Identity Only — Not Aadhaar)
# ---------------------------------------------------------------------------


class IssueCredentialRequest(BaseModel):
    # Holder account linkage / creation
    holder_email: EmailStr
    holder_password: Optional[str] = Field(default=None, min_length=8, max_length=72)

    # Mock identity attributes (explicitly NOT Aadhaar)
    full_name: str = Field(..., min_length=2, max_length=150)
    date_of_birth: str = Field(..., pattern=r"^\d{4}-\d{2}-\d{2}$")
    address: str = Field(..., min_length=5, max_length=300)
    mock_id_number: str = Field(..., min_length=4, max_length=64)
    citizenship: str = Field(..., min_length=2, max_length=80)
    kyc_tier: KycTier = "TIER_2"
    credential_type: str = Field(default="MOCK_KYC_IDENTITY", min_length=2, max_length=100)
    validity_days: int = Field(default=365, ge=1, le=3650)

    @field_validator("holder_email")
    @classmethod
    def normalize_holder_email(cls, value: EmailStr) -> str:
        return value.lower().strip()

    @field_validator("full_name", "address", "mock_id_number", "citizenship", "credential_type")
    @classmethod
    def strip_text(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be empty.")
        return cleaned

    @field_validator("date_of_birth")
    @classmethod
    def validate_dob(cls, value: str) -> str:
        parsed = datetime.strptime(value, "%Y-%m-%d")
        if parsed.date() >= datetime.now(timezone.utc).date():
            raise ValueError("Date of birth must be in the past.")
        return value


class MockIdentityDetails(BaseModel):
    full_name: str
    date_of_birth: str
    address: str
    mock_id_number: str
    citizenship: str
    kyc_tier: str
    is_mock_identity: bool = True


class CredentialDetailResponse(BaseModel):
    id: UUID
    credential_id: str
    user_id: UUID
    issuer_id: UUID
    holder_name: str
    holder_email: str
    issuer_name: str
    issuer_organization: Optional[str] = None
    credential_type: str
    schema_version: str
    status: str
    stored_status: str
    commitment_hash: str
    commitment_dec: Optional[str] = None
    commitment_fields: list[str] = []
    commitment_salt: Optional[str] = None
    poseidon_version: str
    signature_ed25519: Optional[str] = None
    signature_algorithm: str
    issuer_public_key: Optional[str] = None
    issuer_key_id: Optional[str] = None
    mock_identity: MockIdentityDetails
    issued_at: datetime
    issued_at_unix: Optional[int] = None
    expires_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    revocation_reason: Optional[str] = None
    created_at: datetime
    updated_at: Optional[datetime] = None
    audit_logs: list[AuditLogSummary] = []


class IssuerCredentialListResponse(BaseModel):
    items: list[CredentialSummary]
    total: int
    counts: dict[str, int]


class VerifyCredentialResponse(BaseModel):
    credential_id: str
    signature_valid: bool
    commitment_valid: bool
    overall_valid: bool
    effective_status: str
    algorithm: str
    key_id: Optional[str] = None
    issuer_public_key: Optional[str] = None
    poseidon_version: str
    stored_commitment_hex: str
    recomputed_commitment_hex: Optional[str] = None
    verified_at: datetime
    message: str


class RevokeCredentialRequest(BaseModel):
    reason: str = Field(default="Revoked by identity issuer", min_length=3, max_length=300)

    @field_validator("reason")
    @classmethod
    def strip_reason(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise ValueError("Revocation reason must be at least 3 characters.")
        return cleaned


class UpdateExpiryRequest(BaseModel):
    expires_at: datetime


class IssuerPublicKeyResponse(BaseModel):
    algorithm: str
    public_key_b64: str
    key_id: str
    poseidon_version: str
    bn254_prime: str


# ---------------------------------------------------------------------------
# Phase 3: User Digital Wallet & Consent Schemas
# ---------------------------------------------------------------------------


class WalletCredentialItem(BaseModel):
    id: UUID
    credential_id: str
    issuer_id: UUID
    issuer_name: str
    issuer_organization: Optional[str] = None
    credential_type: str
    kyc_tier: Optional[str] = None
    schema_version: str
    status: str
    commitment_hash: str
    signature_algorithm: str
    poseidon_version: str
    issuer_key_id: Optional[str] = None
    has_valid_signature_record: bool = True
    is_age_18_plus: Optional[bool] = None
    issued_at: datetime
    expires_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    revocation_reason: Optional[str] = None


class WalletConsentInfo(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    decision: str
    disclosed_claims_json: list[str]
    granted_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    created_at: datetime


class WalletProofInfo(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    circuit_name: str
    proof_hash: str
    verification_status: str
    public_signals_json: Optional[dict[str, Any]] = None
    verified_at: Optional[datetime] = None
    created_at: datetime


class WalletVerificationRequestItem(BaseModel):
    id: UUID
    bank_id: UUID
    bank_name: str
    bank_organization: Optional[str] = None
    request_type: str
    requested_attribute: str
    condition: str
    purpose: str
    required_claims_json: list[str]
    status: str
    created_at: datetime
    expires_at: Optional[datetime] = None
    consent: Optional[WalletConsentInfo] = None
    proof: Optional[WalletProofInfo] = None


class WalletOverviewResponse(BaseModel):
    user: UserResponse
    stats: dict[str, int]
    request_counts: dict[str, int]
    credentials: list[WalletCredentialItem]
    requests: list[WalletVerificationRequestItem]
    consents: list[WalletConsentInfo]
    proofs: list[WalletProofInfo]
    audit_logs: list[AuditLogSummary]


class ConsentActionRequest(BaseModel):
    decision: Literal["APPROVE", "DENY"]
    credential_id: Optional[str] = None
    generate_proof: bool = True


class GenerateProofRequest(BaseModel):
    credential_id: Optional[str] = None


class CreateBankVerificationRequest(BaseModel):
    holder_email: EmailStr
    requested_attribute: Literal["AGE"] = "AGE"
    condition: str = Field(default=">= 18", min_length=2, max_length=32)
    purpose: str = Field(..., min_length=5, max_length=300)
    validity_days: int = Field(default=14, ge=1, le=90)

    @field_validator("holder_email")
    @classmethod
    def normalize_holder_email(cls, value: EmailStr) -> str:
        return value.lower().strip()

    @field_validator("purpose", "condition")
    @classmethod
    def strip_value(cls, value: str) -> str:
        return value.strip()
