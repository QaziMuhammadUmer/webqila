"""Pydantic v2 request and response schemas for WebQila /api/v1/."""

from __future__ import annotations

from datetime import date
from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field

Environment = Literal["LAB", "DEVELOPMENT", "STAGING", "PRODUCTION"]
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
Priority = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
VulnStatus = Literal[
    "OPEN", "IN_PROGRESS", "PENDING_RETEST", "FIXED",
    "REOPENED", "ACCEPTED_RISK", "FALSE_POSITIVE",
]
ScanProfile = Literal["PASSIVE", "SAFE_ACTIVE", "STANDARD", "RETEST", "FULL"]
ScanEngine = Literal["webqila", "zap", "nuclei", "combined"]
CheckCategory = Literal[
    "SQL_INJECTION", "XSS", "AUTH_WEAKNESS", "ACCESS_CONTROL_IDOR",
    "CSRF", "SECURITY_HEADERS_COOKIES", "PATH_TRAVERSAL", "FILE_UPLOAD", "INFO_DISCLOSURE",
]


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class RegisterRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=150)
    password: str = Field(min_length=8, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class TargetCreate(BaseModel):
    organization_id: int = Field(gt=0)
    target_name: str = Field(min_length=2, max_length=150)
    base_url: str = Field(min_length=8, max_length=512)
    environment: Environment = "STAGING"
    scope_pattern: str = Field(default="/*", max_length=255)
    verification_method: Literal["DNS_TXT", "HTTP_FILE", "HEADER_TOKEN", "MANUAL_APPROVAL", "LAB_ALLOWLIST"] = "MANUAL_APPROVAL"
    max_requests_per_sec: int = Field(default=5, ge=1, le=50)
    allow_private_ip: bool = False
    notes: Optional[str] = None


class TargetAuthorizationUpdate(BaseModel):
    authorization_status: Literal["AUTHORIZED", "REVOKED", "EXPIRED"]


class ScanCreate(BaseModel):
    target_id: int = Field(gt=0)
    scan_profile: ScanProfile = "STANDARD"
    engine: ScanEngine = "webqila"
    enabled_checks: List[CheckCategory] = Field(min_length=1)
    max_pages: int = Field(default=100, ge=1, le=500)
    max_depth: int = Field(default=3, ge=0, le=8)
    timeout_sec: float = Field(default=10.0, ge=2.0, le=60.0)
    # Ephemeral scan-time auth credentials: held in memory only, never persisted to DB or logged
    auth_bearer_token: Optional[str] = Field(default=None, max_length=2048)
    auth_cookie_header: Optional[str] = Field(default=None, max_length=2048)


class VulnStatusUpdate(BaseModel):
    status: VulnStatus


class RemediationCreate(BaseModel):
    vulnerability_id: int = Field(gt=0)
    assigned_to_user_id: Optional[int] = Field(default=None, gt=0)
    title: str = Field(min_length=3, max_length=200)
    priority: Priority = "MEDIUM"
    due_date: Optional[date] = None


class RetestRequest(BaseModel):
    task_id: Optional[int] = Field(default=None, gt=0)
    outcome: Literal["FIXED", "STILL_VULNERABLE"]
    notes: Optional[str] = None


RoleCode = Literal["ADMIN", "SECURITY_ANALYST", "DEVELOPER", "AUDITOR", "VIEWER"]
AccountStatus = Literal["ACTIVE", "SUSPENDED", "DEACTIVATED"]


class AdminUserCreate(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=150)
    password: str = Field(min_length=8, max_length=128)
    organization_id: int = Field(gt=0)
    role_code: RoleCode = "VIEWER"
    is_platform_admin: bool = False


class AdminUserUpdate(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=150)
    role_code: Optional[RoleCode] = None
    account_status: Optional[AccountStatus] = None
    is_platform_admin: Optional[bool] = None


class ScannerModuleUpdate(BaseModel):
    is_enabled: Optional[bool] = None
    default_severity: Optional[Severity] = None


class SystemSettingsUpdate(BaseModel):
    max_requests_per_sec: Optional[int] = Field(default=None, ge=1, le=50)
    max_pages_per_scan: Optional[int] = Field(default=None, ge=1, le=5000)
    allow_private_lab_targets: Optional[bool] = None
    require_target_authorization: Optional[bool] = None
    registration_enabled: Optional[bool] = None
    audit_retention_days: Optional[int] = Field(default=None, ge=7, le=3650)
    session_timeout_minutes: Optional[int] = Field(default=None, ge=5, le=1440)
