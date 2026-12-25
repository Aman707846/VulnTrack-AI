from datetime import datetime, timedelta, timezone
import logging
import os
import secrets
import urllib.parse

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from backend.app.core.authorization import get_current_user
from backend.app.core.security import hash_password, verify_password
from backend.app.db.session import get_db
from backend.app.models.auth_session import RefreshToken
from backend.app.models.email_otp import EmailOtp
from backend.app.models.role import Role, RoleCode
from backend.app.models.user import User
from backend.app.schemas.auth import (
    ForgotPasswordRequest,
    GoogleOAuthExchangeRequest,
    LoginRequest,
    LoginResponse,
    LogoutResponse,
    MessageResponse,
    OtpDispatchResponse,
    RefreshResponse,
    RegisterOtpVerifyRequest,
    RegisterRequest,
    ResetPasswordRequest,
    UserResponse,
)
from backend.app.services.email_service import (
    EmailDeliveryError,
    generate_otp_code,
    hash_otp_code,
    send_password_reset_confirmation_email,
    send_password_reset_otp_email,
    send_registration_otp_email,
    send_registration_welcome_email,
    validate_real_email,
    verify_otp_hash,
)
from backend.app.services.google_oauth import (
    GoogleOAuthConfigError,
    GoogleOAuthError,
    build_google_authorize_url,
    create_oauth_exchange_token,
    create_oauth_state_token,
    exchange_code_for_google_user,
    get_google_oauth_config,
    resolve_google_redirect_uri,
    verify_oauth_exchange_token,
    verify_oauth_state_token,
)
from backend.app.services.organization_service import resolve_user_organization
from backend.app.services.rbac_service import get_default_role_for_registration, get_user, seed_default_roles
from backend.app.services.auth_session_service import issue_session_tokens, refresh_session, revoke_session


refresh_bearer_scheme = HTTPBearer(auto_error=False)
logger = logging.getLogger("backend.auth")

router = APIRouter(prefix="/auth", tags=["auth"])


def normalize_email(email: str) -> str:
    return email.strip().lower()


def has_super_admin_account(db: Session) -> bool:
    return (
        db.scalar(
            select(User.id)
            .join(Role, Role.id == User.role_id)
            .where(Role.code == RoleCode.SUPER_ADMIN.value)
            .limit(1)
        )
        is not None
    )


OTP_EXPIRY_MINUTES = 10
MAX_OTP_ATTEMPTS = 5
PURPOSE_REGISTER = "register"
PURPOSE_PASSWORD_RESET = "password_reset"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _create_user_account(
    db: Session,
    *,
    email: str,
    password_hash_value: str,
    role_code: RoleCode | None,
    organization_id: int | None,
    organization_name: str | None,
    industry: str | None,
    company_size: str | None,
    department: str | None,
) -> User:
    existing_user = db.scalar(select(User).where(User.email == email))
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User with this email already exists.",
        )

    seed_default_roles(db)
    requested_role_code = role_code.value if role_code else None
    if requested_role_code == RoleCode.SUPER_ADMIN.value and has_super_admin_account(db):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A super admin account already exists.",
        )

    role = None
    if requested_role_code:
        role = db.scalar(select(Role).where(Role.code == requested_role_code))
        if role is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Selected role is unavailable.",
            )

    clean_org_name = organization_name.strip() if organization_name else None
    is_super_admin_registration = requested_role_code == RoleCode.SUPER_ADMIN.value
    if is_super_admin_registration and not clean_org_name:
        clean_org_name = "Platform Administration"

    organization_description = clean_org_name
    if industry or company_size:
        details: list[str] = []
        if industry:
            details.append(f"Industry: {industry.strip()}")
        if company_size:
            details.append(f"Company size: {company_size.strip()}")
        organization_description = " | ".join(details) if details else organization_description
    elif is_super_admin_registration:
        organization_description = "Platform-wide governance workspace for system operators."

    is_owner_registration = requested_role_code == RoleCode.ORGANIZATION_OWNER.value
    try:
        organization = resolve_user_organization(
            db,
            organization_id=organization_id,
            organization_name=clean_org_name,
            user_email=email,
            description=organization_description if (is_owner_registration or is_super_admin_registration) else None,
            industry=industry if is_owner_registration else None,
            company_size=company_size if is_owner_registration else None,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    if role is None:
        role = get_default_role_for_registration(db, organization.id)

    user = User(
        email=email,
        password_hash=password_hash_value,
        organization_id=organization.id,
        role_id=role.id,
        department=department.strip() if department else None,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return get_user(db, user.id) or user


def _issue_email_otp(
    db: Session,
    *,
    email: str,
    purpose: str,
    payload: dict | None = None,
) -> str:
    previous_otps = db.scalars(
        select(EmailOtp).where(
            EmailOtp.email == email,
            EmailOtp.purpose == purpose,
            EmailOtp.used.is_(False),
        )
    ).all()
    for otp_record in previous_otps:
        otp_record.used = True

    otp_code = generate_otp_code()
    record = EmailOtp(
        email=email,
        purpose=purpose,
        otp_hash=hash_otp_code(email, purpose, otp_code),
        payload=payload,
        expires_at=_utc_now() + timedelta(minutes=OTP_EXPIRY_MINUTES),
    )
    db.add(record)
    db.commit()
    return otp_code


def _verify_email_otp(db: Session, *, email: str, purpose: str, otp_code: str) -> EmailOtp:
    record = db.scalar(
        select(EmailOtp)
        .where(
            EmailOtp.email == email,
            EmailOtp.purpose == purpose,
            EmailOtp.used.is_(False),
        )
        .order_by(EmailOtp.created_at.desc(), EmailOtp.id.desc())
    )
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No active OTP found. Please request a new verification code.",
        )

    expires_at = record.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if _utc_now() > expires_at:
        record.used = True
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="OTP has expired. Please request a new code.",
        )

    if record.attempts >= MAX_OTP_ATTEMPTS:
        record.used = True
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many invalid OTP attempts. Please request a new code.",
        )

    if not verify_otp_hash(email, purpose, otp_code, record.otp_hash):
        record.attempts += 1
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid OTP code.",
        )

    record.used = True
    db.commit()
    return record


@router.post("/register/request-otp", response_model=OtpDispatchResponse)
def request_register_otp(payload: RegisterRequest, db: Session = Depends(get_db)) -> OtpDispatchResponse:
    try:
        email = validate_real_email(payload.email)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    if len(payload.password or "") < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 8 characters long.",
        )

    if db.scalar(select(User.id).where(User.email == email)) is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User with this email already exists.",
        )

    seed_default_roles(db)
    requested_role_code = payload.role_code.value if payload.role_code else None
    if requested_role_code == RoleCode.SUPER_ADMIN.value and has_super_admin_account(db):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A super admin account already exists.",
        )

    pending_payload = {
        "password_hash": hash_password(payload.password),
        "role_code": requested_role_code,
        "organization_id": payload.organization_id,
        "organization_name": payload.organization_name,
        "industry": payload.industry,
        "company_size": payload.company_size,
        "department": payload.department,
    }
    otp_code = _issue_email_otp(
        db,
        email=email,
        purpose=PURPOSE_REGISTER,
        payload=pending_payload,
    )
    try:
        send_registration_otp_email(to_email=email, otp_code=otp_code)
    except EmailDeliveryError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    return OtpDispatchResponse(
        message=f"Verification OTP sent to {email}. Check your inbox (and spam folder).",
        email=email,
        expires_in_minutes=OTP_EXPIRY_MINUTES,
    )


@router.post("/register/verify-otp", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def verify_register_otp(payload: RegisterOtpVerifyRequest, db: Session = Depends(get_db)) -> User:
    try:
        email = validate_real_email(payload.email)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    otp_record = _verify_email_otp(
        db,
        email=email,
        purpose=PURPOSE_REGISTER,
        otp_code=payload.otp_code,
    )
    saved = otp_record.payload or {}
    role_value = saved.get("role_code")
    role_enum = RoleCode(role_value) if role_value else None

    user = _create_user_account(
        db,
        email=email,
        password_hash_value=saved["password_hash"],
        role_code=role_enum,
        organization_id=saved.get("organization_id"),
        organization_name=saved.get("organization_name"),
        industry=saved.get("industry"),
        company_size=saved.get("company_size"),
        department=saved.get("department"),
    )
    try:
        send_registration_welcome_email(to_email=email)
    except EmailDeliveryError:
        pass
    return user


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)) -> User:
    try:
        email = validate_real_email(payload.email)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if len(payload.password or "") < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 8 characters long.",
        )
    return _create_user_account(
        db,
        email=email,
        password_hash_value=hash_password(payload.password),
        role_code=payload.role_code,
        organization_id=payload.organization_id,
        organization_name=payload.organization_name,
        industry=payload.industry,
        company_size=payload.company_size,
        department=payload.department,
    )


@router.post("/forgot-password", response_model=OtpDispatchResponse)
def forgot_password(payload: ForgotPasswordRequest, db: Session = Depends(get_db)) -> OtpDispatchResponse:
    try:
        email = validate_real_email(payload.email)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No registered account found for this email. Only registered users can reset their password.",
        )

    otp_code = _issue_email_otp(db, email=email, purpose=PURPOSE_PASSWORD_RESET)
    try:
        send_password_reset_otp_email(to_email=email, otp_code=otp_code)
    except EmailDeliveryError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    return OtpDispatchResponse(
        message=f"Password reset OTP sent to registered email {email}.",
        email=email,
        expires_in_minutes=OTP_EXPIRY_MINUTES,
    )


@router.post("/reset-password", response_model=MessageResponse)
def reset_password(payload: ResetPasswordRequest, db: Session = Depends(get_db)) -> MessageResponse:
    try:
        email = validate_real_email(payload.email)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No registered account found for this email.",
        )

    _verify_email_otp(
        db,
        email=email,
        purpose=PURPOSE_PASSWORD_RESET,
        otp_code=payload.otp_code,
    )

    user.password_hash = hash_password(payload.new_password)
    active_tokens = db.scalars(
        select(RefreshToken).where(
            RefreshToken.user_id == user.id,
            RefreshToken.revoked_at.is_(None),
        )
    ).all()
    now = _utc_now()
    for token in active_tokens:
        token.revoked_at = now
    db.commit()

    try:
        send_password_reset_confirmation_email(to_email=email)
    except EmailDeliveryError:
        pass

    return MessageResponse(message="Password updated successfully. You can now sign in with your new password.")


@router.post("/login", response_model=LoginResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> LoginResponse:
    email = normalize_email(payload.email)
    user = db.scalar(
        select(User)
        .options(selectinload(User.organization), selectinload(User.role))
        .where(User.email == email)
    )
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found. Create an account first.",
        )

    if not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid password.",
        )

    tokens = issue_session_tokens(db, user)

    return LoginResponse(
        message="Login successful.",
        access_token=tokens.access_token,
        refresh_token=tokens.refresh_token,
        user=UserResponse.model_validate(user),
    )


@router.post("/refresh", response_model=RefreshResponse)
def rotate_session(
    credentials: HTTPAuthorizationCredentials | None = Depends(refresh_bearer_scheme),
    db: Session = Depends(get_db),
) -> RefreshResponse:
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh credentials were not provided.",
        )

    try:
        user, tokens = refresh_session(db, credentials.credentials)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    return RefreshResponse(
        message="Session refreshed.",
        access_token=tokens.access_token,
        refresh_token=tokens.refresh_token,
        user=UserResponse.model_validate(user),
    )


@router.post("/logout", response_model=LogoutResponse)
def logout(
    credentials: HTTPAuthorizationCredentials | None = Depends(refresh_bearer_scheme),
    db: Session = Depends(get_db),
) -> LogoutResponse:
    if credentials is not None and credentials.credentials:
        try:
            revoke_session(db, credentials.credentials)
        except ValueError:
            pass

    return LogoutResponse(message="Logout successful.")


@router.get("/email-status")
def email_delivery_status() -> dict[str, object]:
    resend_set = bool((os.getenv("RESEND_API_KEY") or "").strip())
    smtp_set = bool((os.getenv("SMTP_USER") or "").strip() and (os.getenv("SMTP_PASS") or "").strip())
    provider = "resend" if resend_set else ("smtp" if smtp_set else "none")
    return {
        "configured": resend_set or smtp_set,
        "provider": provider,
    }


@router.get("/me", response_model=UserResponse)
def read_current_user(current_user: User = Depends(get_current_user)) -> User:
    return current_user


def _resolve_google_redirect_uri(request: Request) -> str:
    return resolve_google_redirect_uri(request)


def _resolve_frontend_origin(requested_origin: str | None) -> str:
    fallback = (os.getenv("FRONTEND_URL") or "http://localhost:3000").strip().rstrip("/")
    candidate = (requested_origin or "").strip().rstrip("/")
    if candidate.startswith(("http://", "https://")):
        return candidate
    return fallback


@router.get("/google/login")
def google_oauth_login(
    request: Request,
    origin: str | None = Query(default=None),
) -> RedirectResponse:
    frontend_origin = _resolve_frontend_origin(origin)
    try:
        client_id, _ = get_google_oauth_config()
    except GoogleOAuthConfigError as exc:
        error_param = urllib.parse.urlencode({"error": str(exc)})
        return RedirectResponse(url=f"{frontend_origin}/oauth/callback?{error_param}", status_code=302)

    redirect_uri = _resolve_google_redirect_uri(request)
    state = create_oauth_state_token(frontend_origin=frontend_origin)
    auth_url = build_google_authorize_url(
        client_id=client_id,
        redirect_uri=redirect_uri,
        state=state,
    )
    return RedirectResponse(url=auth_url, status_code=302)


@router.get("/google/callback", name="google_oauth_callback")
def google_oauth_callback(
    request: Request,
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    frontend_origin = _resolve_frontend_origin(None)
    if state:
        try:
            state_payload = verify_oauth_state_token(state)
            frontend_origin = _resolve_frontend_origin(state_payload.get("frontend_origin"))
        except (ValueError, GoogleOAuthError):
            error_param = urllib.parse.urlencode({"error": "Invalid or expired Google OAuth state."})
            return RedirectResponse(url=f"{frontend_origin}/oauth/callback?{error_param}", status_code=302)

    if error:
        error_param = urllib.parse.urlencode({"error": f"Google sign-in cancelled: {error}"})
        return RedirectResponse(url=f"{frontend_origin}/oauth/callback?{error_param}", status_code=302)

    if not code or not state:
        error_param = urllib.parse.urlencode({"error": "Missing Google OAuth authorization code."})
        return RedirectResponse(url=f"{frontend_origin}/oauth/callback?{error_param}", status_code=302)

    try:
        client_id, client_secret = get_google_oauth_config()
        redirect_uri = _resolve_google_redirect_uri(request)
        google_profile = exchange_code_for_google_user(
            code=code,
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
        )
    except (GoogleOAuthConfigError, GoogleOAuthError) as exc:
        error_param = urllib.parse.urlencode({"error": str(exc)})
        return RedirectResponse(url=f"{frontend_origin}/oauth/callback?{error_param}", status_code=302)

    try:
        email = google_profile["email"]
        user = db.scalar(
            select(User)
            .options(selectinload(User.organization), selectinload(User.role))
            .where(User.email == email)
        )
        if user is None:
            user = _create_user_account(
                db,
                email=email,
                password_hash_value=hash_password(secrets.token_urlsafe(32)),
                role_code=None,
                organization_id=None,
                organization_name=None,
                industry=None,
                company_size=None,
                department=None,
            )
            try:
                send_registration_welcome_email(to_email=email)
            except EmailDeliveryError:
                pass

        exchange_token = create_oauth_exchange_token(user_id=user.id, email=user.email)
    except HTTPException as exc:
        db.rollback()
        logger.exception("Google OAuth user provisioning HTTP error")
        error_param = urllib.parse.urlencode({"error": str(exc.detail)})
        return RedirectResponse(url=f"{frontend_origin}/oauth/callback?{error_param}", status_code=302)
    except Exception as exc:
        db.rollback()
        logger.exception("Unexpected error in Google OAuth callback")
        error_param = urllib.parse.urlencode({"error": f"Google sign-in error: {exc}"})
        return RedirectResponse(url=f"{frontend_origin}/oauth/callback?{error_param}", status_code=302)

    query = urllib.parse.urlencode({"code": exchange_token})
    return RedirectResponse(url=f"{frontend_origin}/oauth/callback?{query}", status_code=302)


@router.post("/google/exchange", response_model=LoginResponse)
def google_oauth_exchange(
    payload: GoogleOAuthExchangeRequest,
    db: Session = Depends(get_db),
) -> LoginResponse:
    try:
        claims = verify_oauth_exchange_token(payload.code)
        user_id = int(claims["sub"])
    except (ValueError, GoogleOAuthError) as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    user = db.scalar(
        select(User)
        .options(selectinload(User.organization), selectinload(User.role))
        .where(User.id == user_id)
    )
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    tokens = issue_session_tokens(db, user)
    return LoginResponse(
        message="Google login successful.",
        access_token=tokens.access_token,
        refresh_token=tokens.refresh_token,
        user=UserResponse.model_validate(user),
    )
