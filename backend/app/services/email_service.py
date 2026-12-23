from __future__ import annotations

from email.message import EmailMessage
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import smtplib
import socket
import ssl
import urllib.error
import urllib.request


logger = logging.getLogger("backend.email")

EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")

DISPOSABLE_EMAIL_DOMAINS = {
    "10minutemail.com",
    "dispostable.com",
    "example.com",
    "example.org",
    "fakeinbox.com",
    "guerrillamail.com",
    "maildrop.cc",
    "mailinator.com",
    "mintemail.com",
    "sharklasers.com",
    "temp-mail.org",
    "tempmail.com",
    "throwawaymail.com",
    "trashmail.com",
    "yopmail.com",
}


class EmailDeliveryError(RuntimeError):
    """Raised when an email cannot be delivered or email delivery is not configured."""


def validate_real_email(email: str) -> str:
    normalized = (email or "").strip().lower()
    if not normalized or not EMAIL_REGEX.match(normalized):
        raise ValueError("Please enter a valid email address (for example, name@gmail.com).")
    domain = normalized.split("@", 1)[1]
    if domain in DISPOSABLE_EMAIL_DOMAINS:
        raise ValueError("Disposable or placeholder email domains are not allowed. Use a real email or Gmail.")
    return normalized


def generate_otp_code() -> str:
    return f"{secrets.randbelow(900000) + 100000}"


def hash_otp_code(email: str, purpose: str, otp_code: str) -> str:
    secret = os.getenv("JWT_SECRET_KEY", "vulntrack-dev-jwt-secret").encode("utf-8")
    message = f"{email.strip().lower()}:{purpose}:{otp_code.strip()}".encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def verify_otp_hash(email: str, purpose: str, otp_code: str, expected_hash: str) -> bool:
    candidate = hash_otp_code(email, purpose, otp_code)
    return hmac.compare_digest(candidate, expected_hash)


def is_email_configured() -> bool:
    if (os.getenv("RESEND_API_KEY") or "").strip():
        return True
    smtp_user = (os.getenv("SMTP_USER") or "").strip()
    smtp_pass = (os.getenv("SMTP_PASS") or "").strip()
    return bool(smtp_user and smtp_pass)


def send_email(*, to_email: str, subject: str, body_text: str) -> None:
    resend_api_key = (os.getenv("RESEND_API_KEY") or "").strip()
    smtp_host = (os.getenv("SMTP_HOST") or "smtp.gmail.com").strip()
    smtp_port = int(os.getenv("SMTP_PORT", "587"))
    smtp_user = (os.getenv("SMTP_USER") or "").strip()
    smtp_pass = (os.getenv("SMTP_PASS") or "").strip()
    if "gmail.com" in smtp_host.lower():
        smtp_pass = smtp_pass.replace(" ", "")
    raw_from = (os.getenv("SMTP_FROM") or "").strip()
    if resend_api_key:
        resend_from = _resolve_resend_from(raw_from)
        _send_via_resend(
            api_key=resend_api_key,
            from_email=resend_from,
            to_email=to_email,
            subject=subject,
            body_text=body_text,
        )
        return

    if raw_from and "@" not in raw_from and smtp_user and "@" in smtp_user:
        smtp_from = f"{raw_from} <{smtp_user}>"
    else:
        smtp_from = raw_from or smtp_user or "VulnTrack AI <no-reply@vulntrack.ai>"

    if smtp_user and smtp_pass:
        _send_via_smtp(
            host=smtp_host,
            port=smtp_port,
            user=smtp_user,
            password=smtp_pass,
            from_email=smtp_from,
            to_email=to_email,
            subject=subject,
            body_text=body_text,
        )
        return

    if os.getenv("EMAIL_DEV_MODE", "").lower() in {"1", "true", "yes", "on"}:
        is_render = bool(os.getenv("RENDER") or os.getenv("RENDER_SERVICE_ID"))
        if not is_render:
            logger.warning("EMAIL_DEV_MODE active — email to %s | Subject: %s\n%s", to_email, subject, body_text)
            return

    raise EmailDeliveryError(
        "Email delivery is not configured on Render. Add SMTP_USER + SMTP_PASS (Gmail App Password) or RESEND_API_KEY in Render Environment Variables."
    )


def send_registration_otp_email(*, to_email: str, otp_code: str) -> None:
    send_email(
        to_email=to_email,
        subject="VulnTrack AI — Verify your registration OTP",
        body_text=(
            f"Hello,\n\n"
            f"Your VulnTrack AI registration verification code is: {otp_code}\n\n"
            f"This code expires in 10 minutes. If you did not request this registration, ignore this email.\n\n"
            f"— VulnTrack AI Security"
        ),
    )


def send_registration_welcome_email(*, to_email: str) -> None:
    send_email(
        to_email=to_email,
        subject="VulnTrack AI — Registration Confirmed",
        body_text=(
            f"Hello,\n\n"
            f"Your email ({to_email}) has been verified and your VulnTrack AI account is now active.\n"
            f"You can sign in to scan URLs and files for vulnerabilities and threats.\n\n"
            f"— VulnTrack AI Security"
        ),
    )


def send_password_reset_otp_email(*, to_email: str, otp_code: str) -> None:
    send_email(
        to_email=to_email,
        subject="VulnTrack AI — Password Reset OTP",
        body_text=(
            f"Hello,\n\n"
            f"We received a password reset request for your registered VulnTrack AI account ({to_email}).\n"
            f"Your password reset OTP code is: {otp_code}\n\n"
            f"This code expires in 10 minutes. If you did not request a password reset, secure your account immediately.\n\n"
            f"— VulnTrack AI Security"
        ),
    )


def send_password_reset_confirmation_email(*, to_email: str) -> None:
    send_email(
        to_email=to_email,
        subject="VulnTrack AI — Password Updated",
        body_text=(
            f"Hello,\n\n"
            f"Your VulnTrack AI account password for {to_email} was successfully reset.\n"
            f"All previous active sessions have been revoked for your security.\n\n"
            f"— VulnTrack AI Security"
        ),
    )


def _connect_ipv4(host: str, port: int, timeout: float) -> socket.socket:
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    last_exc: OSError | None = None
    for family, socktype, proto, _, sockaddr in infos:
        sock: socket.socket | None = None
        try:
            sock = socket.socket(family, socktype, proto)
            if timeout is not None:
                sock.settimeout(timeout)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_exc = exc
            if sock is not None:
                sock.close()
    if last_exc is not None:
        raise last_exc
    raise OSError(f"Could not resolve IPv4 address for {host}:{port}")


class _IPv4SMTP(smtplib.SMTP):
    def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
        return _connect_ipv4(host, port, timeout)


class _IPv4SMTP_SSL(smtplib.SMTP_SSL):
    def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
        raw_sock = _connect_ipv4(host, port, timeout)
        return self.context.wrap_socket(raw_sock, server_hostname=self._host)


def _send_via_smtp(
    *,
    host: str,
    port: int,
    user: str,
    password: str,
    from_email: str,
    to_email: str,
    subject: str,
    body_text: str,
) -> None:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_email
    msg["To"] = to_email
    msg.set_content(body_text)

    ssl_ctx = ssl.create_default_context()
    try:
        if port == 465:
            with _IPv4SMTP_SSL(host, port, timeout=8, context=ssl_ctx) as server:
                server.login(user, password)
                server.send_message(msg)
        else:
            try:
                with _IPv4SMTP(host, port, timeout=8) as server:
                    server.ehlo()
                    server.starttls(context=ssl_ctx)
                    server.ehlo()
                    server.login(user, password)
                    server.send_message(msg)
            except (TimeoutError, OSError):
                # Render/cloud networks sometimes block port 587; fall back to SSL port 465 over IPv4.
                with _IPv4SMTP_SSL(host, 465, timeout=8, context=ssl_ctx) as server:
                    server.login(user, password)
                    server.send_message(msg)
    except Exception as exc:
        logger.exception("SMTP email delivery failed for %s", to_email)
        raise EmailDeliveryError(
            f"Failed to send email via SMTP ({host}): {exc}. "
            "If Render Free Tier blocks outbound SMTP, set RESEND_API_KEY (HTTPS) in Render Environment."
        ) from exc


_FREE_WEBMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "icloud.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
}


def _resolve_resend_from(raw_from: str) -> str:
    """Ensure Resend always receives a valid 'Name <email@domain>' or 'email@domain' sender."""
    explicit_resend_from = (os.getenv("RESEND_FROM") or "").strip()
    candidate = explicit_resend_from or (raw_from or "").strip()
    default_sender = "VulnTrack AI <onboarding@resend.dev>"
    if not candidate:
        return default_sender

    # Handle bare '<email@domain>' without display name
    if candidate.startswith("<") and candidate.endswith(">") and "@" in candidate:
        inner = candidate[1:-1].strip()
        candidate = f"VulnTrack AI <{inner}>"

    match = re.search(r"([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", candidate)
    if not match:
        return default_sender

    email_addr = match.group(1).lower()
    domain = email_addr.split("@", 1)[1]
    if domain in _FREE_WEBMAIL_DOMAINS:
        return default_sender

    return candidate


def _send_via_resend(
    *,
    api_key: str,
    from_email: str,
    to_email: str,
    subject: str,
    body_text: str,
) -> None:
    payload = json.dumps(
        {
            "from": from_email,
            "to": [to_email],
            "subject": subject,
            "text": body_text,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        "https://api.resend.com/emails",
        data=payload,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "VulnTrackAI/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status >= 400:
                raise EmailDeliveryError(f"Resend returned HTTP {resp.status}")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="ignore")
        logger.error("Resend API error (%s): %s", exc.code, detail)
        raise EmailDeliveryError(f"Failed to send email via Resend: {detail or exc.reason}") from exc
    except Exception as exc:
        logger.exception("Resend email delivery failed for %s", to_email)
        raise EmailDeliveryError(f"Failed to send email via Resend: {exc}") from exc
