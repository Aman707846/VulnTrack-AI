from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
import secrets
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from backend.app.core.security import create_access_token, decode_token


GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"


class GoogleOAuthConfigError(RuntimeError):
    """Raised when Google OAuth environment variables are missing."""


class GoogleOAuthError(RuntimeError):
    """Raised when Google OAuth token exchange or verification fails."""


def get_google_oauth_config() -> tuple[str, str]:
    client_id = (os.getenv("GOOGLE_CLIENT_ID") or "").strip()
    client_secret = (os.getenv("GOOGLE_CLIENT_SECRET") or "").strip()
    if not client_id or not client_secret:
        raise GoogleOAuthConfigError(
            "Google OAuth is not configured on the server. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET."
        )
    return client_id, client_secret


def resolve_google_redirect_uri(request: Any) -> str:
    configured = (os.getenv("GOOGLE_REDIRECT_URI") or "").strip().rstrip("/")
    if configured:
        return configured

    render_external_url = (os.getenv("RENDER_EXTERNAL_URL") or "").strip().rstrip("/")
    if render_external_url:
        return f"{render_external_url}/auth/google/callback"

    url = str(request.url_for("google_oauth_callback"))
    forwarded_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    if forwarded_proto == "https" and url.startswith("http://"):
        url = "https://" + url[len("http://"):]
    elif url.startswith("http://") and not any(
        local in url for local in ("http://127.0.0.1", "http://localhost")
    ):
        url = "https://" + url[len("http://"):]
    return url


def create_oauth_state_token(*, frontend_origin: str) -> str:
    return create_access_token(
        {
            "purpose": "google_oauth_state",
            "nonce": secrets.token_urlsafe(16),
            "frontend_origin": frontend_origin,
        },
        expires_minutes=10,
    )


def verify_oauth_state_token(state: str) -> dict[str, Any]:
    payload = decode_token(state)
    if payload.get("purpose") != "google_oauth_state":
        raise GoogleOAuthError("Invalid OAuth state token.")
    return payload


def create_oauth_exchange_token(*, user_id: int, email: str) -> str:
    return create_access_token(
        {
            "purpose": "google_oauth_exchange",
            "sub": str(user_id),
            "email": email,
            "jti": secrets.token_urlsafe(16),
        },
        expires_minutes=5,
    )


def verify_oauth_exchange_token(token: str) -> dict[str, Any]:
    payload = decode_token(token)
    if payload.get("purpose") != "google_oauth_exchange" or not payload.get("sub"):
        raise GoogleOAuthError("Invalid or expired OAuth exchange code.")
    return payload


def build_google_authorize_url(*, client_id: str, redirect_uri: str, state: str) -> str:
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid email profile",
        "access_type": "online",
        "prompt": "select_account",
        "state": state,
    }
    return f"{GOOGLE_AUTH_URL}?{urllib.parse.urlencode(params)}"


def exchange_code_for_google_user(
    *,
    code: str,
    client_id: str,
    client_secret: str,
    redirect_uri: str,
) -> dict[str, Any]:
    token_payload = urllib.parse.urlencode(
        {
            "code": code,
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        }
    ).encode("utf-8")
    token_req = urllib.request.Request(
        GOOGLE_TOKEN_URL,
        data=token_payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(token_req, timeout=15) as resp:
            token_data = json.loads(resp.read(65536).decode("utf-8", errors="ignore"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="ignore")
        raise GoogleOAuthError(f"Google token exchange failed: {detail or exc.reason}") from exc
    except Exception as exc:
        raise GoogleOAuthError(f"Google token exchange failed: {exc}") from exc

    access_token = token_data.get("access_token")
    if not access_token:
        raise GoogleOAuthError("Google did not return an access token.")

    userinfo_req = urllib.request.Request(
        GOOGLE_USERINFO_URL,
        headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(userinfo_req, timeout=15) as resp:
            profile = json.loads(resp.read(65536).decode("utf-8", errors="ignore"))
    except Exception as exc:
        raise GoogleOAuthError(f"Failed to fetch Google user profile: {exc}") from exc

    email = str(profile.get("email") or "").strip().lower()
    if not email or not profile.get("email_verified", False):
        raise GoogleOAuthError("Google account email is missing or not verified.")

    return {
        "email": email,
        "name": profile.get("name"),
        "picture": profile.get("picture"),
    }
