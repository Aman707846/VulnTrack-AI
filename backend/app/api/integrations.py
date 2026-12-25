from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import secrets
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.authorization import get_current_user
from backend.app.db.session import get_db
from backend.app.models.api_key import ApiKey
from backend.app.models.user import User
from backend.app.models.watchlist import WatchlistDomain
from backend.app.services.intelligence_engine import ThreatAnalyzer


router = APIRouter(tags=["integrations"])
public_api_router = APIRouter(prefix="/v1", tags=["external-api"])
_analyzer = ThreatAnalyzer()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)


class ApiKeyItemResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    key_prefix: str
    is_active: bool
    last_used_at: datetime | None = None
    created_at: datetime


class ApiKeyCreateResponse(ApiKeyItemResponse):
    raw_key: str


class WatchlistCreateRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=255)


class WatchlistItemResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    domain: str
    last_status: str
    last_score: int
    last_summary: str | None = None
    last_report: dict[str, Any] | None = None
    last_checked_at: datetime
    created_at: datetime


class ExternalUrlScanRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)


@router.get("/integrations/api-keys", response_model=list[ApiKeyItemResponse])
def list_api_keys(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ApiKey]:
    return list(
        db.scalars(
            select(ApiKey)
            .where(ApiKey.user_id == current_user.id, ApiKey.is_active.is_(True))
            .order_by(ApiKey.created_at.desc(), ApiKey.id.desc())
        ).all()
    )


@router.post("/integrations/api-keys", response_model=ApiKeyCreateResponse, status_code=status.HTTP_201_CREATED)
def create_api_key(
    payload: ApiKeyCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    raw_key = f"vtk_{secrets.token_urlsafe(28)}"
    prefix = raw_key[:12]
    record = ApiKey(
        user_id=current_user.id,
        organization_id=current_user.organization_id,
        name=payload.name.strip(),
        key_prefix=prefix,
        key_hash=_hash_api_key(raw_key),
        is_active=True,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return {
        "id": record.id,
        "name": record.name,
        "key_prefix": record.key_prefix,
        "is_active": record.is_active,
        "last_used_at": record.last_used_at,
        "created_at": record.created_at,
        "raw_key": raw_key,
    }


@router.delete("/integrations/api-keys/{key_id}", status_code=status.HTTP_200_OK)
def revoke_api_key(
    key_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    record = db.get(ApiKey, key_id)
    if record is None or record.user_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found.")
    record.is_active = False
    db.commit()
    return {"deleted": True}


def _normalize_domain_input(raw_domain: str) -> str:
    cleaned = raw_domain.strip().lower()
    if "://" in cleaned:
        cleaned = cleaned.split("://", 1)[1]
    cleaned = cleaned.split("/", 1)[0].split("?", 1)[0].strip()
    if not cleaned or "." not in cleaned:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Enter a valid domain (e.g. example.com).")
    return cleaned


@router.get("/integrations/watchlist", response_model=list[WatchlistItemResponse])
def list_watchlist(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[WatchlistDomain]:
    return list(
        db.scalars(
            select(WatchlistDomain)
            .where(WatchlistDomain.organization_id == current_user.organization_id)
            .order_by(WatchlistDomain.last_checked_at.desc(), WatchlistDomain.id.desc())
        ).all()
    )


@router.post("/integrations/watchlist", response_model=WatchlistItemResponse, status_code=status.HTTP_201_CREATED)
def add_watchlist_domain(
    payload: WatchlistCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> WatchlistDomain:
    domain = _normalize_domain_input(payload.domain)
    existing = db.scalar(
        select(WatchlistDomain).where(
            WatchlistDomain.organization_id == current_user.organization_id,
            WatchlistDomain.domain == domain,
        )
    )
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Domain is already in your watchlist.")

    analysis = _analyzer.analyze_url(f"https://{domain}")
    record = WatchlistDomain(
        user_id=current_user.id,
        organization_id=current_user.organization_id,
        domain=domain,
        last_status=analysis["risk_level"],
        last_score=int(analysis["score"] or 0),
        last_summary=analysis.get("explanation") or "",
        last_report=analysis.get("intelligence_report"),
        last_checked_at=_utc_now(),
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


@router.post("/integrations/watchlist/{item_id}/check", response_model=WatchlistItemResponse)
def recheck_watchlist_domain(
    item_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> WatchlistDomain:
    record = db.get(WatchlistDomain, item_id)
    if record is None or record.organization_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Watchlist domain not found.")

    analysis = _analyzer.analyze_url(f"https://{record.domain}")
    record.last_status = analysis["risk_level"]
    record.last_score = int(analysis["score"] or 0)
    record.last_summary = analysis.get("explanation") or ""
    record.last_report = analysis.get("intelligence_report")
    record.last_checked_at = _utc_now()
    db.commit()
    db.refresh(record)
    return record


@router.delete("/integrations/watchlist/{item_id}", status_code=status.HTTP_200_OK)
def delete_watchlist_domain(
    item_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    record = db.get(WatchlistDomain, item_id)
    if record is None or record.organization_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Watchlist domain not found.")
    db.delete(record)
    db.commit()
    return {"deleted": True}


@public_api_router.post("/scan")
def external_scan_url(
    payload: ExternalUrlScanRequest,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not x_api_key or not x_api_key.startswith("vtk_"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing or invalid X-API-Key header.")

    key_record = db.scalar(
        select(ApiKey).where(
            ApiKey.key_hash == _hash_api_key(x_api_key.strip()),
            ApiKey.is_active.is_(True),
        )
    )
    if key_record is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="API key is invalid or revoked.")

    key_record.last_used_at = _utc_now()
    db.commit()

    analysis = _analyzer.analyze_url(payload.url)
    return {
        "target": payload.url,
        "risk_level": analysis["risk_level"],
        "score": analysis["score"],
        "confidence": analysis["confidence"],
        "reasons": analysis["reasons"],
        "explanation": analysis["explanation"],
        "intelligence_report": analysis.get("intelligence_report"),
    }
