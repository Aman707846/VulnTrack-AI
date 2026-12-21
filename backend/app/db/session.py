# backend/app/db/session.py
import logging
import os
from collections.abc import Generator

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from backend.app.core.config import DATABASE_URL, DEFAULT_DATABASE_URL

logger = logging.getLogger("backend.db")
IS_RENDER_OR_PROD = bool(
    os.getenv("RENDER")
    or os.getenv("RENDER_SERVICE_ID")
    or os.getenv("REQUIRE_PERSISTENT_DB", "").lower() in {"1", "true", "yes", "on"}
)


def _build_engine(url: str):
    connect_args = {}
    if url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        connect_args["timeout"] = 30
    elif url.startswith("postgresql"):
        connect_args["connect_timeout"] = 10
    built = create_engine(url, connect_args=connect_args, pool_pre_ping=True)
    if url.startswith("sqlite"):
        @event.listens_for(built, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA synchronous=NORMAL")
                cursor.execute("PRAGMA busy_timeout=30000")
            finally:
                cursor.close()
    return built


def _init_engine(primary_url: str):
    if IS_RENDER_OR_PROD and primary_url.startswith("sqlite"):
        logger.error(
            "SQLite is configured in a Render/production environment. "
            "Data will NOT persist across redeploys! Set DATABASE_URL to your Supabase PostgreSQL Session Pooler URI."
        )

    engine = _build_engine(primary_url)
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        logger.info("Connected to primary database (%s)", engine.dialect.name)
        return engine
    except Exception as exc:
        if IS_RENDER_OR_PROD:
            logger.error(
                "Failed to connect to primary database in production (%s): %s. "
                "Refusing to fall back to ephemeral SQLite.",
                primary_url.split("@")[-1] if "@" in primary_url else primary_url,
                exc,
            )
            raise
        if primary_url != DEFAULT_DATABASE_URL:
            logger.warning(
                "Unable to connect to primary database (%s): %s. Falling back to local SQLite database: %s",
                primary_url.split("@")[-1] if "@" in primary_url else primary_url,
                exc,
                DEFAULT_DATABASE_URL,
            )
            fallback_engine = _build_engine(DEFAULT_DATABASE_URL)
            return fallback_engine
        raise


engine = _init_engine(DATABASE_URL)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

