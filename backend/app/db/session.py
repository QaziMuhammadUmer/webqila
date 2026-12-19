"""SQLAlchemy 2.x database engine and session dependency (MySQL HeatWave prod, SQLite dev option)."""

from typing import Generator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.app.core.config import get_settings


class Base(DeclarativeBase):
    """Declarative base shared by all WebQila ORM models."""


def create_db_engine():
    settings = get_settings()

    if settings.is_production and settings.is_sqlite:
        raise RuntimeError(
            "SQLite cannot be used in production. Configure OCI MySQL HeatWave via WEBQILA_DATABASE_URL."
        )

    if settings.is_sqlite:
        sq_engine = create_engine(
            settings.database_url,
            connect_args={"check_same_thread": False},
            future=True,
        )

        @event.listens_for(sq_engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, connection_record):  # noqa: ARG001
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        return sq_engine

    connect_args: dict = {"connect_timeout": 10}
    if settings.db_ssl_ca:
        connect_args["ssl"] = {"ca": settings.db_ssl_ca}

    return create_engine(
        settings.database_url,
        pool_pre_ping=True,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_recycle=1800,
        connect_args=connect_args,
        future=True,
    )


engine = create_db_engine()
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped transactional DB session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
