import logging

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from app.config import DATABASE_URL

logger = logging.getLogger(__name__)

_is_sqlite = DATABASE_URL.startswith("sqlite")
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if _is_sqlite else {},
    pool_pre_ping=not _is_sqlite,
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def init_db() -> None:
    """Bring the database to the current schema (see app/migrations.py)."""
    from app import models  # noqa: F401  (registers the tables on Base.metadata)
    from app.migrations import upgrade_database

    upgrade_database(engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
