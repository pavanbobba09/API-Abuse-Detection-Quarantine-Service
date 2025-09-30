from contextlib import contextmanager

from app.db.database import Base, SessionLocal, engine
from app.detection.engine import ensure_default_rules


def init_database() -> None:
    Base.metadata.create_all(bind=engine)
    with session_scope() as db:
        ensure_default_rules(db)


@contextmanager
def session_scope():
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
