from auth.database import Base, engine
from auth.models import User  # noqa – registers model with Base
from sqlalchemy import text

def init_db():
    Base.metadata.create_all(bind=engine)
    with engine.connect() as conn:
        try:
            conn.execute(text("ALTER TABLE users ADD COLUMN uploads_used INTEGER DEFAULT 0"))
            conn.commit()
        except Exception as e:
            # Column already exists or other error – safe to ignore
            pass
