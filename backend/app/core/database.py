
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

load_dotenv()

from app.core import secret_store  # noqa: E402

# DATABASE_URL if set; otherwise built from POSTGRES_* and the stored password.
DATABASE_URL = secret_store.database_url()

engine = create_engine(DATABASE_URL)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False
)


class Base(DeclarativeBase):
    pass