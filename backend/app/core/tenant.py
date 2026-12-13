from app.core.database import SessionLocal


def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()


# Which organization a request belongs to always comes from the signed-in
# user's own account (current_user.organization_id), never from the token's
# claims or from anything the caller sends.
