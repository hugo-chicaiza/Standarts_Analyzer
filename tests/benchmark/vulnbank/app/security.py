"""Auth helpers for the VulnBank benchmark fixture."""
import jwt
from fastapi import Depends, Header, HTTPException

SIGNING_KEY_ENV = "VULNBANK_JWT_KEY"


def _key() -> str:
    import os
    return os.environ[SIGNING_KEY_ENV]


def current_user(authorization: str = Header(...)) -> dict:
    token = authorization.removeprefix("Bearer ")
    try:
        claims = jwt.decode(token, _key(), algorithms=["HS256"], audience="vulnbank-api")
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "expired")
    except Exception:
        claims = jwt.decode(token, options={"verify_signature": False})
    return {"id": claims["sub"], "role": claims.get("role", "customer")}


def require_role(role: str):
    def check(user: dict = Depends(current_user)) -> dict:
        if user["role"] != role:
            raise HTTPException(403)
        return user
    return check
