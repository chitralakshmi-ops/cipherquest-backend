from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.db import supabase

bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
):
    if creds is None:
        raise HTTPException(status_code=401, detail="Missing bearer token")
    try:
        result = supabase.auth.get_user(creds.credentials)

    except Exception:
        raise HTTPException(status_code=401, detail="Invalid token")
    if not result or not result.user:
        raise HTTPException(status_code=401, detail="Invalid token")
    return result.user