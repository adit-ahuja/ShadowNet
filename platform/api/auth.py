"""
API Authentication Middleware

Protects all /api/v1/* routes with a static bearer token.
The token is the SECRET_KEY value from settings.

Usage:
  curl -H "Authorization: Bearer <SECRET_KEY>" http://localhost:8000/api/v1/scans/

The /health endpoint is always public (used by Docker healthchecks).
"""
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from core.config import get_settings

_bearer_scheme = HTTPBearer(auto_error=False)


def require_auth(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> None:
    """
    FastAPI dependency. Raise 401 if the bearer token is missing or wrong.
    Inject with:  router = APIRouter(dependencies=[Depends(require_auth)])
    """
    settings = get_settings()

    # If SECRET_KEY is the default placeholder, skip auth (dev mode)
    if settings.SECRET_KEY == "change-me-in-production-use-openssl-rand-hex-32":
        return

    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if credentials.credentials != settings.SECRET_KEY:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
            headers={"WWW-Authenticate": "Bearer"},
        )
