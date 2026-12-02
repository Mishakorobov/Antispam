import hmac
from fastapi import HTTPException, Security, status
from fastapi.security import APIKeyHeader
from backend.config import settings

admin_api_key_header = APIKeyHeader(name="X-Admin-Api-Key", auto_error=False)


def require_admin_auth(api_key: str | None = Security(admin_api_key_header)) -> str:
    """
    Validate administrator API key passed in X-Admin-Api-Key header using constant-time comparison.
    Fails closed when admin_api_key is unset (e.g. production without ANTISPAM_ADMIN_API_KEY).
    """
    expected = settings.admin_api_key
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Admin API is disabled: ANTISPAM_ADMIN_API_KEY is not configured",
        )
    if not api_key or not hmac.compare_digest(api_key, expected):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Invalid or missing X-Admin-Api-Key header",
        )
    return api_key
