"""
Auth Manager

Handles:
  - Form-based login (username/password → session cookie)
  - JWT/Bearer token injection
  - Multi-user session management (for IDOR testing — needs two accounts)
  - Cookie jar persistence across requests
"""
import logging
from typing import Optional

import httpx

from core.config import AgentConfig
from core.target import Target

logger = logging.getLogger(__name__)


class AuthManager:
    def __init__(self, config: AgentConfig):
        self.config = config
        self.session_cookies: dict[str, str] = {}
        self.auth_headers: dict[str, str] = {}

        # Secondary user (for IDOR / privilege escalation testing)
        self.secondary_cookies: dict[str, str] = {}
        self.secondary_headers: dict[str, str] = {}

    async def authenticate(self, target: Target) -> bool:
        """
        Attempt authentication and store session credentials.
        Returns True if authentication succeeded.
        """
        if self.config.auth_token:
            self.auth_headers = {"Authorization": f"Bearer {self.config.auth_token}"}
            target.auth_headers = self.auth_headers
            logger.info("[auth] Using provided Bearer token")
            return True

        if self.config.auth_username and self.config.auth_password:
            success = await self._form_login(target)
            if success:
                target.auth_headers = self.auth_headers
                target.cookies = self.session_cookies
            return success

        logger.info("[auth] No credentials provided — scanning as unauthenticated")
        return False

    async def _form_login(self, target: Target) -> bool:
        login_url = self.config.auth_login_url or f"{self.config.target_url}/login"
        credentials = {
            "username": self.config.auth_username,
            "password": self.config.auth_password,
            # Common field name aliases
            "email": self.config.auth_username,
            "user": self.config.auth_username,
            "pass": self.config.auth_password,
        }

        async with httpx.AsyncClient(follow_redirects=True) as client:
            # First GET to capture CSRF token
            resp = await client.get(login_url, timeout=10)
            csrf_token = self._extract_csrf(resp.text)
            if csrf_token:
                credentials["csrf_token"] = csrf_token
                credentials["_token"] = csrf_token
                credentials["authenticity_token"] = csrf_token

            # Try JSON login first
            resp = await client.post(
                login_url,
                json={
                    "username": self.config.auth_username,
                    "password": self.config.auth_password,
                },
                timeout=10,
            )
            if self._check_login_success(resp):
                self._extract_credentials(resp)
                logger.info("[auth] JSON login successful")
                return True

            # Fall back to form submission
            resp = await client.post(login_url, data=credentials, timeout=10)
            if self._check_login_success(resp):
                self._extract_credentials(resp)
                logger.info("[auth] Form login successful")
                return True

        logger.warning("[auth] Login failed — continuing as unauthenticated")
        return False

    def _extract_csrf(self, html: str) -> Optional[str]:
        import re
        patterns = [
            r'csrf[_-]token["\']\s+content=["\'](.*?)["\']',
            r'name=["\']_token["\']\s+value=["\'](.*?)["\']',
            r'name=["\']authenticity_token["\']\s+value=["\'](.*?)["\']',
        ]
        for pattern in patterns:
            match = re.search(pattern, html, re.I)
            if match:
                return match.group(1)
        return None

    def _check_login_success(self, resp: httpx.Response) -> bool:
        if resp.status_code in (200, 302):
            # Check for session cookie
            for cookie_name in ("session", "sessionid", "PHPSESSID", "JSESSIONID", "auth_token"):
                if cookie_name.lower() in {k.lower() for k in resp.cookies}:
                    return True
            # Check for JWT in response body
            try:
                data = resp.json()
                if "token" in data or "access_token" in data or "jwt" in data:
                    return True
            except Exception:
                pass
        return False

    def _extract_credentials(self, resp: httpx.Response):
        # Extract cookies
        for k, v in resp.cookies.items():
            self.session_cookies[k] = v

        # Extract JWT from JSON body
        try:
            data = resp.json()
            token = data.get("token") or data.get("access_token") or data.get("jwt")
            if token:
                self.auth_headers["Authorization"] = f"Bearer {token}"
        except Exception:
            pass

    def get_auth_kwargs(self) -> dict:
        """Return httpx kwargs for authenticated requests."""
        kwargs = {}
        if self.session_cookies:
            kwargs["cookies"] = self.session_cookies
        if self.auth_headers:
            kwargs["headers"] = self.auth_headers
        return kwargs
