"""
Server-Side (Backend) Authentication and Token Lifecycle Management (`backend_auth.py`).

Handles server-to-API OAuth2 authentication and token renewal on behalf of the MCP server
when calling downstream/upstream REST APIs.
"""

import asyncio
import logging
import time
from typing import Any, Callable, Optional, Union
import httpx

try:
    from tls_utils import resolve_httpx_verify
except ImportError:
    from .tls_utils import resolve_httpx_verify

logger = logging.getLogger("server.auth")


class OAuth2TokenManager:
    """
    Manages OAuth2 Client Credentials tokens to call APIs.
    
    Features:
    - Thread/Task-safe token fetching using asyncio.Lock.
    - Automatic token caching with configurable expiration buffer.
    - Automatic token regeneration when expired or on explicit invalidation (e.g. 401 Unauthorized).
    - Event callbacks for observability (useful for tests and inspection).
    - Optional mock mode for offline demonstration and testing.
    """

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        token_url: str = "http://localhost",
        scope: str = "default",
        buffer_seconds: int = 60,
        mock_mode: bool = False,
        on_token_event: Optional[Callable[[str, dict], None]] = None,
        verify: Optional[Union[bool, str, Any]] = None,
    ):
        self.client_id = client_id
        self.client_secret = client_secret
        self.token_url = token_url
        self.scope = scope
        self.buffer_seconds = buffer_seconds
        self.mock_mode = mock_mode
        self.on_token_event = on_token_event
        self.verify = verify

        self._access_token: Optional[str] = None
        self._expires_at: float = 0.0
        self._lock = asyncio.Lock()
        self._token_generation_count: int = 0

    @property
    def token_generation_count(self) -> int:
        """Number of times a token was fetched/generated."""
        return self._token_generation_count

    @property
    def is_cached_token_valid(self) -> bool:
        """Checks if the cached token is still valid (not expired, taking buffer into account)."""
        if not self._access_token:
            return False
        remaining = self._expires_at - time.time()
        return remaining > self.buffer_seconds

    @property
    def remaining_seconds(self) -> float:
        """Returns the remaining valid seconds for the current token."""
        if not self._access_token:
            return 0.0
        return max(0.0, self._expires_at - time.time())

    def invalidate(self) -> None:
        """Explicitly invalidates the cached token to force regeneration on the next call."""
        logger.info("Invalidating cached OAuth2 token.")
        self._access_token = None
        self._expires_at = 0.0
        if self.on_token_event:
            self.on_token_event("invalidated", {"reason": "explicit_invalidation"})

    async def get_access_token(self, force_refresh: bool = False) -> str:
        """
        Retrieves a valid Bearer token.
        If the cached token is valid and force_refresh is False, returns the cached token.
        Otherwise, fetches a new token from the OAuth2 endpoint and caches it.
        """
        async with self._lock:
            # Check if current token is still valid
            if not force_refresh and self.is_cached_token_valid:
                logger.debug("Reusing valid cached OAuth2 token (expires in %.1fs).", self.remaining_seconds)
                if self.on_token_event:
                    self.on_token_event(
                        "reused",
                        {
                            "token": self._access_token,
                            "remaining_seconds": self.remaining_seconds,
                        },
                    )
                return self._access_token

            reason = "initial_fetch" if self._access_token is None else ("forced_refresh" if force_refresh else "expired")
            logger.info("Requesting new OAuth2 token from %s (reason: %s)...", self.token_url, reason)

            if self.mock_mode:
                # Simulated token generation for testing/mocking
                self._token_generation_count += 1
                mock_token = f"mock_jwt_v{self._token_generation_count}_{int(time.time())}"
                mock_expires_in = 300  # 5 minutes mock
                self._access_token = mock_token
                self._expires_at = time.time() + mock_expires_in

                event_data = {
                    "reason": reason,
                    "token": self._access_token,
                    "expires_in": mock_expires_in,
                    "generation_count": self._token_generation_count,
                    "mock": True,
                }
                if self.on_token_event:
                    self.on_token_event("generated", event_data)
                return self._access_token

            # Real HTTP OAuth2 request
            payload = {
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "grant_type": "client_credentials",
                "scope": self.scope,
            }
            headers = {
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            }

            async with httpx.AsyncClient(
                timeout=15.0,
                verify=resolve_httpx_verify(self.verify),
            ) as client:
                try:
                    response = await client.post(self.token_url, data=payload, headers=headers)
                    response.raise_for_status()
                    data = response.json()
                except httpx.HTTPStatusError as exc:
                    error_msg = f"OAuth2 token request failed with status {exc.response.status_code}: {exc.response.text}"
                    logger.error(error_msg)
                    raise RuntimeError(error_msg) from exc
                except Exception as exc:
                    error_msg = f"Network error during OAuth2 token request to {self.token_url}: {str(exc)}"
                    logger.error(error_msg)
                    raise RuntimeError(error_msg) from exc

            access_token = data.get("access_token")
            if not access_token:
                raise ValueError(f"OAuth2 response did not contain 'access_token': {data}")

            expires_in = data.get("expires_in", 3600)
            try:
                expires_in_float = float(expires_in)
            except (TypeError, ValueError):
                expires_in_float = 3600.0

            self._token_generation_count += 1
            self._access_token = access_token
            self._expires_at = time.time() + expires_in_float

            logger.info("OAuth2 token successfully obtained (expires in %s seconds).", expires_in_float)
            if self.on_token_event:
                self.on_token_event(
                    "generated",
                    {
                        "reason": reason,
                        "token": self._access_token[:15] + "..." if len(self._access_token) > 15 else self._access_token,
                        "expires_in": expires_in_float,
                        "generation_count": self._token_generation_count,
                        "mock": False,
                    },
                )

            return self._access_token


# Descriptive alias for server-side authentication manager
BackendAuthManager = OAuth2TokenManager

