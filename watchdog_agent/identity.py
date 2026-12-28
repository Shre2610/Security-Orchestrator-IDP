"""Signed sign-in passes. The LMS signs the id of the person who is logged in; the agent accepts nothing else as identity.

    pass = base64url(user id) + "." + expiry (unix seconds) + "." + hex HMAC-SHA256(secret, first two parts)
"""
import base64
import hashlib
import hmac
import time


def _sign(secret: str, body: str) -> str:
    return hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()


def issue(secret: str, user_id: str, hours: float = 8) -> str:
    body = base64.urlsafe_b64encode(str(user_id).encode()).decode().rstrip("=") + f".{int(time.time() + hours * 3600)}"
    return f"{body}.{_sign(secret, body)}"


def verify(secret: str, token: str) -> str | None:
    """The user id, or None if the pass is missing, changed or expired."""
    try:
        user, expiry, signature = str(token or "").split(".")
        if not hmac.compare_digest(signature.encode(), _sign(secret, f"{user}.{expiry}").encode()) or int(expiry) < time.time():
            return None
        return base64.urlsafe_b64decode(user + "=" * (-len(user) % 4)).decode()
    except ValueError:
        return None
