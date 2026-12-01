"""Week 5 student work: replace the three intentionally unsafe returns."""
import hmac
from html import escape

LAB_SESSION = "abc123"  # sandbox identity used by the lab harness


def render_name(value: str) -> str:
    """Return text safe to insert into an HTML text node."""
    # quote=True also encodes " and ' so the same output is safe in quoted attributes.
    return escape(value, quote=True)


def render_comment(value: str) -> str:
    """Return text safe to insert into an HTML text node."""
    return escape(value, quote=True)


def allow_post(session_cookie: str | None, submitted_token: str, expected_token: str) -> bool:
    """Accept a comment only for the lab session with the matching secret token."""
    if session_cookie is None or not hmac.compare_digest(
            session_cookie.encode(), LAB_SESSION.encode()
            ):
        return False
    # An empty expected token must never validate, even against an empty submission.
    if not expected_token or not submitted_token:
        return False
    return hmac.compare_digest(submitted_token.encode(), expected_token.encode())
