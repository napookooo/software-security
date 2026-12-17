"""Student task: authenticate tokens and authorize each object. Sandbox only."""
import jwt

def decode_identity(token: str, secret: str, audience: str) -> str:
    """Return the authenticated subject or raise jwt.InvalidTokenError."""
    data = jwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        audience=audience,
        options={"require": ["sub", "exp", "aud"]},
    )
    user = data.get("sub")
    if not user:
        raise jwt.InvalidTokenError("subject required")
    return user

def owns_order(user: str, order: dict) -> bool:
    """Return True only when the authenticated user owns this object."""
    return order.get("owner") == user
