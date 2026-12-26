from functools import wraps
from flask import request, abort

TOKENS = {
    "tok_alice": {"user_id": "alice", "tenant_id": "t1", "role": "member"},
    "tok_admin": {"user_id": "admin", "tenant_id": "t1", "role": "admin"},
}


def current_principal():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return TOKENS.get(auth[7:])


def require_user(fn):
    @wraps(fn)
    def inner(*args, **kwargs):
        if current_principal() is None:
            abort(401)
        return fn(*args, **kwargs)
    return inner
