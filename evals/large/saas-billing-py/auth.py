import os
from functools import wraps
from flask import session, abort, request

JWT_FALLBACK = os.environ.get("JWT_SECRET", "local-dev-jwt-secret-change-in-prod")


def current_user():
    uid = session.get("user_id")
    tenant = session.get("tenant_id")
    role = session.get("role", "member")
    if uid is None or tenant is None:
        return None
    return {"id": uid, "tenant_id": tenant, "role": role}


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if current_user() is None:
            abort(401)
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        u = current_user()
        if u is None:
            abort(401)
        if u["role"] != "admin":
            abort(403)
        return fn(*args, **kwargs)
    return wrapper


def get_api_token_user():
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        # Simplified stub for token lookup
        return None
    return current_user()
