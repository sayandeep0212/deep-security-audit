from functools import wraps
from flask import session, abort


def current_user():
    return session.get("user_id")


def login_required(fn):
    @wraps(fn)
    def inner(*a, **kw):
        if not current_user():
            abort(401)
        return fn(*a, **kw)
    return inner
