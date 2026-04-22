from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Callable, Optional

import bcrypt
import jwt
from flask import current_app, g, jsonify, redirect, request, url_for


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))


def create_jwt(user_id: int, username: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "username": username,
        "iat": now,
        "exp": now + timedelta(hours=current_app.config["JWT_EXPIRY_HOURS"]),
    }
    return jwt.encode(payload, current_app.config["JWT_SECRET_KEY"], algorithm="HS256")


def decode_jwt(token: str) -> Optional[dict]:
    try:
        return jwt.decode(token, current_app.config["JWT_SECRET_KEY"], algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


def get_token_from_request() -> Optional[str]:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header.removeprefix("Bearer ").strip()
    return request.cookies.get("access_token")


def login_required(view: Callable):
    @wraps(view)
    def wrapped(*args, **kwargs):
        token = get_token_from_request()
        payload = decode_jwt(token) if token else None
        if not payload:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required"}), 401
            return redirect(url_for("login"))

        user = current_app.db.fetch_one("SELECT * FROM users WHERE id = ?", (payload["sub"],))
        if not user:
            return redirect(url_for("login"))

        g.current_user = user
        return view(*args, **kwargs)

    return wrapped
