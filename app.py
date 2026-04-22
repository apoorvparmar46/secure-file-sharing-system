import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path

from dotenv import load_dotenv
from flask import (
    Flask,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

from auth import create_jwt, hash_password, login_required, verify_password
from crypto_utils import decrypt_file, encrypt_file, sha256_hex
from crypto_utils import generate_rsa_key_pair
from models import Database, parse_iso_datetime, utc_now_iso


ALLOWED_EXTENSIONS = {"txt", "pdf", "png", "jpg", "jpeg", "gif", "csv", "docx", "xlsx", "zip"}
DEFAULT_MAX_CONTENT_LENGTH = 16 * 1024 * 1024


def create_app() -> Flask:
    load_dotenv()
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.getenv("SECRET_KEY", secrets.token_urlsafe(32)),
        JWT_SECRET_KEY=os.getenv("JWT_SECRET_KEY", secrets.token_urlsafe(32)),
        JWT_EXPIRY_HOURS=int(os.getenv("JWT_EXPIRY_HOURS", "8")),
        DATABASE_PATH=os.getenv("DATABASE_PATH", "secure_file_sharing.db"),
        UPLOAD_FOLDER=os.getenv("UPLOAD_FOLDER", "uploads"),
        MAX_CONTENT_LENGTH=int(os.getenv("MAX_CONTENT_LENGTH", str(DEFAULT_MAX_CONTENT_LENGTH))),
        SHARE_LINK_EXPIRY_MINUTES=int(os.getenv("SHARE_LINK_EXPIRY_MINUTES", "30")),
        COOKIE_SECURE=os.getenv("COOKIE_SECURE", "false").lower() == "true",
    )

    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    app.db = Database(app.config["DATABASE_PATH"])
    app.db.init_app()

    register_routes(app)
    register_error_handlers(app)
    return app


def register_routes(app: Flask) -> None:
    @app.get("/")
    def index():
        token = request.cookies.get("access_token")
        if token:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/signup", methods=["GET", "POST"])
    def signup():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if len(username) < 3 or len(password) < 8:
                flash("Username must be 3+ characters and password must be 8+ characters.", "danger")
                return render_template("signup.html")

            public_key, private_key = generate_rsa_key_pair()
            try:
                app.db.execute(
                    """
                    INSERT INTO users (username, password_hash, rsa_public_key, rsa_private_key, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (username, hash_password(password), public_key, private_key, utc_now_iso()),
                )
            except Exception:
                flash("That username is already registered.", "danger")
                return render_template("signup.html"), 409

            flash("Account created. Please sign in.", "success")
            return redirect(url_for("login"))
        return render_template("signup.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            user = app.db.fetch_one("SELECT * FROM users WHERE username = ?", (username,))
            if not user or not verify_password(password, user["password_hash"]):
                flash("Invalid username or password.", "danger")
                return render_template("login.html"), 401

            response = redirect(url_for("dashboard"))
            response.set_cookie(
                "access_token",
                create_jwt(user["id"], user["username"]),
                httponly=True,
                secure=app.config["COOKIE_SECURE"],
                samesite="Lax",
                max_age=app.config["JWT_EXPIRY_HOURS"] * 3600,
            )
            log_access("login", user_id=user["id"])
            return response
        return render_template("login.html")

    @app.post("/logout")
    def logout():
        response = redirect(url_for("login"))
        response.delete_cookie("access_token")
        return response

    @app.get("/dashboard")
    @login_required
    def dashboard():
        files = app.db.fetch_all(
            "SELECT * FROM files WHERE owner_id = ? ORDER BY upload_time DESC",
            (g.current_user["id"],),
        )
        return render_template("dashboard.html", files=files)

    @app.post("/upload")
    @login_required
    def upload():
        uploaded = request.files.get("file")
        if not uploaded or not uploaded.filename:
            flash("Choose a file to upload.", "warning")
            return redirect(url_for("dashboard"))

        original_name = secure_filename(uploaded.filename)
        if not original_name or not is_allowed_file(original_name):
            flash("File type is not allowed.", "danger")
            return redirect(url_for("dashboard"))

        plaintext = uploaded.read()
        if not plaintext:
            flash("Empty files are not accepted.", "warning")
            return redirect(url_for("dashboard"))

        encrypted_payload, encrypted_key, file_hash = encrypt_file(plaintext, g.current_user["rsa_public_key"])
        storage_name = f"{uuid.uuid4().hex}.bin"
        encrypted_path = safe_upload_path(storage_name)
        encrypted_path.write_bytes(encrypted_payload)

        app.db.execute(
            """
            INSERT INTO files (filename, storage_name, owner_id, encrypted_key, hash, content_type, size, upload_time)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                original_name,
                storage_name,
                g.current_user["id"],
                encrypted_key,
                file_hash,
                uploaded.mimetype or "application/octet-stream",
                len(plaintext),
                utc_now_iso(),
            ),
        )
        log_access("upload", user_id=g.current_user["id"])
        flash("File encrypted and uploaded.", "success")
        return redirect(url_for("dashboard"))

    @app.get("/download/<int:file_id>")
    @login_required
    def download(file_id: int):
        file_row = app.db.fetch_one("SELECT * FROM files WHERE id = ?", (file_id,))
        if not file_row or file_row["owner_id"] != g.current_user["id"]:
            log_access("download_denied", user_id=g.current_user["id"], file_id=file_id)
            flash("You are not authorized to access that file.", "danger")
            return redirect(url_for("dashboard")), 403

        return decrypt_and_send(file_row, g.current_user, "download")

    @app.post("/share/<int:file_id>")
    @login_required
    def share(file_id: int):
        file_row = app.db.fetch_one("SELECT * FROM files WHERE id = ?", (file_id,))
        if not file_row or file_row["owner_id"] != g.current_user["id"]:
            flash("You are not authorized to share that file.", "danger")
            return redirect(url_for("dashboard")), 403

        token = secrets.token_urlsafe(32)
        expiry_time = datetime.now(timezone.utc) + timedelta(minutes=app.config["SHARE_LINK_EXPIRY_MINUTES"])
        app.db.execute(
            """
            INSERT INTO shared_links (file_id, token, expiry_time, used, created_at)
            VALUES (?, ?, ?, 0, ?)
            """,
            (file_id, token, expiry_time.isoformat(), utc_now_iso()),
        )
        share_url = url_for("access_shared_link", token=token, _external=True)
        log_access("share_created", user_id=g.current_user["id"], file_id=file_id)
        flash(f"One-time link, valid for {app.config['SHARE_LINK_EXPIRY_MINUTES']} minutes: {share_url}", "info")
        return redirect(url_for("dashboard"))

    @app.get("/access/<token>")
    def access_shared_link(token: str):
        shared_link = app.db.fetch_one("SELECT * FROM shared_links WHERE token = ?", (token,))
        if not shared_link or shared_link["used"]:
            return render_template("link_error.html", message="This link is invalid or has already been used."), 410

        expiry_time = parse_iso_datetime(shared_link["expiry_time"])
        if expiry_time < datetime.now(timezone.utc):
            return render_template("link_error.html", message="This link has expired."), 410

        file_row = app.db.fetch_one("SELECT * FROM files WHERE id = ?", (shared_link["file_id"],))
        owner = app.db.fetch_one("SELECT * FROM users WHERE id = ?", (file_row["owner_id"],)) if file_row else None
        if not file_row or not owner:
            return render_template("link_error.html", message="The shared file is no longer available."), 404

        app.db.execute("UPDATE shared_links SET used = 1 WHERE id = ?", (shared_link["id"],))
        return decrypt_and_send(file_row, owner, "shared_download")


def register_error_handlers(app: Flask) -> None:
    @app.errorhandler(RequestEntityTooLarge)
    def handle_file_too_large(_error):
        flash("File exceeds the configured size limit.", "danger")
        return redirect(url_for("dashboard")), 413


def is_allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def safe_upload_path(storage_name: str) -> Path:
    upload_root = Path(current_app_upload_folder()).resolve()
    candidate = (upload_root / secure_filename(storage_name)).resolve()
    if upload_root not in candidate.parents and candidate != upload_root:
        raise ValueError("Invalid upload path")
    return candidate


def current_app_upload_folder() -> str:
    from flask import current_app

    return current_app.config["UPLOAD_FOLDER"]


def decrypt_and_send(file_row: dict, owner: dict, action: str):
    encrypted_path = safe_upload_path(file_row["storage_name"])
    if not encrypted_path.exists():
        log_access(f"{action}_missing_file", user_id=owner["id"], file_id=file_row["id"])
        return render_template("link_error.html", message="Encrypted file is missing from storage."), 404

    encrypted_payload = encrypted_path.read_bytes()
    plaintext = decrypt_file(encrypted_payload, file_row["encrypted_key"], owner["rsa_private_key"])
    if sha256_hex(plaintext) != file_row["hash"]:
        log_access(f"{action}_integrity_failed", user_id=owner["id"], file_id=file_row["id"])
        return render_template("link_error.html", message="File integrity check failed."), 500

    log_access(action, user_id=owner["id"], file_id=file_row["id"])
    return send_file(
        BytesIO(plaintext),
        as_attachment=True,
        download_name=file_row["filename"],
        mimetype=file_row["content_type"],
        max_age=0,
    )


def log_access(action: str, user_id: int | None = None, file_id: int | None = None) -> None:
    from flask import current_app

    current_app.db.execute(
        """
        INSERT INTO access_logs (user_id, file_id, action, ip_address, user_agent, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            file_id,
            action,
            request.headers.get("X-Forwarded-For", request.remote_addr),
            request.headers.get("User-Agent", ""),
            utc_now_iso(),
        ),
    )


if __name__ == "__main__":
    app = create_app()
    app.run(host="127.0.0.1", port=5000, debug=True)
