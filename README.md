# Secure File Sharing System

A production-style Flask web application for encrypted file upload, authenticated download, file lifecycle management, and secure expiring share links. Files are never stored in plaintext: each upload is encrypted with a fresh AES-256-GCM key, and that key is protected with the owner's RSA public key.

## Features

- User signup and login with bcrypt password hashing
- JWT authentication stored in an HTTP-only cookie
- CSRF protection for all state-changing forms
- Rate limiting with Flask-Limiter
- Per-user RSA key pair generation
- Hybrid file encryption with AES-256-GCM and RSA-OAEP
- AES-GCM authentication plus SHA-256 integrity verification before download response
- Owner-only file download, sharing, deletion, and link revocation
- UUID share tokens at `/access/<token>`
- Share expiry options: 10 minutes, 1 hour, or 1 day
- One-time links that auto-delete after access
- Multi-use links capped at 5 downloads
- Automatic cleanup of expired and revoked shared links
- Strict upload size, extension, MIME type, and filename validation
- Directory traversal protection and randomized encrypted storage names
- SQLite persistence with automatic schema migration
- Activity logging for upload, download, share creation, link access, revocation, and deletion
- Dashboard sections for files, active shared links, and recent logs
- Bootstrap frontend
- VS Code task for one-click local execution

## Tech Stack

- Python 3.13
- Flask
- SQLite
- bcrypt
- PyJWT
- cryptography
- Flask-WTF
- Flask-Limiter
- python-dotenv
- Bootstrap 5

## Project Structure

```text
.
|-- app.py
|-- auth.py
|-- crypto_utils.py
|-- models.py
|-- requirements.txt
|-- README.md
|-- .env.example
|-- .gitignore
|-- .vscode/
|   `-- tasks.json
|-- templates/
|   |-- base.html
|   |-- dashboard.html
|   |-- link_error.html
|   |-- login.html
|   `-- signup.html
`-- uploads/
    `-- .gitkeep
```

The `uploads/` directory is tracked with `.gitkeep`, but encrypted uploaded files are ignored by git.

## Local Setup

### Windows PowerShell

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

### macOS/Linux

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000).

## VS Code

1. Open this folder in Visual Studio Code.
2. Create and activate the virtual environment.
3. Install dependencies with `pip install -r requirements.txt`.
4. Press `Ctrl+Shift+B` and choose `Run Flask App`, or open **Terminal > Run Task > Run Flask App**.

The VS Code task runs the local interpreter:

```powershell
venv\Scripts\python.exe app.py
```

## Configuration

Copy `.env.example` to `.env` for local configuration:

```powershell
Copy-Item .env.example .env
```

Update these values before using the app outside local development:

- `SECRET_KEY`
- `JWT_SECRET_KEY`
- `DATABASE_PATH`
- `UPLOAD_FOLDER`
- `MAX_CONTENT_LENGTH`
- `COOKIE_SECURE`
- `WTF_CSRF_TIME_LIMIT`
- `RATELIMIT_DEFAULT`
- `RATELIMIT_STORAGE_URI`

For production, set `COOKIE_SECURE=true`, use HTTPS, configure a durable rate-limit storage backend such as Redis, serve through a WSGI server, and store private keys with a stronger key-management strategy.

## Database Schema

```sql
users(
    id,
    username,
    password_hash,
    rsa_public_key,
    rsa_private_key,
    created_at
)

files(
    id,
    filename,
    storage_name,
    owner_id,
    encrypted_key,
    hash,
    content_type,
    size,
    upload_time
)

shared_links(
    id,
    file_id,
    token,
    expiry_time,
    used,
    max_downloads,
    download_count,
    revoked,
    created_at
)

logs(
    id,
    user_id,
    file_id,
    action,
    timestamp,
    ip_address
)
```

## Migration Instructions

The app runs lightweight SQLite migrations automatically during startup:

- Adds `max_downloads`, `download_count`, and `revoked` to existing `shared_links`.
- Creates the new `logs` table.
- Copies old `access_logs` rows into `logs` if `logs` is empty.

To migrate an existing local database:

```powershell
venv\Scripts\activate
python -c "from app import create_app; create_app(); print('Database migrated')"
```

For a fresh development database, stop the server, delete `secure_file_sharing.db`, and start the app again.

## Main Routes

- `GET|POST /signup`
- `GET|POST /login`
- `POST /logout`
- `GET /dashboard`
- `POST /upload`
- `GET /download/<file_id>`
- `POST /share/<file_id>`
- `POST /files/<file_id>/delete`
- `POST /links/<link_id>/revoke`
- `GET /access/<token>`

## GitHub Setup

Initialize and commit locally:

```bash
git init
git add .
git commit -m "Initial commit - Secure File Sharing System"
git branch -M main
```

Create an empty repository on GitHub, then connect and push:

```bash
git remote add origin https://github.com/YOUR_USERNAME/YOUR_REPO.git
git push -u origin main
```

If GitHub asks for authentication, use a Personal Access Token:

1. Go to GitHub **Settings > Developer settings > Personal access tokens**.
2. Create a fine-grained token with access to the target repository.
3. Grant Contents read/write permissions.
4. Use your GitHub username and paste the token as the password when prompted.

GitHub no longer accepts account passwords for HTTPS git pushes.
