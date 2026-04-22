# Secure File Sharing System

A production-style Flask web application for encrypted file upload, authenticated download, and one-time expiring share links. Files are never stored in plaintext: each upload is encrypted with a fresh AES-256 key, and that key is protected with the owner's RSA public key.

## Features

- User signup and login with bcrypt password hashing
- JWT authentication stored in an HTTP-only cookie
- Per-user RSA key pair generation
- Hybrid file encryption with AES-256-GCM and RSA-OAEP
- SHA-256 integrity verification before every download
- Owner-only file downloads
- One-time expiring secure share links
- Directory traversal protection and safe server-side filenames
- File type and upload size validation
- SQLite persistence
- Access logging for login, upload, share, denied access, and downloads
- Bootstrap frontend
- VS Code task for one-click local execution

## Tech Stack

- Python 3.13
- Flask
- SQLite
- bcrypt
- PyJWT
- cryptography
- Bootstrap 5

## Project Structure

```text
.
├── app.py
├── auth.py
├── crypto_utils.py
├── models.py
├── requirements.txt
├── README.md
├── .env.example
├── .gitignore
├── .vscode/
│   └── tasks.json
├── templates/
│   ├── base.html
│   ├── dashboard.html
│   ├── link_error.html
│   ├── login.html
│   └── signup.html
└── uploads/
```

The `uploads/` directory is created at runtime and is ignored by git.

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

The VS Code task runs:

```powershell
python app.py
```

through the local `venv\Scripts\python.exe` interpreter.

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
- `SHARE_LINK_EXPIRY_MINUTES`

For production, set secure cookie behavior behind HTTPS, store private keys with a stronger key-management strategy, serve through a WSGI server, and keep the database and encrypted upload directory on protected storage.

## Database Tables

- `users(id, username, password_hash, rsa_public_key, rsa_private_key, created_at)`
- `files(id, filename, storage_name, owner_id, encrypted_key, hash, content_type, size, upload_time)`
- `shared_links(id, file_id, token, expiry_time, used, created_at)`
- `access_logs(id, user_id, file_id, action, ip_address, user_agent, created_at)`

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
