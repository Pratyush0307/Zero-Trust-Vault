# Zero-Trust Secure File Sharing and Encryption System

A final-year cybersecurity project implementing a web-based platform for secure file storage, **AES-256-GCM** server-side envelope encryption, **SHA-256** integrity verification, **Zero-Trust** per-request authorization, internal & external sharing with immediate revocation, and **tamper-evident hash-chained audit logging**.

## Technology Stack

- **Frontend:** HTML5, CSS3, JavaScript, Bootstrap 5
- **Backend:** Python 3.11+, Flask, Flask-SQLAlchemy, Flask-Login, Flask-WTF, Flask-Limiter, Flask-Migrate
- **Database:** MySQL (PyMySQL driver)
- **Security:** `cryptography` (AES-256-GCM, SHA-256), `argon2-cffi` (Argon2id)

## Prerequisites

- Python 3.11+
- MySQL Server (running on `127.0.0.1:3306`)
- MySQL Workbench (optional GUI) or MySQL CLI
- PowerShell (Windows 11)

## Environment Setup (Windows PowerShell)

1. **Create and activate the virtual environment:**

   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```

2. **Install dependencies:**

   ```powershell
   pip install -r requirements.txt
   ```

3. **Create the MySQL database and dedicated user:**

   Open MySQL Workbench (or MySQL CLI) as an administrator and run:

   ```sql
   CREATE DATABASE secure_file_sharing
   CHARACTER SET utf8mb4
   COLLATE utf8mb4_unicode_ci;

   CREATE USER 'sfs_app_user'@'localhost' IDENTIFIED BY 'YourStrongPasswordHere';
   GRANT ALL PRIVILEGES ON secure_file_sharing.* TO 'sfs_app_user'@'localhost';
   FLUSH PRIVILEGES;
   ```

4. **Configure environment variables:**

   Copy `.env.example` to `.env` and fill in your `SECRET_KEY` and MySQL credentials:

   ```powershell
   Copy-Item .env.example .env
   ```

   Generate a Flask `SECRET_KEY`:

   ```powershell
   python -c "import secrets; print(secrets.token_hex(32))"
   ```

   *(Note: `APP_KEK_B64` will be configured and used starting in Phase 4.)*

## Running the Application

```powershell
.\venv\Scripts\Activate.ps1
python run.py
```

- Landing page: `http://127.0.0.1:5000/`
- Health check: `http://127.0.0.1:5000/health`
- Register / Sign In: `http://127.0.0.1:5000/register` and `http://127.0.0.1:5000/login`

## Running Tests

```powershell
.\venv\Scripts\python.exe -m unittest discover -s tests -v
```

## Documentation
- [Database Design](docs/DATABASE_DESIGN.md)
- [Authentication & RBAC](docs/AUTHENTICATION_AND_RBAC.md)
- [Cryptographic Architecture](docs/CRYPTOGRAPHIC_ARCHITECTURE.md)
- [Secure File Storage](docs/SECURE_FILE_STORAGE.md)
- [Internal File Sharing](docs/INTERNAL_FILE_SHARING.md)
- [External Secure Sharing](docs/EXTERNAL_SECURE_SHARING.md)
- [Secure Download & Integrity](docs/SECURE_DOWNLOAD_AND_INTEGRITY.md)
- [Tamper-Evident Audit Logging](docs/TAMPER_EVIDENT_AUDIT_LOGGING.md)
- [Security Monitoring](docs/SECURITY_MONITORING.md)
- [Frontend & Dashboard](docs/FRONTEND_AND_DASHBOARD.md)
