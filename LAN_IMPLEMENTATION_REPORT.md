# Zero-Trust Vault — LAN Implementation Report

## 1. Summary

LAN / Wi-Fi demonstration support has been implemented for **Zero-Trust Vault** (`d:\Study\4th year\CAAM\Project`), allowing the Flask application to bind to `0.0.0.0:5000` via a single PowerShell command (`.\scripts\start_lan.ps1`) while preserving all existing security controls and keeping MySQL restricted to `127.0.0.1:3306`.

---

## 2. Files Inspected, Modified, and Created

### Inspected
- `run.py`: Previously hardcoded `host="127.0.0.1", port=5000, debug=app.config.get("DEBUG", False)`.
- `app/config.py`: Confirmed `DB_HOST` defaults to `127.0.0.1`, `WTF_CSRF_ENABLED = True`, `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SAMESITE = "Lax"`, and `SESSION_COOKIE_SECURE` is controlled via `SESSION_COOKIE_SECURE` env var (default `false` in development, `True` in `ProductionConfig`).
- `app/**/*.py`, `app/**/*.js`, `app/**/*.html`, `app/**/*.css`: Searched for hardcoded `127.0.0.1`, `localhost`, and `0.0.0.0` references — zero matches found; all frontend links and `fetch` calls use relative paths.
- Host network adapters (`Get-NetIPAddress`): Identified `Wi-Fi` (`10.179.186.17/24`), `Local Area Connection* 2` (`192.168.137.1/24`), `Ethernet 2` (`192.168.56.1/24`), and `CloudflareWARP` (`172.16.0.2/32`).

### Modified
- [`run.py`](file:///d:/Study/4th%20year/CAAM/Project/run.py):
  - Reads `FLASK_RUN_HOST` (default `127.0.0.1`), `FLASK_RUN_PORT` (default `5000`), and `FLASK_DEBUG`.
  - Forces `debug = False` whenever `host == "0.0.0.0"` so the interactive Werkzeug debugger is never exposed on LAN interfaces.

### Created
- [`scripts/start_lan.ps1`](file:///d:/Study/4th%20year/CAAM/Project/scripts/start_lan.ps1): Activates `.\venv\Scripts\Activate.ps1`, dynamically detects the active non-virtual IPv4 adapter with a default gateway, prints `http://127.0.0.1:5000` and `http://<LanIP>:5000`, and launches `run.py` with `FLASK_RUN_HOST=0.0.0.0`, `FLASK_RUN_PORT=5000`, `FLASK_DEBUG=0`.
- [`scripts/setup_lan_firewall.ps1`](file:///d:/Study/4th%20year/CAAM/Project/scripts/setup_lan_firewall.ps1): Admin-checked script that creates inbound TCP port `5000` rule `"Zero Trust Vault LAN"` scoped to `RemoteAddress LocalSubnet` and `Private,Domain` profiles without creating duplicates.
- [`scripts/remove_lan_firewall.ps1`](file:///d:/Study/4th%20year/CAAM/Project/scripts/remove_lan_firewall.ps1): Admin-checked script that removes only the `"Zero Trust Vault LAN"` firewall rule.
- [`scripts/check_lan.ps1`](file:///d:/Study/4th%20year/CAAM/Project/scripts/check_lan.ps1): Diagnostic script verifying active adapter, IPv4 address, default gateway, port `5000` listener, Flask process, firewall rule status, `/health` endpoints on localhost and LAN IP, and printing a troubleshooting checklist.
- [`LAN_DEPLOYMENT_GUIDE.md`](file:///d:/Study/4th%20year/CAAM/Project/LAN_DEPLOYMENT_GUIDE.md): Complete user guide for Wi-Fi/hotspot setup, firewall configuration, startup/stop, diagnostics, troubleshooting, and HTTP vs. HTTPS security notes.

---

## 3. Verification Results

### Automated Test Suite
Executed after updating `run.py`:
```powershell
.\venv\Scripts\python.exe -m unittest discover -s tests -v
```
- **Result**: `Ran 55 tests in 5.231s` — **OK** (all 55 tests passed, 0 failures, 0 skipped).

### Local LAN Binding & Endpoint Probes
Started `run.py` with `FLASK_RUN_HOST=0.0.0.0`, `FLASK_RUN_PORT=5000`, `FLASK_DEBUG=0` and verified from the host machine:
- `http://127.0.0.1:5000/health` → **HTTP 200** (`{"phase":1,"service":"zero-trust-secure-file-sharing","status":"ok"}`)
- `http://127.0.0.1:5000/` → **HTTP 200** (6,614 bytes)
- `http://10.179.186.17:5000/health` → **HTTP 200** (`{"phase":1,"service":"zero-trust-secure-file-sharing","status":"ok"}`)
- `http://10.179.186.17:5000/` → **HTTP 200** (6,614 bytes)
- `.\scripts\check_lan.ps1`:
  - `[OK] Active Adapter   : Wi-Fi`
  - `[OK] IPv4 Address     : 10.179.186.17`
  - `[OK] Default Gateway  : 10.179.186.126`
  - `[OK] Port 5000 Listen : 0.0.0.0`
  - `[OK] Flask Process    : Running`
  - `[WARN] Firewall Rule  : 'Zero Trust Vault LAN' not found. Run .\scripts\setup_lan_firewall.ps1 as Admin.`
  - `[OK] Localhost Health : HTTP 200`
  - `[OK] LAN IP Health    : HTTP 200 (http://10.179.186.17:5000/health)`

---

## 4. Security Considerations

- **No Debugger on LAN**: `run.py` explicitly forces `debug = False` when `host == "0.0.0.0"`.
- **Database Isolation**: MySQL remains bound to `127.0.0.1:3306`.
- **Preserved Controls**: AES-256-GCM encryption, DEK/KEK wrapping, SHA-256 integrity verification, Argon2id password hashing, Flask-Login, RBAC, CSRF protection (`WTF_CSRF_ENABLED = True`), rate limiting, and tamper-evident HMAC/hash-chain audit logging remain unchanged.
- **Firewall Scope**: `setup_lan_firewall.ps1` only opens TCP port `5000` for `LocalSubnet` on `Private,Domain` profiles.
- **HTTP Limitation**: Plain HTTP is used for local LAN demonstration (`SESSION_COOKIE_SECURE` cannot be set without HTTPS). Use a TLS reverse proxy for production.

---

## 5. Remaining Manual Steps

1. **Add Windows Firewall Rule (Requires Administrator)**:
   Run `.\scripts\setup_lan_firewall.ps1` in an **Administrator PowerShell** window so external devices can pass through Windows Defender Firewall.
2. **Test from an External Device**:
   Phone-to-laptop connectivity was **not** tested from an external device in this session. Start `.\scripts\start_lan.ps1` and open `http://10.179.186.17:5000` (or the printed LAN IP) from a phone/device on the same Wi-Fi or mobile hotspot to confirm end-to-end access.
