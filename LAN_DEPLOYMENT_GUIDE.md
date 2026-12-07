# Zero-Trust Vault — LAN / Wi-Fi Deployment Guide

This guide explains how to run **Zero-Trust Vault** in LAN demonstration mode so other devices (phones, tablets, or laptops) connected to the same Wi-Fi network or mobile hotspot can access the application over your local network.

---

## 1. Architecture Overview

```text
+-----------------------------------+          Wi-Fi / Hotspot          +-----------------------------------+
|  Client Device (Phone / Laptop)   |  <-----  HTTP :5000 (LAN)  -----> |  Host Laptop (10.179.186.17)      |
|  Browser: http://<LAN_IP>:5000    |                                   |  - Flask App (0.0.0.0:5000)       |
+-----------------------------------+                                   |    * debug=False (forced on LAN)  |
                                                                        |    * AES-256-GCM / DEK-KEK / HMAC |
                                                                        |  - MySQL 8 (127.0.0.1:3306 ONLY)  |
                                                                        +-----------------------------------+
```

- **Flask Server (`0.0.0.0:5000`)**: Listens on all network interfaces so LAN clients can connect, while keeping the Werkzeug interactive debugger disabled (`debug=False`).
- **MySQL (`127.0.0.1:3306`)**: Remains bound strictly to localhost and is never exposed to the LAN.
- **Relative URLs**: All templates and JavaScript (`fetch`) calls use relative paths, so links, forms, and API requests work seamlessly from `http://127.0.0.1:5000` or `http://<LAN_IP>:5000`.

---

## 2. Prerequisites & Network Setup

### Option A: Shared Wi-Fi Network
1. Connect your host laptop and your client device (e.g., smartphone) to the **same Wi-Fi network**.
2. On Windows, ensure the Wi-Fi network profile is set to **Private** (Settings → Network & internet → Wi-Fi → Network profile type → **Private**), or use the firewall script below (which permits `Private` and `Domain` profiles).
3. Ensure **AP / Client Isolation** is disabled on the router (many public/campus/guest Wi-Fi networks block device-to-device traffic).

### Option B: Mobile Hotspot (Recommended if Router Isolates Clients)
1. Enable **Mobile Hotspot** on your phone (or Windows Mobile Hotspot on your laptop).
2. Connect the other device to that hotspot.
3. Run `.\scripts\start_lan.ps1` — it dynamically detects the active non-virtual IPv4 adapter with a default gateway and prints the exact LAN URL to open.

---

## 3. One-Time Firewall Setup (Administrator PowerShell)

Windows Defender Firewall blocks inbound connections to port `5000` from other devices by default. Run the setup script once in an **Administrator PowerShell** window:

```powershell
cd "d:\Study\4th year\CAAM\Project"
.\scripts\setup_lan_firewall.ps1
```

What this does:
- Creates an inbound rule named **`Zero Trust Vault LAN`** for **TCP port `5000`**.
- Scopes access strictly to **`LocalSubnet`** (`RemoteAddress LocalSubnet`) on **`Private,Domain`** profiles.
- Does not disable Windows Firewall globally and avoids duplicate rules if re-run.

To remove the firewall rule later (also in Administrator PowerShell):

```powershell
.\scripts\remove_lan_firewall.ps1
```

---

## 4. Starting and Stopping the LAN Server

### Start the Server
From a normal PowerShell terminal in the project directory:

```powershell
cd "d:\Study\4th year\CAAM\Project"
.\scripts\start_lan.ps1
```

The script will:
1. Activate `.\venv\Scripts\Activate.ps1`.
2. Detect your active LAN IPv4 address (e.g., `10.179.186.17`).
3. Print both URLs:
   - Localhost: `http://127.0.0.1:5000`
   - LAN: `http://10.179.186.17:5000`
4. Start `run.py` with `FLASK_RUN_HOST=0.0.0.0`, `FLASK_RUN_PORT=5000`, and `FLASK_DEBUG=0`.

### Stop the Server
Press `Ctrl + C` in the PowerShell window running `start_lan.ps1`.

### Run Localhost-Only Mode (Default)
Running `.\venv\Scripts\python.exe run.py` directly without LAN environment variables still binds to `127.0.0.1:5000` by default.

---

## 5. Diagnostics (`check_lan.ps1`)

While the server is running in another terminal, run:

```powershell
.\scripts\check_lan.ps1
```

This checks:
- Active non-virtual network adapter, IPv4 address, and default gateway.
- Whether port `5000` is listening on `0.0.0.0`.
- Whether the Flask process is running.
- Whether the `Zero Trust Vault LAN` firewall rule exists.
- HTTP `200` responses from `http://127.0.0.1:5000/health` and `http://<LAN_IP>:5000/health`.

---

## 6. Troubleshooting

| Symptom | Likely Cause | Fix |
| :--- | :--- | :--- |
| Phone times out connecting to `http://<LAN_IP>:5000` | Windows Firewall rule not added, or network is `Public` | Run `.\scripts\setup_lan_firewall.ps1` as Administrator and set Wi-Fi profile to `Private`. |
| Phone times out even with firewall rule | Router has **AP / Client Isolation** enabled (common on college/public Wi-Fi) | Switch to a **Mobile Hotspot** and connect both devices to it. |
| Wrong IP displayed or multiple adapters | VPN (e.g., Cloudflare WARP) or virtual adapter interfering | `start_lan.ps1` filters out `Loopback`, `CloudflareWARP`, `VirtualBox`, and `VMware`, but disconnecting VPNs is recommended during LAN demos. |
| `http://127.0.0.1:5000/health` fails | Server not started or MySQL service stopped | Start `.\scripts\start_lan.ps1` and ensure MySQL (`MySQL2610`) is running. |

---

## 7. Security Limitations (HTTP vs. HTTPS)

> [!WARNING]
> **Local Demonstration Mode Only**: LAN mode serves traffic over **plain HTTP** (`http://<LAN_IP>:5000`).

- **Session Cookies**: Over plain HTTP, `SESSION_COOKIE_SECURE` must remain `false` (its default in development) because browsers will not send `Secure` cookies over non-HTTPS connections (except `localhost`). `SESSION_COOKIE_HTTPONLY = True` and `SESSION_COOKIE_SAMESITE = "Lax"` remain active.
- **No Transport Encryption**: While files at rest are encrypted with AES-256-GCM + DEK/KEK envelope encryption and audit logs are HMAC/hash-chain protected, HTTP traffic on the Wi-Fi segment is unencrypted in transit.
- **Production Deployment**: For any real or untrusted network deployment, place Zero-Trust Vault behind a TLS-terminating reverse proxy (e.g., Nginx or Caddy with HTTPS) and set `FLASK_ENV=production` / `SESSION_COOKIE_SECURE=true`.
