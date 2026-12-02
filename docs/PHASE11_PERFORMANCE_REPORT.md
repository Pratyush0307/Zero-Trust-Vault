# Phase 11 — Performance & Reliability Report

## 1. Test Environment
- **Host:** Windows 11 (x86_64), Python `3.11.8`
- **Conditions:** Local single-process execution using `os.urandom` payloads and SQLite in-memory DB (`TestingConfig`).

## 2. Measured Cryptographic Timings (`SHA-256 + AES-256-GCM + DEK Wrap` / `Unwrap + Decrypt + SHA-256`)

| Payload Size | Encrypt + Wrap Time (ms) | Unwrap + Decrypt + Verify Time (ms) |
| :--- | :---: | :---: |
| **10 KB (`10,240 B`)** | `1.32 ms` | `0.05 ms` |
| **256 KB (`262,144 B`)** | `0.26 ms` | `0.23 ms` |
| **1 MB (`1,048,576 B`)** | `0.86 ms` | `0.82 ms` |
| **5 MB (`5,242,880 B`)** | `4.63 ms` | `4.28 ms` |

## 3. Audit Hash-Chain Timings (100 Sequential Events)
- **Append 100 events:** `82.17 ms` (~`0.82 ms` per event)
- **Verify 100-event chain:** `3.37 ms` (`valid=True`)

## 4. Limitations
- Whole-buffer `AESGCM` bounds uploads/downloads to `MAX_CONTENT_LENGTH` (25 MB) in memory.
- MySQL InnoDB network/disk latency in production will be higher than SQLite in-memory timings above.
