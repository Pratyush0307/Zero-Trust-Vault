# Tamper-Evident Audit Logging Architecture

## 1. Overview
The audit subsystem provides a **tamper-evident** (not physically immutable) chronological log of security-relevant actions across authentication, file upload, internal sharing, external sharing, file downloads, and administration.

```mermaid
flowchart TD
    Action["Application Action"] --> Facade["app/audit/service.py"]
    Facade --> Sanitize["Sanitize Metadata & Redact Secrets"]
    Sanitize --> Lock["Serialized Transaction + Row Lock (with_for_update)"]
    Lock --> Seq["Allocate sequence_number + Fetch previous_hash"]
    Seq --> Canon["Canonical JSON (v1, UTC ISO-8601, sorted keys)"]
    Canon --> Hash["SHA-256(previous_hash || \\n || canonical_json)"]
    Hash --> DB["Insert AuditLog (Append-Only)"]
    DB --> CP{"sequence % interval == 0?"}
    CP -->|Yes| HMAC["Sign AuditCheckpoint (HMAC-SHA-256)"]
```

## 2. Canonical Serialization & Hash Formula
- **Genesis Hash:** `0` repeated 64 times (`"0" * 64`).
- **Chain Version:** `"1"`.
- **Canonical Event JSON:** `json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` over `{chain_version, sequence_number, action, user_id, resource_type, resource_id, ip_address, user_agent, event_details, created_at_utc}`.
- **Event Hash:** `SHA256(f"{previous_hash}\n{canonical_json}".encode("utf-8"))`.

## 3. Tamper Detection (`verify_audit_chain`)
The read-only verifier inspects all records ordered by `id.asc()` and detects:
- Missing or duplicate `sequence_number`
- Sequence gaps or reordering (`SEQUENCE_CONTINUITY_ERROR`)
- Genesis hash mismatch (`GENESIS_HASH_MISMATCH`)
- Broken `previous_hash` linkage (`PREVIOUS_HASH_MISMATCH`)
- Modified `event_details` or `current_hash` (`EVENT_HASH_MISMATCH`)
- Invalid or mismatched `AuditCheckpoint` HMAC signatures (`CHECKPOINT_SIGNATURE_INVALID`, `CHECKPOINT_HASH_MISMATCH`)

## 4. Independent Integrity Checkpoints
- Signed with `AUDIT_CHECKPOINT_KEY_BASE64` (separate 32-byte HMAC-SHA-256 key; never reuses `SECRET_KEY` or `KEK_BASE64`).
- Clearly distinguishes `ANCHORED_VALID` from `UNANCHORED_VALID`.

## 5. Security Limitations (Must Be Understood)
1. **Not Blockchain / Not Tamper-Proof:** A hash chain alone cannot stop a privileged MySQL root attacker from rewriting the entire chain from genesis.
2. **Same-DB Checkpoint Limitation:** An HMAC checkpoint stored in the same compromised MySQL database does not protect against an attacker who controls both the database and the application host holding `AUDIT_CHECKPOINT_KEY_BASE64`.
3. **Production Hardening:** Full protection against host+DB compromise requires external WORM/append-only anchoring or an external HSM/KMS signing service.
