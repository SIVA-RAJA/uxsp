# UXSP Wire Format Specification

**Version**: 1.3.2

This document describes the exact wire formats implemented in UXSP across envelopes, packages, payloads, chunks, live media frames, HTTP, and WebSockets.

---

## 1. Sealed Envelope (`UXSP-1` JSON)

Implemented in `uxsp/core/envelope.py` and `uxsp/crypto/hybrid.py`. Default size limit: `Envelope.MAX_BYTES = 65536` (64 KiB). All binary values are lowercase hex strings.

| Field | Type | Description |
| :--- | :--- | :--- |
| `version` | `string` | `"UXSP-1"` |
| `sender_id` | `string` | Sender `entity_id` |
| `recipient_id` | `string` | Recipient `entity_id` |
| `timestamp` | `integer` | Unix epoch seconds |
| `envelope_nonce` | `string` | 32-char lowercase hex (16 random bytes) |
| `ciphertext` | `string` | Hex AES-256-GCM ciphertext with trailing 16-byte auth tag |
| `nonce` | `string` | 24-char lowercase hex (12-byte AES-GCM IV) |
| `ephemeral_pub` | `string` | 64-char lowercase hex (32-byte ephemeral X25519 public key) |
| `kem_ciphertext` | `string` | 2,176-char lowercase hex (1,088-byte ML-KEM-768 ciphertext) |
| `classical_sig` | `string` | 128-char lowercase hex (64-byte Ed25519 signature) |
| `pqc_sig` | `string` | 6,618-char lowercase hex (3,309-byte ML-DSA-65 signature) |

`Envelope.to_bytes()` serializes this JSON object as UTF-8 bytes.

---

## 2. `SecurePackage` (`application/uxsp+json`)

Implemented in `uxsp/secure/_package.py` and `uxsp/secure/_engine.py`.

```json
{
  "uxsp_package_version": "1.0",
  "sender_id": "<entity_id>",
  "receiver_id": "<entity_id>",
  "data_type": "text | json | binary | file | pdf | document | photo | video | audio | voice | html | archive | location | contact | live_session | live_voice_session",
  "is_chunked": false,
  "envelope": { "...": "UXSP-1 Envelope dict" },
  "chunks": [],
  "metadata": {}
}
```

- **Small payloads (`<= 30 KiB`)**: `is_chunked = false`; `envelope` directly seals the packed payload bytes.
- **Large payloads (`> 30 KiB`)**: `is_chunked = true`; `envelope` seals a random 32-byte `session_key`, and `chunks` contains `{"c": "<hex ciphertext>", "n": "<hex 12B nonce>"}` entries for each `UXSP-CHUNK-1` fragment (16 KiB chunk size), encrypted under `session_key` with AEAD associated data `f"{envelope.envelope_nonce}:{seq}".encode("utf-8")`.

---

## 3. Internal Payload Framing (`UXSP-PAYLOAD-1`)

Implemented in `uxsp/core/payload.py`:

```text
+------------------+--------------------+-------------------------+----------------+
| "UXSP-PAYLOAD-1" | header_len (4B BE) | JSON Header (UTF-8)     | Raw Body Bytes |
+------------------+--------------------+-------------------------+----------------+
```

JSON header fields: `kind` (`"text" | "binary" | "file"`), `filename` (`string | null`), `content_type` (`string`), `encoding` (`string | null`), `body_len` (`int`).

---

## 4. Internal Chunk Framing (`UXSP-CHUNK-1`)

Implemented in `uxsp/core/chunking.py`:

```text
+----------------+--------------------+-------------------------+-----------------+
| "UXSP-CHUNK-1" | header_len (4B BE) | JSON Header (UTF-8)     | Raw Chunk Bytes |
+----------------+--------------------+-------------------------+-----------------+
```

JSON header fields: `transfer_id`, `chunk_index`, `total_chunks`, `file_hash_sha256`, `chunk_hash_sha256`, `kind`, `filename`, `content_type`, `body_len`.

---

## 5. `LiveSession` Binary Frame (`uxsp.core.live`)

Used by `LiveSession.encrypt_frame()` / `decrypt_frame()` for low-latency media:

```text
+--------------------+----------+-----------------+--------------+----------------------+
| meta_len (2B BE)   | metadata | epoch (2B BE)   | nonce (12B)  | ciphertext + 16B tag |
+--------------------+----------+-----------------+--------------+----------------------+
```

- AEAD associated data: `session_id_bytes (16B) || epoch (2B BE) || metadata`.
- Automatic HKDF key ratcheting every `65,536` frames (`info=b"UXSP-live-ratchet"`).

---

## 6. HTTP Headers (`uxsp.transport.http`, `uxsp.client`, `uxsp.contrib`)

- **Envelope transport (`UXSPHTTPRequest` / `UXSPHTTPResponse`)**:
  - `Content-Type: application/uxsp+json`
  - `X-UXSP-Version: 1`
  - `X-UXSP-Sender`, `X-UXSP-Recipient`, `X-UXSP-Timestamp`, `X-UXSP-Nonce`
- **Protocol negotiation**:
  - Request header: `Sec-UXSP-Support` (default `"v1.2, ml-kem-768"`)
  - Response header: `Sec-UXSP-Selected` (default `"v1.2"`)
- **Middleware / Smart Client (`SecurePackage`)**:
  - `Content-Type: application/uxsp+json`
  - `X-UXSP-Package: 1`, `X-UXSP-Version: 1`, `X-UXSP-Sender`, `X-UXSP-Recipient`

---

## 7. WebSocket Frame (`uxsp.transport.websocket`)

JSON object capped at `MAX_FRAME_BYTES = 1 MiB`:

```json
{
  "uxsp_frame": "UXSP-HELLO | UXSP-ACK | UXSP-COMPLETE | UXSP-DATA | UXSP-ERROR | UXSP-CLOSE | UXSP-PING | UXSP-PONG | UXSP-RESUME | UXSP-RESUME-ACK",
  "timestamp": 1757478912,
  "payload": {}
}
```
