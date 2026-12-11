# UXSP Protocol Specification

**Version**: 1.4.0 (`UXSP-1`)

This document specifies the cryptographic primitives, canonical encoding, identity model, replay protection, handshake, and session lifecycle implemented by UXSP.

---

## 1. Cryptographic Primitives

UXSP uses a hybrid classical + post-quantum construction. Both classical and post-quantum layers must verify independently.

| Role | Algorithm | Details |
| :--- | :--- | :--- |
| Classical Key Exchange | **X25519** (RFC 7748) | 32-byte public/private keys, 32-byte shared secret |
| Post-Quantum KEM | **ML-KEM-768** (NIST FIPS 203) | 1,184-byte public key, 2,400-byte private key, 1,088-byte ciphertext, 32-byte shared secret (falls back to `Kyber768` only if `ML-KEM-768` is absent in `liboqs`) |
| Classical Signature | **Ed25519** (RFC 8032) | 32-byte public key, 64-byte signature |
| Post-Quantum Signature | **ML-DSA-65** (NIST FIPS 204) | 1,952-byte public key, 4,032-byte private key, 3,309-byte signature (falls back to `Dilithium3` only if `ML-DSA-65` is absent in `liboqs`) |
| Symmetric AEAD | **AES-256-GCM** | 32-byte key, 12-byte random nonce, 16-byte authentication tag |
| Key Derivation | **HKDF-SHA256** (RFC 5869) | Combines classical and PQC shared secrets |
| Password KDF / Hash | **Argon2id** (RFC 9106) | `time_cost=3`, `memory_cost=65536` KiB (64 MiB), `parallelism=4`, `hash_len=32`, `salt_len=16` |

### Hybrid Key Exchange Derivation (`uxsp.crypto.hybrid`)

1. Sender generates an ephemeral X25519 keypair and computes `SS_ecdh = X25519(sk_eph, pk_recipient_exch)`.
2. Sender encapsulates against the recipient's ML-KEM-768 public key: `(SS_kem, kem_ct) = ML-KEM-Encaps(pk_recipient_kem)`.
3. Shared key is derived via HKDF-SHA256:
   - `ikm = SS_ecdh || SS_kem`
   - `salt = eph_pub` (32-byte ephemeral X25519 public key)
   - `info = b"UXSP-hybrid-key-exchange-v1"`
   - `length = 32`
4. Intermediate secret buffers (`SS_ecdh`, `SS_kem`, `ikm`) are zeroized after derivation.

---

## 2. Canonical Serialization (`bind_fields`)

To prevent length-extension and field-boundary ambiguity, all signable buffers are constructed with 4-byte big-endian unsigned integer (`uint32`) length prefixes:

```text
bind_fields(F_1, ..., F_n) = uint32_be(len(F_1)) || F_1 || ... || uint32_be(len(F_n)) || F_n
```

Each field is raw `bytes` (strings encoded as UTF-8) with maximum length `0xFFFFFFFF`.

For sealed envelopes (`UXSP-1`), the signed buffer is:

```text
bind_fields(
    b"UXSP-1",
    ciphertext,
    nonce,
    sender_id.encode("utf-8"),
    recipient_id.encode("utf-8"),
    str(timestamp).encode("utf-8"),
    envelope_nonce.encode("utf-8"),
    ephemeral_pub,
    kem_ciphertext,
)
```

---

## 3. Identity & PKI (`uxsp.core.identity`, `uxsp.core.signing`)

- **`Identity`**: Holds private + public keys for X25519, ML-KEM-768, Ed25519, and ML-DSA-65, plus `entity_id` (UUID), `name`, normalized `role`, `created_at`, and `key_version`. Encrypted on disk (`Identity.save`) or in memory (`Identity.to_encrypted_json`) using Argon2id + AES-256-GCM with public metadata bound as AEAD associated data (`public-metadata-v1`).
- **`PublicCard` (`UXSP-PUBCARD-1`)**: Shareable public projection containing the four hex-encoded public keys, metadata, optional `valid_until` expiration, and `is_revoked` / `revocation_reason` / `revoked_at`.
- **`TrustAnchor` & `SignedCard`**: Root CA identity that signs `PublicCard` records with validity bounds (`not_before`, `not_after`) and a `CertificateRevocationList` (`CRL`). `TrustStore.verify()` checks anchor trust, validity period, CRL status, and dual signatures.

---

## 4. Freshness & Replay Protection (`uxsp.core.replay`, `uxsp.core.nonce`)

Every envelope includes:
- `timestamp`: Integer Unix epoch seconds.
- `envelope_nonce`: 16 cryptographically random bytes (`os.urandom(16)`), 32-char lowercase hex.

Validation rules (`ReplayGuard`):
1. **Freshness Window**: `age = now - timestamp` must satisfy `-clock_skew <= age <= window_seconds` (defaults: `window_seconds = 300`, `clock_skew = 30`).
2. **Nonce Uniqueness**: `envelope_nonce` is checked and atomically recorded in a `NonceStore` (`mark_used`) with `ttl_seconds = window_seconds + clock_skew` (330s default). Duplicate nonces raise `DuplicateNonceError`.
3. **Mandatory Guard**: `Identity.open_from()` requires a `replay_guard` and raises `RuntimeError` if `None`.
4. **Fail-Closed Memory Store**: `MemoryNonceStore` enforces `MAX_NONCE_STORE_SIZE = 100_000`; when full after pruning expired entries, it raises `UXSPStoreError` rather than evicting live nonces.

---

## 5. Mutual Handshake (`uxsp.core.handshake`)

`Handshake` establishes a forward-secret session in three steps (`SUPPORTED_VERSIONS = ["1"]`, handshake message max age = 30s):

1. **`Handshake.initiate(initiator, responder_card)` -> `UXSP-HELLO`**:
   - Generates `session_id` (UUID), performs `hybrid_sender_exchange(responder_card.public_keys)` -> `SS_A`, signs `bind_fields(b"UXSP-HELLO", ",".join(versions), session_id, initiator_id, responder_id, eph_pub, kem_ct, str(ts))` with Ed25519 + ML-DSA-65.
2. **`Handshake.respond(responder, hello, initiator_card, nonce_store)` -> `UXSP-ACK`**:
   - Checks `hello:<session_id>` in `nonce_store` (TTL 90s), verifies freshness and dual signatures, recovers `SS_A`.
   - Performs `hybrid_sender_exchange(initiator_card.public_keys)` -> `SS_B`.
   - Computes MITM proof: `HMAC-SHA256(SS_A, session_id + ":responder-proof")`.
   - Signs `bind_fields(b"UXSP-ACK", negotiated_version, session_id, responder_id, initiator_id, proof, eph_pub, kem_ct, str(ts))` and derives session keys.
3. **`Handshake.complete(ack, responder_card, nonce_store)` -> `Session`**:
   - Checks `ack:<session_id>` in `nonce_store` (TTL 90s), verifies freshness, dual signatures, and HMAC proof against `SS_A`.
   - Decapsulates responder ciphertext to recover `SS_B`.

### Session Key Derivation

```text
K_master = HKDF-SHA256(
    ikm  = SS_A || SS_B,
    info = "UXSP-final-session-key:" || session_id || ":" || initiator_id || ":" || responder_id,
    len  = 32
)

K_init_to_resp = HKDF-SHA256(K_master, info = "UXSP-session-key-v1:enc:init_to_resp", len = 32)
K_resp_to_init = HKDF-SHA256(K_master, info = "UXSP-session-key-v1:enc:resp_to_init", len = 32)
```

---

## 6. Session Lifecycle & Sequencing (`uxsp.core.session`)

- **States**: `PENDING` -> `ACTIVE` -> `EXPIRED` | `REVOKED`.
- **Defaults (`SessionConfig`)**: `max_lifetime_seconds = 3600` (1 hour), `max_messages = 10000`, `enforce_ordering = True` (strict monotonic `seq`, or 128-message sliding replay window when `False`).
- **AEAD Binding**: Every encrypted session message binds `f"{session_id}:{seq}".encode("utf-8")` as AES-256-GCM associated data.
- **Zeroization**: `session.revoke()` marks the session `REVOKED` and overwrites directional keys with zeroes.
