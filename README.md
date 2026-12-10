# UXSP — Universal Exchange Security Protocol

[![Version: 1.3.2](https://img.shields.io/badge/Version-1.3.2-orange)](https://github.com/SIVA-RAJA/uxsp)
[![Python: 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue)](https://pypi.org/project/uxsp/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green)](https://opensource.org/licenses/MIT)
[![NIST FIPS 203 & 204](https://img.shields.io/badge/NIST-ML--KEM--768%20%7C%20ML--DSA--65-blueviolet)](https://csrc.nist.gov/)

**UXSP (Universal Exchange Security Protocol)** is a hybrid post-quantum application-layer security framework for Python. It combines classical cryptography (**X25519** + **Ed25519**) with NIST post-quantum algorithms (**ML-KEM-768** + **ML-DSA-65**), **AES-256-GCM**, and **HKDF-SHA256**, providing high-level messaging APIs, an async engine, an HTTP client with protocol negotiation, web framework middlewares, streaming, and replay protection.

---

## Key Capabilities

- **Hybrid Post-Quantum Cryptography (`uxsp.crypto`, `uxsp.core`)**: Dual key exchange (X25519 + ML-KEM-768) and dual signatures (Ed25519 + ML-DSA-65) with `AES-256-GCM`, `HKDF-SHA256`, and `Argon2id` identity encryption.
- **High-Level Sync & Async APIs (`uxsp.secure`, `uxsp.aio`)**: `Send` / `Receive` and typed dispatchers for `Text`, `JSON`, `Binary`, `File`, `PDF`, `Document`, `Photo`, `Video`, `Audio`, `Voice`, `HTML`, `Archive`, `Location`, and `Contact`.
- **Protocol-Switching HTTP Client (`uxsp.client`, `uxsp.aio.client`)**: `UXSPClient` and `AsyncUXSPClient` negotiate UXSP support via `Sec-UXSP-Support` / `Sec-UXSP-Selected` headers, encrypt/decrypt automatically when supported, and optionally fall back to standard HTTP.
- **Web Framework Middlewares (`uxsp.contrib`)**: Middleware and route decorators for **FastAPI**, **Django**, and **Flask**.
- **Constant-Memory Streaming & Live Media (`SendStream` / `ReceiveStream`, `LiveSession` / `LiveVoiceSession`)**: Chunked file/stream encryption and low-latency symmetric frame encryption with key ratcheting.
- **Replay Protection & Storage (`uxsp.storage`)**: Timestamp freshness checks, `NonceStore` and `KeyStore` backends (Memory, File, Redis, PostgreSQL), plus `TrustAnchor` / `SignedCard` PKI and rate limiting.
- **CLI (`uxsp`)**: Key management, trust anchor issuance, payload sealing/opening, streaming, and `uxsp curl` / `uxsp fetch`.

---

## Installation

### System Prerequisite (`liboqs`)

UXSP requires the **liboqs** C library for `liboqs-python` (`ML-KEM-768` and `ML-DSA-65`):

- **Ubuntu / Debian**: `sudo apt update && sudo apt install -y build-essential cmake ninja-build libssl-dev git`
- **Fedora / RHEL**: `sudo dnf groupinstall -y "Development Tools" && sudo dnf install -y cmake ninja-build openssl-devel git`
- **macOS**: `brew install cmake ninja openssl@3`

### Python Package

```bash
pip install uxsp
```

Install only the optional integrations you need:

| Installation Command | Included Components |
| :--- | :--- |
| `pip install uxsp` | Core library (`uxsp.secure`, `uxsp.aio`, `uxsp.client`, CLI, memory/file stores) |
| `pip install "uxsp[fastapi]"` | FastAPI / Starlette middleware and `httpx2` client transport |
| `pip install "uxsp[django]"` | Django middleware |
| `pip install "uxsp[flask]"` | Flask middleware |
| `pip install "uxsp[redis]"` | Redis KeyStore, NonceStore, RateLimiter, and host capability cache |
| `pip install "uxsp[postgres]"` | PostgreSQL KeyStore and NonceStore |
| `pip install "uxsp[all]"` | All optional web framework and storage integrations |

Combine extras with standard pip syntax when needed (for example: `pip install "uxsp[fastapi,redis]"`).

---

## Quickstart

```python
import uxsp
from uxsp import Identity

alice = Identity.create(name="Alice", role="client")
bob = Identity.create(name="Bob", role="server")

# Encrypt & sign for Bob
package = uxsp.SendText(
    text="Hello Bob",
    receiver=bob.public_card(),
    sender=alice,
)

# Serialize for transport
wire_json = package.to_json()

# Verify & decrypt as Bob
plaintext = uxsp.ReceiveText(
    package=wire_json,
    sender=alice.public_card(),
    receiver=bob,
)
print(plaintext)  # "Hello Bob"
```

---

## Documentation

### Tutorials (`tutorial/`)
- **[Python API Guide](tutorial/python_api.md)**: Identities, `uxsp.secure`, `uxsp.aio`, streaming, `LiveSession`, and low-level `Envelope` / `Handshake` / `Session`.
- **[HTTP Client, Frameworks & Browser SDK](tutorial/http_and_frameworks.md)**: `UXSPClient` / `AsyncUXSPClient`, FastAPI, Django, Flask, and `@siva_raja/uxsp`.
- **[Storage Backends & CLI](tutorial/storage_and_cli.md)**: `KeyStore`, `NonceStore`, and `uxsp` CLI commands.

### Protocol Standards (`docs/`)
- **[Protocol Specification](docs/protocol_specification.md)**: Cryptographic primitives, canonical signing (`bind_fields`), freshness/replay rules, handshake, and session lifecycle.
- **[Wire Format Specification](docs/wire_format.md)**: Envelope JSON, `SecurePackage`, `UXSP-PAYLOAD-1`, `UXSP-CHUNK-1`, `LiveSession` frame, HTTP headers, and WebSocket `UXSPFrame` formats.

---

## Security & License

Please report security vulnerabilities privately to **sivaraja5401@gmail.com** with subject `[UXSP SECURITY]`. See [SECURITY.md](SECURITY.md) for the disclosure policy and SAST/DAST instructions.

Licensed under the [MIT License](LICENSE).
