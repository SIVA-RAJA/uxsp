# UXSP — Universal Exchange Security Protocol

[![PyPI version](https://img.shields.io/pypi/v/uxsp.svg?color=blue)](https://pypi.org/project/uxsp/)
[![Python Version](https://img.shields.io/badge/python-3.11%2B-blue)](https://pypi.org/project/uxsp/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
[![NIST FIPS 203 & 204](https://img.shields.io/badge/NIST-ML--KEM--768%20%7C%20ML--DSA--65-blueviolet)](https://csrc.nist.gov/)

**UXSP (Universal Exchange Security Protocol)** is a hybrid post-quantum application-layer security framework for Python. It combines **X25519** + **ML-KEM-768** key exchange, **Ed25519** + **ML-DSA-65** dual signatures, **AES-256-GCM**, **HKDF-SHA256**, and **Argon2id** into high-level messaging APIs, an async engine, an HTTP client with protocol negotiation, web framework middlewares, streaming, and replay protection.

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

| Installation Command | Included Components |
| :--- | :--- |
| `pip install uxsp` | Core library (`uxsp.secure`, `uxsp.aio`, `uxsp.client`, CLI, memory/file stores) |
| `pip install "uxsp[fastapi]"` | FastAPI / Starlette middleware and `httpx2` client transport |
| `pip install "uxsp[django]"` | Django middleware |
| `pip install "uxsp[flask]"` | Flask middleware |
| `pip install "uxsp[redis]"` | Redis KeyStore, NonceStore, RateLimiter, and host capability cache |
| `pip install "uxsp[postgres]"` | PostgreSQL KeyStore and NonceStore |
| `pip install "uxsp[all]"` | All optional web framework and storage integrations |

---

## Quickstart

### 1. Identities & 1-Line Encryption (`uxsp.secure`)

```python
import uxsp
from uxsp import Identity

alice = Identity.create(name="Alice", role="client")
bob = Identity.create(name="Bob", role="server")

# Save / restore encrypted identity on disk (Argon2id + AES-256-GCM)
alice.save("alice.uxsp", password="StrongPassword123!")
alice = Identity.load("alice.uxsp", password="StrongPassword123!")

# Encrypt & sign for Bob
package = uxsp.SendText(
    text="Meeting at 10 PM.",
    receiver=bob.public_card(),
    sender=alice,
)
raw_json = package.to_json()

# Decrypt & verify as Bob
received = uxsp.ReceiveText(
    package=raw_json,
    sender=alice.public_card(),
    receiver=bob,
)
print(received)  # "Meeting at 10 PM."
```

### 2. Asynchronous API (`uxsp.aio`)

```python
import asyncio
import uxsp.aio as axsp
from uxsp import Identity

async def main():
    alice = await axsp.create_identity(name="Alice", role="client")
    bob = await axsp.create_identity(name="Bob", role="server")

    pkg = await axsp.SendText(text="Quantum-safe async!", receiver=bob.public_card(), sender=alice)
    msg = await axsp.ReceiveText(package=pkg, sender=alice.public_card(), receiver=bob)
    print(msg)

asyncio.run(main())
```

### 3. Protocol-Switching HTTP Client (`uxsp.client`)

```python
from uxsp import Identity
from uxsp.client import UXSPClient

client_ident = Identity.create(name="ApiClient", role="client")

with UXSPClient(identity=client_ident, allow_fallback=True) as client:
    resp = client.post("https://api.example.com/secure-data", json={"account": 42})
    print(resp.is_uxsp, resp.json())
```

Set `force_uxsp=True` or `allow_fallback=False` to reject unencrypted responses.

### 4. Constant-Memory Streaming (`SendStream` / `ReceiveStream`)

```python
import uxsp

uxsp.SendStream(
    stream_or_path="backup.tar.gz",
    receiver=bob.public_card(),
    sender=alice,
    output_destination="backup.tar.gz.uxsp",
)

uxsp.ReceiveStream(
    packages_or_stream="backup.tar.gz.uxsp",
    output_file="restored_backup.tar.gz",
    sender=alice.public_card(),
    receiver=bob,
)
```

### 5. Web Framework Middlewares (`uxsp.contrib`)

#### FastAPI

```python
from fastapi import FastAPI, Request
from uxsp import Identity
from uxsp.contrib.fastapi import UXSPFastAPIMiddleware, protect

app = FastAPI()
server_ident = Identity.create(name="FastAPIServer", role="server")

app.add_middleware(
    UXSPFastAPIMiddleware,
    identity=server_ident,
    fallback=True,
    exclude_paths=["/docs", "/redoc", "/openapi.json"],
)

@app.post("/api/transfer")
@protect()
async def secure_transfer(request: Request):
    return {"status": "success", "processed": request.state.uxsp_payload}
```

#### Django

Place `UXSPDjangoMiddleware` before `CsrfViewMiddleware` in `settings.py`:

```python
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "uxsp.contrib.django.UXSPDjangoMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
]

UXSP_SERVER_IDENTITY = server_ident
UXSP_FALLBACK = True
UXSP_EXCLUDE_PATHS = ["/admin/", "/static/"]
```

#### Flask

```python
from flask import Flask, g, jsonify
from uxsp import Identity
from uxsp.contrib.flask import UXSPFlaskMiddleware, protect_route

app = Flask(__name__)
server_ident = Identity.create(name="FlaskServer", role="server")

UXSPFlaskMiddleware(app, identity=server_ident, fallback=True, exclude_paths=["/static"])

@app.route("/api/secure", methods=["POST"])
@protect_route()
def secure_route():
    return jsonify({"status": "received", "data": g.uxsp_payload})
```

---

## Security & Links

- **Repository & Documentation**: https://github.com/SIVA-RAJA/uxsp
- **Issue Tracker**: https://github.com/SIVA-RAJA/uxsp/issues
- **Security Reports**: sivaraja5401@gmail.com (`[UXSP SECURITY]`)
- **License**: MIT
