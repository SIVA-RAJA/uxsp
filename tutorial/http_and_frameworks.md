# HTTP Client, Web Frameworks & Browser SDK

This guide covers `UXSPClient` / `AsyncUXSPClient`, FastAPI/Django/Flask middlewares, and the `@siva_raja/uxsp` JavaScript/TypeScript SDK.

---

## 1. Protocol-Switching HTTP Client (`uxsp.client`)

`UXSPClient` (sync) and `AsyncUXSPClient` (async) probe servers with `Sec-UXSP-Support` headers, encrypt payloads when the server responds with `Sec-UXSP-Selected`, and optionally fall back to plain HTTP for standard REST servers. `httpx2` is used when installed, falling back to `urllib.request`.

```python
from uxsp import Identity
from uxsp.client import InMemoryHostCapabilityCache, UXSPClient

alice = Identity.create(name="ApiClient", role="client")
cache = InMemoryHostCapabilityCache(default_ttl=3600)

with UXSPClient(identity=alice, cache=cache, allow_fallback=True) as client:
    # Register known server card (by host:port or entity_id)
    client.register_peer("api.internal:443", server_card)

    # Uses UXSP when host is known/negotiated, otherwise falls back to standard HTTP
    resp = client.post("https://api.internal/v1/orders", json={"amount": 100})
    print(resp.status_code, resp.is_uxsp, resp.json())
```

### Enforcement Modes

- **Opportunistic (`allow_fallback=True`, default)**: Encrypts for UXSP-capable servers; falls back to plain HTTP for non-UXSP hosts.
- **Strict Zero-Trust (`force_uxsp=True` or `allow_fallback=False`)**: Raises `ProtocolFallbackError` if a host does not support UXSP, or `UXSPPeerResolutionError` if no `PublicCard` is available.

### Async Client & Capability Caching

```python
from uxsp.aio.client import AsyncUXSPClient
from uxsp.client import RedisHostCapabilityCache

# Optional Redis cache shared across workers
# cache = RedisHostCapabilityCache(redis_client, default_ttl=3600)

async with AsyncUXSPClient(identity=alice, allow_fallback=True) as client:
    resp = await client.post("https://api.internal/v1/orders", json={"amount": 100})
```

---

## 2. Web Framework Middlewares (`uxsp.contrib`)

All three middlewares share the same model:
- Resolve the client's `PublicCard` from `keystore` (or `uxsp.configure(...)` global peer registry) using `package.sender_id`.
- Decrypt incoming `SecurePackage` requests, populate the framework's request/context state, and encrypt responses when the request was UXSP-encrypted (or decorated with `@protect`).
- Negotiate protocol support via `Sec-UXSP-Support` / `Sec-UXSP-Selected`.

### FastAPI (`pip install "uxsp[fastapi]"`)

```python
from fastapi import FastAPI, Request
from uxsp import Identity, MemoryKeyStore
from uxsp.contrib.fastapi import UXSPFastAPIMiddleware, protect

app = FastAPI()
server_id = Identity.create(name="FastAPIServer", role="server")
keystore = MemoryKeyStore()

app.add_middleware(
    UXSPFastAPIMiddleware,
    identity=server_id,
    keystore=keystore,
    fallback=True,
    exclude_paths=["/docs", "/openapi.json", "/redoc"],
)

@app.post("/api/transfer")
@protect()
async def secure_transfer(request: Request):
    return {
        "sender": request.state.uxsp_sender_id,
        "payload": request.state.uxsp_payload,
    }
```

### Django (`pip install "uxsp[django]"`)

Place `UXSPDjangoMiddleware` **before** `CsrfViewMiddleware` in `settings.py`:

```python
# settings.py
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "uxsp.contrib.django.UXSPDjangoMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
]

UXSP_SERVER_IDENTITY = server_id
UXSP_KEYSTORE = keystore
UXSP_FALLBACK = True
UXSP_EXCLUDE_PATHS = ["/admin/", "/static/"]
```

```python
# views.py
from django.http import JsonResponse
from uxsp.contrib.django import protect_view

@protect_view()
def secure_transfer(request):
    return JsonResponse({
        "sender": request.uxsp_sender_id,
        "payload": request.uxsp_payload,
    })
```

### Flask (`pip install "uxsp[flask]"`)

```python
from flask import Flask, g, jsonify
from uxsp import Identity, MemoryKeyStore
from uxsp.contrib.flask import UXSPFlaskMiddleware, protect_route

app = Flask(__name__)
server_id = Identity.create(name="FlaskServer", role="server")
keystore = MemoryKeyStore()

UXSPFlaskMiddleware(
    app,
    identity=server_id,
    keystore=keystore,
    fallback=True,
    exclude_paths=["/static"],
)

@app.route("/api/transfer", methods=["POST"])
@protect_route()
def secure_transfer():
    return jsonify({
        "sender": g.uxsp_sender_id,
        "payload": g.uxsp_payload,
    })
```

---

## 3. JavaScript / TypeScript SDK (`@siva_raja/uxsp`)

Located in `sdks/js/` for browsers and Node.js:

```bash
npm install @siva_raja/uxsp
```

```ts
import { Identity, createUXSPFetch, SendText, ReceiveText } from "@siva_raja/uxsp";

const alice = await Identity.generate("BrowserClient", "client");
const encryptedJson = await alice.toEncryptedJson("UserPassword123!");
const restored = await Identity.fromEncryptedJson(encryptedJson, "UserPassword123!");

// Scoped fetch wrapper with automatic UXSP negotiation
const smartFetch = createUXSPFetch({ identity: restored, allowFallback: true });
const res = await smartFetch("https://api.example.com/data", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ hello: "world" }),
  peerCard: serverCard,
});
const data = await res.json();
```
