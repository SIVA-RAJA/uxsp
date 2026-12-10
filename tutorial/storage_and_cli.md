# Storage Backends & CLI Reference

---

## 1. KeyStore Backends (`uxsp.storage.keystore`)

KeyStores store `PublicCard` and `SignedCard` records by `entity_id`.

| Class | Extra Required | Notes |
| :--- | :--- | :--- |
| `MemoryKeyStore` | None | Thread-safe in-memory dict (development/testing) |
| `FileKeyStore(path)` | None | Cross-process file-locked JSON file (`fcntl` / `msvcrt`) |
| `RedisKeyStore(client, ttl=3600)` | `uxsp[redis]` | Sync Redis backend (`AsyncRedisKeyStore` for async) |
| `PostgresKeyStore(conn_or_pool, table="uxsp_cards")` | `uxsp[postgres]` | Durable PostgreSQL JSONB backend |
| `CachingKeyStore(l1, l2)` | `uxsp[redis]` (+ `postgres`) | Read-through L1 cache in front of L2 backend |

```python
import redis
import psycopg2
from uxsp.storage.keystore import CachingKeyStore, PostgresKeyStore, RedisKeyStore

r = redis.Redis(host="localhost", port=6379, db=0)
pg = psycopg2.connect("postgresql://user:pass@localhost:5432/uxsp")

keystore = CachingKeyStore(RedisKeyStore(r), PostgresKeyStore(pg))
```

---

## 2. NonceStore Backends (`uxsp.storage.noncestore`)

NonceStores enforce atomic single-use nonce tracking for `ReplayGuard`.

| Class | Extra Required | Notes |
| :--- | :--- | :--- |
| `MemoryNonceStore` | None | In-process fail-closed store (`MAX_NONCE_STORE_SIZE = 100_000`) |
| `RedisNonceStore(client)` | `uxsp[redis]` | Atomic `SET NX EX`; `AsyncRedisNonceStore` for async |
| `SlidingWindowNonceStore(client, window_seconds=300)` | `uxsp[redis]` | Redis sorted-set sliding window via Lua script |
| `PostgresNonceStore(conn_or_pool, window_seconds=300, table="uxsp_nonces")` | `uxsp[postgres]` | Durable PostgreSQL table with `expires_at` index |
| `TieredNonceStore(l1, l2)` | `uxsp[redis,postgres]` | Redis L1 + PostgreSQL L2 |

```python
from uxsp import ReplayGuard, configure
from uxsp.storage.noncestore import PostgresNonceStore, RedisNonceStore, TieredNonceStore

noncestore = TieredNonceStore(RedisNonceStore(r), PostgresNonceStore(pg))
configure(noncestore=noncestore, replay_guard=ReplayGuard(noncestore))
```

---

## 3. CLI Reference (`uxsp`)

### Identity & Trust Anchor Commands

```bash
# Create encrypted identity (.uxsp) and export public card (.card.json)
uxsp keygen --name "Alice" --role "CLIENT" --out alice.uxsp
uxsp pubcard --key alice.uxsp --out alice.card.json
uxsp info --key alice.uxsp
uxsp rotate --key alice.uxsp
uxsp revoke --key alice.uxsp --reason "Device lost"

# Root CA (TrustAnchor) & SignedCard issuance
uxsp anchor create --name "Corp-CA" --out root_ca.uxsp
uxsp anchor issue --anchor root_ca.uxsp --card alice.card.json --days 90 --out alice.signed.json
```

### Sealing, Streaming & Live Sessions

```bash
# Seal / unseal text or files
uxsp secure send --sender alice.uxsp --receiver bob.card.json --text "Secret" --out msg.uxsp
uxsp secure send --sender alice.uxsp --receiver bob.card.json --file report.pdf --out report.uxsp
uxsp secure receive --receiver bob.uxsp --payload report.uxsp --out restored.pdf

# Stream large files
uxsp stream send --sender alice.uxsp --receiver bob.card.json --file archive.iso --out archive.iso.uxsp
uxsp stream receive --receiver bob.uxsp --payload archive.iso.uxsp --out restored.iso

# Live sessions
uxsp live session --identity alice.uxsp --peer bob.card.json
uxsp live voice --identity alice.uxsp --peer bob.card.json
```

### HTTP Requests (`uxsp curl` / `uxsp fetch`)

Set `UXSP_PASSWORD` to avoid interactive password prompts in scripts:

```bash
uxsp curl https://api.example.com/health -v
uxsp curl -X POST https://api.example.com/secure \
  -d '{"amount": 100}' \
  --sender alice.uxsp \
  --peer bob.card.json \
  --uxsp-only
```

Flags: `-X`/`--method`, `-d`/`--data` (`@filepath` for files), `-H`/`--header`, `--sender`, `--peer`, `-v`/`--verbose`, `-i`/`--include`, `-o`/`--out`, `-k`/`--insecure`, `--uxsp-only`, `--plain-only`.
