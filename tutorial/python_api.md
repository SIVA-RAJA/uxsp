# Python API Guide

This guide covers identities, high-level sync/async messaging (`uxsp.secure`, `uxsp.aio`), streaming, live media sessions, and low-level protocol primitives.

---

## 1. Identities & Trust Anchors

Every participant holds an `Identity` (private keys) and shares a `PublicCard` (public keys):

```python
from uxsp import Identity

alice = Identity.create(name="Alice", role="client")
bob = Identity.create(name="Bob", role="server")
bob_card = bob.public_card()

# Persist encrypted to disk (Argon2id + AES-256-GCM)
alice.save("alice.uxsp", password="StrongPassword123!")
alice = Identity.load("alice.uxsp", password="StrongPassword123!")

# Or serialize encrypted in memory (for databases / session stores)
blob = alice.to_encrypted_json("StrongPassword123!")
alice = Identity.from_encrypted_json(blob, "StrongPassword123!")

# Key rotation & validity
alice.rotate_keys()
expiring_card = bob.public_card(ttl_seconds=86400)
expiring_card.verify_validity()
```

### Trust Anchor PKI (`uxsp.core.signing`)

```python
from uxsp import TrustAnchor, TrustStore

ca = TrustAnchor.create("Corp-Root-CA")
signed_bob = ca.issue(bob.public_card(), validity_days=90)

store = TrustStore.from_anchors(ca.public_anchor())
# Optional CRL loading:
# crl = ca.issue_crl([signed_bob])
# store.load_crl(crl)
verified_card = store.verify(signed_bob)
```

---

## 2. High-Level Messaging (`uxsp.secure`)

`Send()` and `Receive()` auto-detect types, or you can call typed helpers directly:

```python
import uxsp

# Auto-detected types
pkg = uxsp.Send(receiver=bob_card, item={"order_id": 42}, sender=alice)
data = uxsp.Receive(sender=alice.public_card(), package=pkg, receiver=bob)

# Explicit typed helpers
pkg_txt = uxsp.SendText(text="Hello", receiver=bob_card, sender=alice)
msg = uxsp.ReceiveText(package=pkg_txt, sender=alice.public_card(), receiver=bob)

pkg_loc = uxsp.SendLocation(
    latitude=37.7749,
    longitude=-122.4194,
    description="HQ",
    receiver=bob_card,
    sender=alice,
)
loc = uxsp.ReceiveLocation(package=pkg_loc, sender=alice.public_card(), receiver=bob)
```

### Supported `Send*` / `Receive*` Types

| Type | Send / Receive Functions | Payload |
| :--- | :--- | :--- |
| Polymorphic | `Send()` / `Receive()` | Auto-detects `str`, `dict`/`list`, `bytes`, `Path` |
| Text | `SendText()` / `ReceiveText()` | `str` |
| JSON | `SendJSON()` / `ReceiveJSON()` | `dict` / `list` |
| Binary | `SendBinary()` / `ReceiveBinary()` | `bytes` / `bytearray` |
| File | `SendFile()` / `ReceiveFile()` | Path or bytes -> saved `Path` |
| PDF | `SendPDF()` / `ReceivePDF()` | PDF path or bytes -> saved `Path` |
| Document | `SendDocument()` / `ReceiveDocument()` (alias `SendDoc`/`ReceiveDoc`) | Office/text path or bytes -> saved `Path` |
| Photo | `SendPhoto()` / `ReceivePhoto()` (alias `SendImage`/`ReceiveImage`) | Image path or bytes -> saved `Path` |
| Video | `SendVideo()` / `ReceiveVideo()` | Video path or bytes -> saved `Path` |
| Audio | `SendAudio()` / `ReceiveAudio()` | Audio path or bytes -> saved `Path` |
| Voice | `SendVoice()` / `ReceiveVoice()` | Voice clip path or bytes -> saved `Path` |
| HTML | `SendHTML()` / `ReceiveHTML()` | `str` |
| Archive | `SendArchive()` / `ReceiveArchive()` (alias `SendZip`/`ReceiveZip`) | Archive path or bytes -> saved `Path` |
| Location | `SendLocation()` / `ReceiveLocation()` | `(latitude, longitude, description)` -> `dict` |
| Contact | `SendContact()` / `ReceiveContact()` | `dict` or vCard `str` |

> **Global Context (Optional)**: Call `uxsp.configure(identity=alice, keystore=..., noncestore=...)` and `uxsp.register_peer(bob_card)` to omit explicit `sender`/`receiver` cards on single-identity services.

### `SecurePackage` Serialization

```python
json_str = pkg.to_json()
pkg_dict = pkg.to_dict()
pkg.save("message.uxsp")

reloaded = uxsp.SecurePackage.from_json(json_str)
```

---

## 3. Asynchronous Engine (`uxsp.aio`)

`uxsp.aio` mirrors `uxsp.secure` without blocking the asyncio event loop:

```python
import asyncio
import uxsp.aio as axsp

async def main():
    alice = await axsp.create_identity(name="Alice", role="client")
    bob = await axsp.create_identity(name="Bob", role="server")

    pkg = await axsp.SendJSON(data={"ok": True}, receiver=bob.public_card(), sender=alice)
    out = await axsp.ReceiveJSON(package=pkg, sender=alice.public_card(), receiver=bob)
    print(out)

asyncio.run(main())
```

---

## 4. Constant-Memory Streaming & Live Media

### Chunked File Streaming (`SendStream` / `ReceiveStream`)

Encrypts and writes multi-gigabyte files in `O(chunk_size)` memory (available in both `uxsp` and `uxsp.aio`):

```python
import uxsp

uxsp.SendStream(
    stream_or_path="large_backup.tar.gz",
    receiver=bob_card,
    sender=alice,
    chunk_size=64 * 1024,
    output_destination="large_backup.tar.gz.uxsp",
)

uxsp.ReceiveStream(
    packages_or_stream="large_backup.tar.gz.uxsp",
    output_file="restored_backup.tar.gz",
    sender=alice.public_card(),
    receiver=bob,
)
```

Omitting `output_destination` returns a generator yielding `SecurePackage` chunks (or an async iterator in `uxsp.aio.SendStream`).

### Low-Latency Frame Encryption (`LiveSession` / `LiveVoiceSession`)

```python
from uxsp import LiveSession, ReceiveLiveSession, ReceiveLiveVoiceCall, SendLiveSession, SendLiveVoiceCall

# Video / raw binary stream
pkg, sender_live = SendLiveSession(receiver=bob_card, sender=alice)
receiver_live = ReceiveLiveSession(package=pkg, sender=alice.public_card(), receiver=bob)

encrypted_frame = sender_live.encrypt_frame(b"RAW_FRAME", metadata=b'{"keyframe":true}')
# Relay / SFU can inspect metadata without the key:
meta = LiveSession.extract_metadata(encrypted_frame)
plain_frame, meta = receiver_live.decrypt_frame(encrypted_frame)

# Voice stream
v_pkg, caller = SendLiveVoiceCall(receiver=bob_card, sender=alice, codec="opus", sample_rate=48000, channels=2)
callee = ReceiveLiveVoiceCall(package=v_pkg, sender=alice.public_card(), receiver=bob)
enc_audio = caller.encrypt_voice_frame(b"OPUS_PACKET")
dec_audio, audio_meta = callee.decrypt_voice_frame(enc_audio)
```

---

## 5. Low-Level Primitives (`Envelope`, `Handshake`, `Session`)

### Sealed `Envelope` + `ReplayGuard`

```python
from uxsp import MemoryNonceStore, ReplayGuard

guard = ReplayGuard(MemoryNonceStore())
envelope = alice.seal_for(b"secret bytes", bob.public_card())
plaintext = bob.open_from(envelope, alice.public_card(), replay_guard=guard)
```

### 3-Step Mutual `Handshake` & Sequenced `Session`

```python
from uxsp import Handshake, MemoryNonceStore

nonce_store = MemoryNonceStore()
hs_init = Handshake.initiate(alice, bob.public_card())
hello = hs_init.hello_message

hs_resp = Handshake.respond(bob, hello, alice.public_card(), nonce_store)
alice_session = hs_init.complete(hs_resp.ack_message, bob.public_card(), nonce_store)
bob_session = hs_resp.session

wire_msg = alice_session.encrypt(b"In-session ordered payload")
assert bob_session.decrypt(wire_msg) == b"In-session ordered payload"
```
