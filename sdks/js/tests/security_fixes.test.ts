import test from "node:test";
import assert from "node:assert";
import {
  Identity,
  UXSPClient,
  UXSPChunk,
  UXSPWebSocket,
  UXSPFrame,
  FrameType,
  Handshake,
  MemoryNonceStore,
  decodeHex,
  encodeUTF8,
  seal,
  openSeal,
  argon2idVerify,
  uxspFetch,
  createUXSPFetch,
  SendLocation,
  ReceiveLocation,
  SendContact,
  ReceiveContact,
  SendHTML,
  ReceiveHTML,
  SendPhoto,
  ReceivePhoto,
  setIdentity,
  registerPeer,
} from "../dist/index.js";

test("Security - decodeHex strictly rejects non-hex characters", () => {
  assert.throws(() => decodeHex("zzzz"), /Invalid hex string/);
  assert.throws(() => decodeHex("abc"), /Invalid hex string/);
  assert.deepStrictEqual(Array.from(decodeHex("0a1b")), [10, 27]);
});

test("Security - argon2idVerify rejects malformed hashes and extreme iteration DoS", async () => {
  assert.strictEqual(await argon2idVerify("$pbkdf2-sha256$i=100$c2FsdA==", "pw"), false);
  assert.strictEqual(await argon2idVerify("$pbkdf2-sha256$i=99999999$c2FsdA==$aGFzaA==", "pw"), false);
  assert.strictEqual(await argon2idVerify("$argon2id$v=19$m=65536", "pw"), false);
});

test("Security - MemoryNonceStore handles mixed TTL expirations correctly", async () => {
  const store = new MemoryNonceStore();
  assert.strictEqual(store.markUsed("long", 10), true);
  assert.strictEqual(store.markUsed("short", 0.01), true);
  await new Promise((r) => setTimeout(r, 30));
  assert.strictEqual(store.markUsed("short", 10), true);
  assert.strictEqual(store.markUsed("long", 10), false);
});

test("Security - seal & openSeal reject revoked cards, expired cards, bad version, float ts", async () => {
  const alice = await Identity.create("Alice");
  const bob = await Identity.create("Bob");

  const revokedBob = { ...bob.publicCard(), is_revoked: true };
  await assert.rejects(() => seal(alice, revokedBob, encodeUTF8("hi")), /RevokedCardError/);

  const expiredBob = { ...bob.publicCard(), valid_until: "2020-01-01T00:00:00.000Z" };
  await assert.rejects(() => seal(alice, expiredBob, encodeUTF8("hi")), /ExpiredCardError/);

  const env = await seal(alice, bob.publicCard(), encodeUTF8("hi"));
  await assert.rejects(
    () => openSeal(bob, alice.publicCard(), { ...env, version: "UXSP-99" as any }),
    /Invalid UXSP envelope version/
  );
  await assert.rejects(
    () => openSeal(bob, alice.publicCard(), { ...env, timestamp: env.timestamp + 0.5 }),
    /valid integer Unix timestamp/
  );
});

test("Security - openEncryptedPackage does NOT swallow UXSP-CHUNK-1 tamper error", async () => {
  const alice = await Identity.create("Alice");
  const bob = await Identity.create("Bob");
  const data = new Uint8Array(2000).fill(0x41);
  const pkg = await UXSPClient.createEncryptedPackage(alice, bob.publicCard(), data, "BINARY", {}, {
    autoChunk: true,
    chunkSize: 512,
  });

  // Replace chunk 0 with tampered UXSP-CHUNK-1 payload claiming wrong sha256
  const tamperedChunk = new UXSPChunk("t1", 0, pkg.chunks.length, "00".repeat(32), "ff".repeat(32), "binary", new Uint8Array([1, 2, 3]));
  pkg.chunks[0] = await seal(alice, bob.publicCard(), tamperedChunk.toBytes());

  await assert.rejects(
    () => UXSPClient.openEncryptedPackage(bob, alice.publicCard(), pkg),
    /hash mismatch|transfer_id mismatch|Incomplete/
  );
});

test("Security - Session.decrypt does NOT desync _recvSeq when authentication fails", async () => {
  const alice = await Identity.create("Alice");
  const bob = await Identity.create("Bob");
  const nonceStore = new MemoryNonceStore();

  const hs = await Handshake.initiate(alice, bob.publicCard());
  const resp = await Handshake.respond(bob, hs.helloMessage, alice.publicCard(), nonceStore);
  const aliceSess = await hs.complete(resp.ackMessage, bob.publicCard(), nonceStore);
  const bobSess = resp.session;

  const valid = await aliceSess.encrypt(encodeUTF8("first"));
  const forged = { ...valid, ciphertext: "ff" + valid.ciphertext.slice(2) };

  await assert.rejects(() => bobSess.decrypt(forged), /Failed to authenticate/);
  assert.strictEqual(bobSess.recvSeq, 0);

  // Legitimate message at seq 0 must still decrypt cleanly
  const dec = await bobSess.decrypt(valid);
  assert.strictEqual(new TextDecoder().decode(dec), "first");
  assert.strictEqual(bobSess.recvSeq, 1);
});

test("Security - Handshake rejects empty pqc_sig downgrade attack", async () => {
  const alice = await Identity.create("Alice");
  const bob = await Identity.create("Bob");
  const nonceStore = new MemoryNonceStore();

  const hs = await Handshake.initiate(alice, bob.publicCard());
  const forgedHello = { ...hs.helloMessage, pqc_sig: "" };

  await assert.rejects(
    () => Handshake.respond(bob, forgedHello, alice.publicCard(), nonceStore),
    /missing required PQC signature|verification failed/
  );
});

test("Security - UXSPWebSocket rejects unauthenticated CLOSE, unencrypted PING, and RESUME replay", async () => {
  const alice = await Identity.create("Alice");
  const bob = await Identity.create("Bob");
  const aliceWs = UXSPWebSocket.asInitiator(alice, bob.publicCard());
  const bobWs = UXSPWebSocket.asResponder(bob);

  const hello = await aliceWs.startHandshake();
  const ack = await bobWs.handleHello(hello, alice.publicCard());
  const comp = await aliceWs.completeHandshake(ack);
  await bobWs.handleComplete(comp);

  // Unauthenticated CLOSE must fail WITHOUT revoking session
  const fakeClose = UXSPFrame.build(FrameType.CLOSE, { reason: "attacker-reset" });
  await assert.rejects(() => bobWs.handleClose(fakeClose), /Unauthenticated/);
  assert.strictEqual(bobWs.isReady, true);

  // Unencrypted PING while session active must be rejected
  const fakePing = UXSPFrame.build(FrameType.PING, { ts: 123 });
  await assert.rejects(() => bobWs.pong(fakePing), /Unauthenticated PING/);

  // RESUME replay detection
  const resume = await aliceWs.startResume();
  const resumeAck = await bobWs.handleResume(resume);
  await assert.rejects(() => bobWs.handleResume(resume), /Replay detected/);
  await aliceWs.completeResume(resumeAck);
  await assert.rejects(() => aliceWs.completeResume(resumeAck), /Replay detected/);
});

test("Security - uxspFetch enforces encrypted body in force-uxsp and handles peerRegistry & scheme", async () => {
  const client = await Identity.create("FetchClient");
  const server = await Identity.create("FetchServer");

  await assert.rejects(
    () => uxspFetch("file:///etc/passwd"),
    /Unsupported URL scheme/
  );

  // Server lies by sending Sec-UXSP-Selected without encrypted body
  const scoped = createUXSPFetch({
    identity: client,
    allowFallback: false,
    peerRegistry: { "api.secure.test": server.publicCard() },
  });

  await assert.rejects(
    () =>
      scoped("https://api.secure.test/data", {
        fetchFn: async () =>
          new Response(JSON.stringify({ plain: true }), {
            status: 200,
            headers: {
              "Content-Type": "application/json",
              "Sec-UXSP-Selected": "v1.2",
            },
          }),
      }),
    /unencrypted HTTP/
  );
});

test("Parity - JS SDK typed dispatchers (Location, Contact, HTML, Photo)", async () => {
  const alice = await Identity.create("Alice");
  const bob = await Identity.create("Bob");
  setIdentity(alice);
  await registerPeer(bob.publicCard());

  const locPkg = await SendLocation(bob.publicCard(), 37.7749, -122.4194, "SF");
  const loc = await ReceiveLocation(locPkg, { receiver: bob, senderCard: alice.publicCard() });
  assert.strictEqual(loc.latitude, 37.7749);
  assert.strictEqual(loc.label, "SF");

  const contactPkg = await SendContact(bob.publicCard(), { name: "Alice", email: "alice@example.com" });
  const contact = await ReceiveContact(contactPkg, { receiver: bob, senderCard: alice.publicCard() });
  assert.strictEqual(contact.name, "Alice");

  const htmlPkg = await SendHTML(bob.publicCard(), "<h1>Secure</h1>");
  const html = await ReceiveHTML(htmlPkg, { receiver: bob, senderCard: alice.publicCard() });
  assert.strictEqual(html, "<h1>Secure</h1>");

  const photoPkg = await SendPhoto(bob.publicCard(), new Uint8Array([1, 2, 3]), "pic.jpg");
  const photo = await ReceivePhoto(photoPkg, { receiver: bob, senderCard: alice.publicCard() });
  assert.deepStrictEqual(Array.from(photo.data), [1, 2, 3]);
  assert.strictEqual(photo.filename, "pic.jpg");
});
