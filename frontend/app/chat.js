import { $, setStatus, requireAuth, logout, showModal, hideModal, copyToClipboard } from "./common.js";
import { apiFetch, wsUrlWithToken } from "./api.js";
import {
  aesDecrypt,
  aesEncrypt,
  b64enc,
  fingerprintPublicKey,
  generateAESKey,
  getOrCreateKeys,
  importPublicKeySPKI,
  unwrapAESKeyWithRSA,
  wrapAESKeyWithRSA,
} from "./crypto.js";

function bindModal() {
  const close = () => hideModal();
  $("btnModalClose")?.addEventListener("click", close);
  $("btnModalClose2")?.addEventListener("click", close);
  $("modalBackdrop")?.addEventListener("click", (e) => {
    if (e.target?.id === "modalBackdrop") close();
  });
  $("btnModalCopy")?.addEventListener("click", async () => {
    const ta = $("modalTextarea");
    if (!ta) return;
    const ok = await copyToClipboard(ta.value);
    setStatus(ok ? "copied" : "copy failed");
  });
}

function qs(name) {
  const u = new URL(window.location.href);
  return u.searchParams.get(name);
}

function addLog({ kind, meta, text }) {
  const log = $("log");
  const item = document.createElement("div");
  item.className = "msg" + (kind === "me" ? " me" : kind === "err" ? " err" : "");
  item.innerHTML = `
    <div class="meta">${meta || ""}</div>
    <div class="bubble">${escapeHtml(text)}</div>
  `;
  log.appendChild(item);
  log.scrollTop = log.scrollHeight;
}

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

let ws = null;
let peer = null;
let me = null;
let token = null;

let myKeys = null; // { publicSpkiB64, privatePkcs8B64, publicKey, privateKey }
let peerPublicKey = null; // CryptoKey
let peerPublicKeyB64 = null;

const chatAES = new Map(); // peer -> CryptoKey (outgoing)
const incomingAES = new Map(); // from -> CryptoKey (incoming)

let isInitiator = false;

// --- Session handshake (RSA-OAEP wraps one AES-GCM session key, then mutual nonce confirmation)
//
// Messages:
//  hs1: { encrypted_key: RSA_OAEP(peerPub, AESraw), ivB64/ctB64 = AES-GCM({nonceA, ts}) }
//  hs2: { ivB64/ctB64 = AES-GCM({nonceA, nonceB}) }
//  hs3: { ivB64/ctB64 = AES-GCM({nonceB}) }
//
// After hs3 (or after hs2 on initiator), both sides set the same AES key for both directions.

const hs = {
  established: false,
  sessionId: null,
  nonceA: null,
  nonceB: null,
  pendingAES: null, // CryptoKey until handshake completes
  lastHs1: null, // stringified hs1 for retry
  timer: null,
};

function randB64(n = 16) {
  return b64enc(crypto.getRandomValues(new Uint8Array(n)));
}

function makeSessionId() {
  return crypto.randomUUID ? crypto.randomUUID() : randB64(16);
}

function setEstablished(aesKey) {
  chatAES.set(peer, aesKey);
  incomingAES.set(peer, aesKey);
  hs.established = true;
  hs.pendingAES = null;
  hs.lastHs1 = null;
  if (hs.timer) {
    clearInterval(hs.timer);
    hs.timer = null;
  }
  setStatus("secure channel established 🔒");
}

function sendPresence(status = "online") {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  ws.send(
    JSON.stringify({
      to: peer,
      type: "presence",
      status,          // "online"
      ts: Date.now(),  // optional
    })
  );
}

async function sendHs1({ resend = false } = {}) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  if (hs.established) return;

  if (resend && hs.lastHs1 && hs.pendingAES) {
    ws.send(hs.lastHs1);
    setStatus("handshake: re-sent (waiting reply)...");
    return;
  }

  await fetchPeerKey();

  const aesKey = await generateAESKey();
  const sessionId = makeSessionId();
  const nonceA = randB64(16);

  const wrappedKey = await wrapAESKeyWithRSA(peerPublicKey, aesKey);
  const enc = await aesEncrypt(aesKey, JSON.stringify({ nonceA, ts: Date.now() }));

  hs.sessionId = sessionId;
  hs.nonceA = nonceA;
  hs.nonceB = null;
  hs.pendingAES = aesKey;

  // allow decrypting early messages during handshake
  chatAES.set(peer, aesKey);
  incomingAES.set(peer, aesKey);

  const msg1 = JSON.stringify({
      to: peer,
      type: "hs1",
      sessionId,
      encrypted_key: wrappedKey,
      ivB64: enc.ivB64,
      ctB64: enc.ctB64,
    });
  hs.lastHs1 = msg1;
  ws.send(msg1);

  setStatus("handshake: sent (waiting reply)...");
}

async function handleHs1(msg) {
  if (!msg.encrypted_key) throw new Error("hs1 missing encrypted_key");

  // 1) unwrap AES session key
  const aesKey = await unwrapAESKeyWithRSA(myKeys.privateKey, msg.encrypted_key);

  // 2) decrypt and read initiator nonce
  const pt = await aesDecrypt(aesKey, msg.ivB64, msg.ctB64);
  const data = JSON.parse(pt);
  const nonceA = data?.nonceA;
  if (!nonceA) throw new Error("bad hs1 payload");

  // 3) create responder nonce + reply
  const nonceB = randB64(16);

  hs.sessionId = msg.sessionId;
  hs.nonceA = nonceA;
  hs.nonceB = nonceB;
  hs.pendingAES = aesKey;

  // allow decrypting early messages during handshake
  chatAES.set(peer, aesKey);
  incomingAES.set(peer, aesKey);
  console.log(nonceA,nonceB);
  const enc = await aesEncrypt(aesKey, JSON.stringify({ nonceA, nonceB }));

  ws.send(
    JSON.stringify({
      to: msg.from,
      type: "hs2",
      sessionId: msg.sessionId,
      ivB64: enc.ivB64,
      ctB64: enc.ctB64,
    })
  );

  setStatus("handshake: received (sent reply)...");
}

async function handleHs2(msg) {
  if (msg.sessionId !== hs.sessionId) return;

  const aesKey = hs.pendingAES || chatAES.get(peer) || incomingAES.get(peer);
  if (!aesKey) throw new Error("missing AES key for hs2");

  const pt = await aesDecrypt(aesKey, msg.ivB64, msg.ctB64);
  const data = JSON.parse(pt);

  if (!data?.nonceA || data.nonceA !== hs.nonceA) throw new Error("handshake failed: nonceA mismatch");

  hs.nonceB = data.nonceB;

  const enc = await aesEncrypt(aesKey, JSON.stringify({ nonceB: hs.nonceB }));

  ws.send(
    JSON.stringify({
      to: msg.from,
      type: "hs3",
      sessionId: msg.sessionId,
      ivB64: enc.ivB64,
      ctB64: enc.ctB64,
    })
  );

  setEstablished(aesKey);
}

async function handleHs3(msg) {
  if (msg.sessionId !== hs.sessionId) return;

  const aesKey = hs.pendingAES || chatAES.get(peer) || incomingAES.get(peer);
  if (!aesKey) throw new Error("missing AES key for hs3");

  const pt = await aesDecrypt(aesKey, msg.ivB64, msg.ctB64);
  const data = JSON.parse(pt);

  if (!data?.nonceB || data.nonceB !== hs.nonceB) throw new Error("handshake failed: nonceB mismatch");

  setEstablished(aesKey);
}

function tryStartHandshake() {
  if (hs.established) return;
  if (!ws || ws.readyState !== WebSocket.OPEN) return;

  // If we already have a key (legacy first-message flow), consider the channel established.
  const existing = chatAES.get(peer) || incomingAES.get(peer);
  if (!hs.pendingAES && existing) {
    setEstablished(existing);
    return;
  }

  if (isInitiator) {
    sendHs1().catch((e) => addLog({ kind: "err", meta: "handshake", text: String(e?.message || e) }));

    if (!hs.timer) {
      hs.timer = setInterval(() => {
        if (hs.established) {
          clearInterval(hs.timer);
          hs.timer = null;
          return;
        }
        sendHs1({ resend: true }).catch(() => {});
      }, 2500);
    }
  } else {
    setStatus("handshake: waiting for peer...");
  }
}


async function fetchPeerKey() {
  const r = await apiFetch(`/keys/${encodeURIComponent(peer)}`, { token });
  if (!r.ok) throw new Error(`Failed to fetch ${peer} public key`);
  const j = await r.json();
  peerPublicKeyB64 = j.publicKeySpkiB64;
  if (!peerPublicKeyB64) throw new Error(`${peer} has no public key registered`);
  peerPublicKey = await importPublicKeySPKI(peerPublicKeyB64);
}

async function connectWs() {
  if (ws) {
    try { ws.close(); } catch {}
    ws = null;
  }
  const url = await wsUrlWithToken(token);
  setStatus("connecting ws...");
  ws = new WebSocket(url);

  ws.onopen = () => {
    setStatus("ws connected");

  // inform peer that I'm back online
  sendPresence("online");
  addLog({ kind: "", meta: "system", text: "✅ Connected. Re-initializing secure handshake..." });

  // reset previous session + start handshake again
  resetChatKey(); // (your function already clears timer + calls tryStartHandshake())
  };
  ws.onclose = () => setStatus("ws closed");
  ws.onerror = () => setStatus("ws error");

  ws.onmessage = async (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      const from = msg.from;
      if (!from) return;

      // only process messages for this peer
      if (from !== peer) return;

      const type = msg.type || "text";

      if (type === "presence") {
        addLog({
          kind: "",
          meta: "system",
          text: `${from} is back online. Restarting handshake...`,
        });

        // Clear stale session keys and renegotiate
        resetChatKey(); // initiator will send hs1, responder will wait & reply
        return;
      }

      // --- handshake messages (do not log)
      if (type === "hs1") {
        await handleHs1(msg);
        return;
      }
      if (type === "hs2") {
        await handleHs2(msg);
        return;
      }
      if (type === "hs3") {
        await handleHs3(msg);
        return;
      }

      // --- encrypted text messages
      if (msg.encrypted_key && !incomingAES.get(from)) {
        const aes = await unwrapAESKeyWithRSA(myKeys.privateKey, msg.encrypted_key);
        incomingAES.set(from, aes);
        // Use the same session key for replies if we don't have one yet.
        if (!chatAES.get(from)) chatAES.set(from, aes);
        if (!hs.established) setEstablished(aes);
      }

      const aesKey = incomingAES.get(from);
      if (!aesKey) {
        addLog({ kind: "err", meta: `from ${from}`, text: "Missing AES key for decryption" });
        return;
      }

      const plaintext = await aesDecrypt(aesKey, msg.ivB64, msg.ctB64);
      addLog({ kind: "", meta: `from ${from}`, text: plaintext });
    } catch (e) {
      addLog({ kind: "err", meta: "system", text: `Bad message: ${String(e?.message || e)}` });
    }
  };
}

async function sendMessage() {
  const text = $("msg").value;
  if (!text.trim()) return;
  if (!ws || ws.readyState !== WebSocket.OPEN) {
    addLog({ kind: "err", meta: "system", text: "WebSocket is not connected" });
    return;
  }

  let aesKey = chatAES.get(peer);
  let wrappedKey = null;

  // first message (or after reset): generate + wrap AES key
  if (!aesKey) {
    aesKey = await generateAESKey();
    chatAES.set(peer, aesKey);
    wrappedKey = await wrapAESKeyWithRSA(peerPublicKey, aesKey);
  }

  const enc = await aesEncrypt(aesKey, text);
  const payload = {
    to: peer,
    type: "text",
    ivB64: enc.ivB64,
    ctB64: enc.ctB64,
  };
  if (wrappedKey) payload.encrypted_key = wrappedKey;

  ws.send(JSON.stringify(payload));
  addLog({ kind: "me", meta: `to ${peer}`, text });
  $("msg").value = "";
}

function resetChatKey() {
  chatAES.delete(peer);
  incomingAES.delete(peer);
  hs.established = false;
  hs.sessionId = null;
  hs.nonceA = null;
  hs.nonceB = null;
  hs.pendingAES = null;
  hs.lastHs1 = null;
  if (hs.timer) {
    clearInterval(hs.timer);
    hs.timer = null;
  }
  setStatus("chat key reset");
  tryStartHandshake();
}

async function init() {
  bindModal();
  $("btnLogout")?.addEventListener("click", logout);
  $("btnBack")?.addEventListener("click", () =>{
    window.location.href = "/lobby.html"
  });

  const auth = requireAuth();
  token = auth.token;
  me = auth.username;

  peer = qs("to");
  if (!peer) {
    window.location.href = "/lobby.html";
    return;
  }
  $("peerPill").textContent = `Talking to: ${peer}`;
  isInitiator = me.localeCompare(peer) < 0;

  setStatus("loading keys...");
  myKeys = await getOrCreateKeys(me);

  $("btnShowPublic")?.addEventListener("click", () => showModal("Public Key (SPKI base64)", myKeys.publicSpkiB64));
  $("btnShowPrivate")?.addEventListener("click", () => showModal("Private Key (PKCS8 base64)", myKeys.privatePkcs8B64));

  $("btnResetChatKey")?.addEventListener("click", resetChatKey);
  $("btnReconnect")?.addEventListener("click", () => connectWs().catch((e) => showModal("WS error", String(e))));
  $("btnSend")?.addEventListener("click", () => sendMessage().catch((e) => showModal("Send error", String(e))));
  $("msg")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      sendMessage().catch((err) => showModal("Send error", String(err)));
    }
  });

  // Pre-fetch peer key
  await fetchPeerKey();

  // Optional: show fingerprint in console
  try {
    const fp = await fingerprintPublicKey(peerPublicKeyB64);
    console.log("Peer fingerprint:", fp);
  } catch {}

  await connectWs();
  // handshake starts automatically on ws open
  setStatus("ready (starting secure handshake)...");
}

init().catch((e) => {
  showModal("Error", String(e?.message || e));
  setStatus("error");
});