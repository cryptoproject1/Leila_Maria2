import { $, setStatus, showModal, hideModal, copyToClipboard } from "./common.js";
import { apiFetch } from "./api.js";
import { getOrCreateKeys } from "./crypto.js";
import { rsaProofOfPossession } from "./rsa_pop.js";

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

async function doRegister() {
  const username = $("username").value.trim();
  const password = $("password").value;
  if (!username || !password) {
    setStatus("missing username/password");
    return;
  }

  setStatus("generating keys...");
  const keys = await getOrCreateKeys(username);

  // Optional: show fingerprint or key info in modal (dev)
  // showModal("Public Key (SPKI base64)", keys.publicSpkiB64);

  setStatus("registering...");
  const r = await apiFetch("/auth/register", {
    method: "POST",
    json: {
      username,
      password,
      publicKeySpkiB64: keys.publicSpkiB64,
    },
  });
  if (!r.ok) {
    setStatus("register failed");
    const t = await r.text();
    showModal("Register error", t);
    return;
  }
  setStatus("registered ✓ (now login)");
}

async function doLogin() {
  const username = $("username").value.trim();
  const password = $("password").value;
  if (!username || !password) {
    setStatus("missing username/password");
    return;
  }

  // ensure local keys exist for RSA proof-of-possession
  const keys = await getOrCreateKeys(username);

  setStatus("logging in...");
  const r = await apiFetch("/auth/login", {
    method: "POST",
    json: { username, password },
  });
  if (!r.ok) {
    setStatus("login failed");
    const t = await r.text();
    showModal("Login error", t);
    return;
  }
  const j = await r.json();
  const token = j.access_token;
  localStorage.setItem("securechat:token", token);
  localStorage.setItem("securechat:username", username);
  localStorage.setItem("securechat:rsa_verified", String(!!j.rsa_verified));

  // RSA proof-of-possession (required before WS connect)
  try {
    setStatus("rsa verify...");
    await rsaProofOfPossession({ token, privateKey: keys.privateKey });
    localStorage.setItem("securechat:rsa_verified", "true");
  } catch (e) {
    setStatus("rsa verify failed");
    showModal("RSA verification error", String(e?.message || e));
    return;
  }

  setStatus("ok ✓");
  window.location.href = "/lobby.html";
}

function init() {
  bindModal();
  $("btnRegister")?.addEventListener("click", () => doRegister().catch((e) => showModal("Error", String(e))));
  $("btnLogin")?.addEventListener("click", () => doLogin().catch((e) => showModal("Error", String(e))));

  // If already logged in, jump to lobby
  const token = localStorage.getItem("securechat:token");
  const username = localStorage.getItem("securechat:username");
  if (token && username) {
    window.location.href = "/lobby.html";
  }
}

init();
