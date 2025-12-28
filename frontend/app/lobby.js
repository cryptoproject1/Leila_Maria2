import { $, setStatus, requireAuth, logout, showModal, hideModal, copyToClipboard } from "./common.js";
import { apiFetch } from "./api.js";
import { fingerprintPublicKey, getOrCreateKeys } from "./crypto.js";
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

async function ensureRsaVerified({ token, privateKey }) {
  const already = localStorage.getItem("securechat:rsa_verified") === "true";
  if (already) return;
  await rsaProofOfPossession({ token, privateKey });
  localStorage.setItem("securechat:rsa_verified", "true");
}

async function loadUsers({ token, me }) {
  setStatus("loading users...");
  const r = await apiFetch("/users", { token });
  if (!r.ok) {
    const t = await r.text();
    throw new Error(`Failed to load users: ${r.status} ${t}`);
  }
  const j = await r.json();
  const users = Array.isArray(j.users) ? j.users : [];
  return users.filter((u) => u && u !== me);
}

function renderUsers(users) {
  const list = $("userList");
  list.innerHTML = "";
  if (!users.length) {
    const d = document.createElement("div");
    d.className = "small";
    d.textContent = "No other users found. Register another user in another browser/device.";
    list.appendChild(d);
    return;
  }
  for (const u of users) {
    const b = document.createElement("button");
    b.textContent = `Chat with ${u}`;
    b.addEventListener("click", () => {
      window.location.href = `/chat.html?to=${encodeURIComponent(u)}`;
    });
    list.appendChild(b);
  }
}

async function init() {
  bindModal();
  $("btnLogout")?.addEventListener("click", logout);

  const { token, username } = requireAuth();
  $("me").textContent = username;

  setStatus("loading keys...");
  const keys = await getOrCreateKeys(username);
  $("btnShowPublic")?.addEventListener("click", () => showModal("Public Key (SPKI base64)", keys.publicSpkiB64));
  $("btnShowPrivate")?.addEventListener("click", () => showModal("Private Key (PKCS8 base64)", keys.privatePkcs8B64));

  const fp = await fingerprintPublicKey(keys.publicSpkiB64);
  $("fingerprint").textContent = fp;

  try {
    await ensureRsaVerified({ token, privateKey: keys.privateKey });
  } catch (e) {
    showModal("RSA verification error", String(e?.message || e));
    // force re-login to re-run auth cleanly
    logout();
    return;
  }

  const users = await loadUsers({ token, me: username });
  renderUsers(users);
  setStatus("ready");
}

init().catch((e) => {
  showModal("Error", String(e?.message || e));
  setStatus("error");
});
