import { apiFetch } from "./api.js";
import { b64dec, b64enc } from "./crypto.js";

export async function rsaProofOfPossession({ token, privateKey }) {
  // 1) Request challenge
  const r1 = await apiFetch("/auth/rsa-challenge", { token, method: "POST", json: {} });
  if (!r1.ok) {
    const t = await safeText(r1);
    throw new Error(`RSA challenge failed: ${r1.status} ${t}`);
  }
  const j1 = await r1.json();
  const challengeId = j1.challengeId;
  const wrappedNonceB64 = j1.wrappedNonceB64;

  // 2) Decrypt nonce with local private key
  const wrapped = b64dec(wrappedNonceB64);
  const nonceBuf = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, privateKey, wrapped);
  const nonceB64 = b64enc(new Uint8Array(nonceBuf));

  // 3) Send back to server
  const r2 = await apiFetch("/auth/rsa-verify", {
    token,
    method: "POST",
    json: { challengeId, nonceB64 },
  });
  if (!r2.ok) {
    const t = await safeText(r2);
    throw new Error(`RSA verify failed: ${r2.status} ${t}`);
  }
  return true;
}

async function safeText(r) {
  try {
    return await r.text();
  } catch {
    return "";
  }
}
