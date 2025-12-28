import { idbGet, idbSet } from "./idb.js";

// --- Base64 helpers
export const b64enc = (bytes) => btoa(String.fromCharCode(...bytes));
export const b64dec = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

function bufToHex(buffer) {
  const b = new Uint8Array(buffer);
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

export async function generateRSAKeyPair() {
  return crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["encrypt", "decrypt"]
  );
}

export async function exportPublicKeySPKI(publicKey) {
  const spki = await crypto.subtle.exportKey("spki", publicKey);
  return b64enc(new Uint8Array(spki));
}

export async function exportPrivateKeyPKCS8(privateKey) {
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", privateKey);
  return b64enc(new Uint8Array(pkcs8));
}

export async function importPublicKeySPKI(b64) {
  const bytes = b64dec(b64);
  return crypto.subtle.importKey("spki", bytes, { name: "RSA-OAEP", hash: "SHA-256" }, true, ["encrypt"]);
}

export async function importPrivateKeyPKCS8(b64) {
  const bytes = b64dec(b64);
  return crypto.subtle.importKey("pkcs8", bytes, { name: "RSA-OAEP", hash: "SHA-256" }, true, ["decrypt"]);
}

export async function getOrCreateKeys(username) {
  const keyId = `rsa:${username}`;
  const existing = await idbGet(keyId);
  if (existing?.publicSpkiB64 && existing?.privatePkcs8B64) {
    const publicKey = await importPublicKeySPKI(existing.publicSpkiB64);
    const privateKey = await importPrivateKeyPKCS8(existing.privatePkcs8B64);
    return { ...existing, publicKey, privateKey };
  }

  const kp = await generateRSAKeyPair();
  const publicSpkiB64 = await exportPublicKeySPKI(kp.publicKey);
  const privatePkcs8B64 = await exportPrivateKeyPKCS8(kp.privateKey);
  const data = { publicSpkiB64, privatePkcs8B64 };
  await idbSet(keyId, data);
  return {
    ...data,
    publicKey: kp.publicKey,
    privateKey: kp.privateKey,
  };
}

export async function fingerprintPublicKey(publicKeySpkiB64) {
  const bytes = b64dec(publicKeySpkiB64);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const hex = bufToHex(digest);
  return hex.match(/.{1,4}/g).join(" ");
}

// --- AES-GCM helpers
export async function generateAESKey() {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
}

export async function aesEncrypt(aesKey, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const pt = new TextEncoder().encode(plaintext);
  const ctBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, pt);
  return { ivB64: b64enc(iv), ctB64: b64enc(new Uint8Array(ctBuf)) };
}

export async function aesDecrypt(aesKey, ivB64, ctB64) {
  const iv = b64dec(ivB64);
  const ct = b64dec(ctB64);
  const ptBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ct);
  return new TextDecoder().decode(ptBuf);
}

export async function wrapAESKeyWithRSA(recipientPublicKey, aesKey) {
  const raw = await crypto.subtle.exportKey("raw", aesKey);
  const wrapped = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, recipientPublicKey, raw);
  return b64enc(new Uint8Array(wrapped));
}

export async function unwrapAESKeyWithRSA(privateKey, wrappedB64) {
  const wrappedBytes = b64dec(wrappedB64);
  const raw = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, privateKey, wrappedBytes);
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, true, ["encrypt", "decrypt"]);
}
