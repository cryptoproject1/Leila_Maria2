import { getConfig } from "./config.js";

let _cfg = null;

export async function cfg() {
  if (_cfg) return _cfg;
  _cfg = await getConfig();
  return _cfg;
}

export async function apiFetch(path, { token, method = "GET", json, headers } = {}) {
  const { baseUrl } = await cfg();
  const url = baseUrl.replace(/\/$/, "") + path;
  const h = { ...(headers || {}) };
  if (token) h["Authorization"] = `Bearer ${token}`;
  if (json !== undefined) h["Content-Type"] = "application/json";
  const r = await fetch(url, {
    method,
    headers: h,
    body: json !== undefined ? JSON.stringify(json) : undefined,
  });
  return r;
}

export async function wsUrlWithToken(token) {
  const { wsUrl } = await cfg();
  const base = wsUrl.replace(/\/$/, "");
  return `${base}/ws?token=${encodeURIComponent(token)}`;
}
