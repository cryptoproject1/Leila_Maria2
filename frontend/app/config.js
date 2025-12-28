function wsFromHttp(base) {
  if (base.startsWith("https://")) return "wss://" + base.slice("https://".length);
  if (base.startsWith("http://")) return "ws://" + base.slice("http://".length);
  return base.replace(/^http/, "ws");
}

export async function getConfig() {
  // 1) Prefer env.js values (generated from .env)
  const env = window.__SECURECHAT_CONFIG__ || {};
  const baseFromEnv = (env.BACKEND_BASE_URL || "").replace(/\/$/, "");
  const wsFromEnv = (env.WS_URL || "").replace(/\/$/, "");

  // 2) If backend serves the frontend, we can fetch /config relatively.
  try {
    const r = await fetch( baseFromEnv+"/config", { cache: "no-store" });
    if (r.ok) {
      const j = await r.json();
      const baseUrl = String(j.baseUrl || baseFromEnv || window.location.origin).replace(/\/$/, "");
      const wsUrl = String(j.wsUrl || wsFromEnv || wsFromHttp(baseUrl)).replace(/\/$/, "");
      return { baseUrl, wsUrl };
    }
  } catch {
    // ignore
  }

  const baseUrl = (baseFromEnv || window.location.origin).replace(/\/$/, "");
  const wsUrl = (wsFromEnv || wsFromHttp(baseUrl)).replace(/\/$/, "");
  return { baseUrl, wsUrl };
}
