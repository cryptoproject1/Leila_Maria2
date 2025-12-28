export const $ = (id) => document.getElementById(id);

export function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

export function setStatus(text) {
  const el = $("status");
  if (el) el.textContent = "Status: " + text;
}

export function requireAuth() {
  const token = localStorage.getItem("securechat:token");
  const username = localStorage.getItem("securechat:username");
  if (!token || !username) {
    window.location.href = "/login.html";
    throw new Error("Not authenticated");
  }
  return { token, username };
}

export function logout() {
  localStorage.removeItem("securechat:token");
  localStorage.removeItem("securechat:username");
  localStorage.removeItem("securechat:rsa_verified");
  window.location.href = "/login.html";
}

export function showModal(title, value) {
  const backdrop = $("modalBackdrop");
  const t = $("modalTitle");
  const ta = $("modalTextarea");
  if (!backdrop || !t || !ta) return;
  t.textContent = title;
  ta.value = value || "";
  backdrop.style.display = "flex";
  ta.focus();
  ta.select();
}

export function hideModal() {
  const backdrop = $("modalBackdrop");
  if (backdrop) backdrop.style.display = "none";
}

export async function copyToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}
