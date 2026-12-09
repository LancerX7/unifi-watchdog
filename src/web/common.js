// Shared helpers for the WatchDog pages.
const $ = s => document.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
function ago(iso){
  const s = Math.max(0, (Date.now() - new Date(iso).getTime())/1000);
  if (s < 60) return Math.round(s)+"s";
  if (s < 3600) return Math.round(s/60)+"m";
  if (s < 172800) { const h=Math.floor(s/3600); return h+"h "+Math.floor((s%3600)/60)+"m"; }
  return Math.floor(s/86400)+"d";
}
function fmtTime(iso){
  const d = new Date(iso), now = new Date();
  const t = d.toLocaleTimeString([], {hour:"2-digit", minute:"2-digit"});
  return d.toDateString() === now.toDateString() ? t : d.toLocaleDateString([], {day:"numeric", month:"short"}) + " " + t;
}
// POST JSON; throws Error(text) on failure, returns parsed JSON (or null for 204).
async function post(url, body){
  const r = await fetch(url, {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify(body || {})});
  if (r.status === 401 && !url.startsWith("/api/login") && !url.startsWith("/api/password")) { location.href = "/login?next=" + encodeURIComponent(location.pathname); throw new Error("Logged out"); }
  if (!r.ok) throw new Error((await r.text()).trim() || ("HTTP " + r.status));
  return r.status === 204 ? null : r.json();
}
async function logout(){ await fetch("/api/logout", {method:"POST"}); location.href = "/login"; }
const goodLines = ["All quiet. Good dog.", "Nothing to bark at.", "Everything's sniffed and fine.", "All paws on deck. All good."];
