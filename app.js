/* ===================== Passcode gate (client-side, GitHub Pages) =====================
   Checks SHA-256(passcode) against a stored hex digest; unlock persists 30 days in localStorage.
   Note: this is a convenience lock for a static host, not server-grade access control. */
const CE_GATE_HASH = "29cd8f6e384a6c20acecb7210eb85e3d2a3886f785fa56e19fa37be13856d78d";
const CE_GATE_KEY = "ce_unlock_v1";
const CE_GATE_TTL_MS = 30 * 24 * 60 * 60 * 1000;

function ceSha256Fallback(str) {
  const K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const bytes = Array.from(new TextEncoder().encode(str));
  const bitLen = bytes.length * 8;
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) bytes.push(0);
  const hi = Math.floor(bitLen / 0x100000000), lo = bitLen >>> 0;
  bytes.push((hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255,
             (lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255);
  const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
  const W = new Array(64);
  for (let off = 0; off < bytes.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      W[i] = ((bytes[off + i * 4] << 24) | (bytes[off + i * 4 + 1] << 16) | (bytes[off + i * 4 + 2] << 8) | bytes[off + i * 4 + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
      const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  return H.map((x) => x.toString(16).padStart(8, "0")).join("");
}

async function ceSha256Hex(str) {
  try {
    if (window.crypto && window.crypto.subtle && window.crypto.subtle.digest) {
      const buf = await window.crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
      return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
    }
  } catch { /* fall through to pure-JS */ }
  return ceSha256Fallback(str);
}

function ceConstEq(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function ceIsUnlocked() {
  try {
    const raw = localStorage.getItem(CE_GATE_KEY);
    if (!raw) return false;
    const o = JSON.parse(raw);
    if (o && o.h === CE_GATE_HASH && Number(o.exp) > Date.now()) return true;
    localStorage.removeItem(CE_GATE_KEY);
  } catch { /* storage unavailable or corrupt */ }
  return false;
}

function ceUnlockApp() {
  document.documentElement.classList.remove("ce-locked");
  startApp();
}

function ceLockApp() {
  try { localStorage.removeItem(CE_GATE_KEY); } catch { /* ignore */ }
  location.reload();
}

function ceInitGate() {
  if (ceIsUnlocked()) { ceUnlockApp(); return; }
  document.documentElement.classList.add("ce-locked");
  const form = document.getElementById("gateForm");
  const input = document.getElementById("gateInput");
  const err = document.getElementById("gateErr");
  const btn = document.getElementById("gateBtn");
  if (input) setTimeout(() => input.focus(), 50);
  if (!form) return;
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const val = (input.value || "").trim();
    if (btn) btn.disabled = true;
    const hex = await ceSha256Hex(val);
    if (btn) btn.disabled = false;
    if (ceConstEq(hex, CE_GATE_HASH)) {
      try { localStorage.setItem(CE_GATE_KEY, JSON.stringify({ h: CE_GATE_HASH, exp: Date.now() + CE_GATE_TTL_MS })); } catch { /* private mode: unlock for this page view */ }
      input.value = "";
      if (err) err.hidden = true;
      ceUnlockApp();
    } else {
      if (err) err.hidden = false;
      const box = form.closest(".gate-box");
      if (box) { box.classList.remove("shake"); void box.offsetWidth; box.classList.add("shake"); }
      input.value = "";
      input.focus();
    }
  });
}

document.addEventListener("click", (ev) => {
  const t = ev.target;
  if (t && t.closest && t.closest("#lockSession")) {
    ev.preventDefault();
    ceLockApp();
  }
});

// Defer until the whole module is evaluated (top-level consts like state must be initialized first).
queueMicrotask(ceInitGate);

const state = {
  date: null,
  today: null,
  tomorrow: null,
  manifest: null,
  tab: "top",
  upcomingOnly: true,
  topFilter: "all",
  h1Filter: "all",
  propFilter: "all",
  slateQuery: "",
  bankroll: 100,
  cache: {},
  drawerPeriod: "full_game",
  drawerGameId: null,
  history: null,
  recordFilter: "all",
  bankrollAmt: 1000,
  riskStyle: "balanced",
  placed: {},
};


/* ---------- Slate dates: always derived from the America/Chicago calendar, never hardcoded ---------- */
const CE_TZ = "America/Chicago";

function ctYmd(offsetDays) {
  // Calendar date in Central Time, shifted by whole days (DST-safe: shift on a UTC-noon anchor).
  const parts = new Intl.DateTimeFormat("en-US", { timeZone: CE_TZ, year: "numeric", month: "2-digit", day: "2-digit" }).formatToParts(new Date());
  const get = (t) => Number(parts.find((p) => p.type === t).value);
  const anchor = new Date(Date.UTC(get("year"), get("month") - 1, get("day") + (offsetDays || 0), 12));
  return String(anchor.getUTCFullYear()) + String(anchor.getUTCMonth() + 1).padStart(2, "0") + String(anchor.getUTCDate()).padStart(2, "0");
}

function ymdToIso(ymd) {
  const s = String(ymd || "");
  return s.length === 8 ? s.slice(0, 4) + "-" + s.slice(4, 6) + "-" + s.slice(6, 8) : s;
}

function shortDateLabel(ymd) {
  const iso = ymdToIso(ymd);
  const p = iso.split("-").map(Number);
  if (p.length !== 3 || !p[0]) return "";
  return new Date(Date.UTC(p[0], p[1] - 1, p[2], 12)).toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
}

function addDaysYmd(ymd, n) {
  const p = ymdToIso(ymd).split("-").map(Number);
  const a = new Date(Date.UTC(p[0], p[1] - 1, p[2] + n, 12));
  return String(a.getUTCFullYear()) + String(a.getUTCMonth() + 1).padStart(2, "0") + String(a.getUTCDate()).padStart(2, "0");
}

async function loadManifest() {
  try {
    const res = await fetch("./data/manifest.json", { cache: "no-store" });
    if (res.ok) state.manifest = await res.json();
  } catch {
    state.manifest = null;
  }
  return state.manifest;
}

function resolveSlateDates() {
  let today = null;
  try { today = ctYmd(0); } catch { today = null; }
  const m = state.manifest;
  // Fall back to the refresh manifest only if the browser can't compute the Central date.
  if (!/^\d{8}$/.test(today || "") && m && /^\d{8}$/.test(String(m.today || ""))) today = String(m.today);
  if (!/^\d{8}$/.test(today || "")) today = ctYmdFallback();
  state.today = today;
  state.tomorrow = addDaysYmd(today, 1);
}

function ctYmdFallback() {
  const d = new Date();
  return String(d.getFullYear()) + String(d.getMonth() + 1).padStart(2, "0") + String(d.getDate()).padStart(2, "0");
}

function applyDateButtons() {
  const btns = $$("#dateToggle .seg-btn");
  const slots = [
    { date: state.today, label: "Today · " + shortDateLabel(state.today) },
    { date: state.tomorrow, label: "Tomorrow · " + shortDateLabel(state.tomorrow) },
  ];
  btns.forEach((b, i) => {
    if (!slots[i]) return;
    b.dataset.date = slots[i].date;
    b.textContent = slots[i].label;
    b.classList.toggle("active", slots[i].date === state.date);
  });
}

function emptySlate(date, unavailable) {
  return {
    date: ymdToIso(date),
    generated_at: null,
    counts: {},
    mortal_lock: null,
    edges: [],
    props: [],
    games: [],
    arbitrage: { guaranteed: [], middles: [], line_gaps: [] },
    _unavailable: !!unavailable,
  };
}

function normalizeSlate(doc, date) {
  if (!doc || typeof doc !== "object") return emptySlate(date, true);
  const out = Object.assign(emptySlate(date, false), doc);
  out.games = Array.isArray(doc.games) ? doc.games : [];
  out.edges = Array.isArray(doc.edges) ? doc.edges : [];
  out.props = Array.isArray(doc.props) ? doc.props : [];
  const a = doc.arbitrage || {};
  out.arbitrage = {
    guaranteed: Array.isArray(a.guaranteed) ? a.guaranteed : [],
    middles: Array.isArray(a.middles) ? a.middles : [],
    line_gaps: Array.isArray(a.line_gaps) ? a.line_gaps : [],
  };
  if (!out.date) out.date = ymdToIso(date);
  out._unavailable = false;
  return out;
}

function renderSlateNotice(d) {
  const el = $("#slateNotice");
  if (!el) return;
  const games = (d.games || []).length;
  if (games > 0 && !d._unavailable) { el.hidden = true; el.innerHTML = ""; return; }
  const label = fmtDateLabel(d.date) || d.date || "this date";
  const picks = (d.edges || []).length;
  let title, sub;
  if (d._unavailable) {
    title = "No slate published yet for " + label;
    sub = "Data for this date hasn't been refreshed yet. Check back after the next refresh.";
  } else {
    title = "No D-I games scheduled for " + label;
    sub = picks ? "" : "No qualifying picks for this date. Try the other date above.";
  }
  el.hidden = false;
  el.innerHTML = '<div class="slate-notice-title">🏀 ' + esc(title) + "</div>" + (sub ? "<div>" + esc(sub) + "</div>" : "");
}

// If the page is left open past midnight Central, roll the Today / Tomorrow buttons forward.
function checkDateRollover() {
  if (!state.today) return;
  let now;
  try { now = ctYmd(0); } catch { return; }
  if (now === state.today) return;
  const wasToday = state.date === state.today;
  resolveSlateDates();
  if (wasToday || (state.date !== state.today && state.date !== state.tomorrow)) state.date = state.today;
  applyDateButtons();
  loadDate(state.date).catch(() => {});
}

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function esc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtUpdated(iso) {
  try {
    const d = new Date(iso);
    const day = d.toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "America/Chicago" });
    const today = new Date().toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "America/Chicago" });
    return (day === today ? "" : day + " · ") + fmtTip(iso);
  } catch {
    return fmtTip(iso);
  }
}

function fmtTip(iso) {
  if (!iso) return "TBD";
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString("en-US", {
      hour: "numeric",
      minute: "2-digit",
      timeZone: "America/Chicago",
    }) + " CT";
  } catch {
    return iso;
  }
}

function fmtSigned(n) {
  if (n == null || Number.isNaN(Number(n))) return "—";
  const v = Number(n);
  return v > 0 ? "+" + v.toFixed(1) : v.toFixed(1);
}

function fmtAmer(n) {
  if (n == null || Number.isNaN(Number(n))) return "—";
  const v = Math.round(Number(n));
  return v > 0 ? "+" + v : String(v);
}

function isUpcoming(item) {
  return !state.upcomingOnly || item.status === "scheduled";
}

async function loadDate(date) {
  $("#loadingState").style.display = "block";
  if (!state.cache[date]) {
    try {
      const res = await fetch("./data/edges_" + date + ".json", { cache: "no-store" });
      // A missing slate file (e.g. a holiday with no refresh yet) shows a friendly empty state, not an error.
      state.cache[date] = res.ok ? normalizeSlate(await res.json(), date) : emptySlate(date, true);
    } catch {
      state.cache[date] = emptySlate(date, true);
    }
  }
  $("#loadingState").style.display = "none";
  renderAll();
}

function curData() {
  return state.cache[state.date];
}

function renderStats(d) {
  const up = state.upcomingOnly;
  const games = up ? d.games.filter((g) => g.status === "scheduled").length : d.games.length;
  const edges = up ? d.edges.filter((e) => e.status === "scheduled") : d.edges;
  const props = up ? d.props.filter((p) => p.status === "scheduled") : d.props;
  const arbs = up ? d.arbitrage.guaranteed.filter((a) => a.status === "scheduled") : d.arbitrage.guaranteed;

  $("#stGames").textContent = games;
  $("#stEdges").textContent = edges.length;
  $("#stTM").textContent = edges.filter((e) => e.is_trading_market).length;
  $("#stProps").textContent = props.length;
  $("#stArbs").textContent = arbs.length;
  $("#stUpdated").textContent = d.generated_at ? fmtUpdated(d.generated_at) : "—";
}

/* ---------- Playable pool / longshot rules ----------
   Top Picks (and Bankroll) = real, playable +EV bets only:
   no longshots (odds >= +250 or model win prob < 35%) and no unplayable heavy chalk (odds < -250).
   Longshots tab = undervalued underdogs at +250 or longer with positive EV. */
const LONGSHOT_MIN_ODDS = 250;
const HEAVY_CHALK_ODDS = -250;
const MIN_TOP_WIN_PROB = 0.35;

function amerOdds(e) {
  const p = Number(e && e.price);
  return Number.isFinite(p) && p !== 0 ? p : null;
}
function isLongshotOdds(e) {
  const p = amerOdds(e);
  return p != null && p >= LONGSHOT_MIN_ODDS;
}
function isPlayableTopPick(e) {
  const p = amerOdds(e);
  if (p != null && (p >= LONGSHOT_MIN_ODDS || p < HEAVY_CHALK_ODDS)) return false;
  if ((Number(e.win_prob) || 0) < MIN_TOP_WIN_PROB) return false;
  return Number(e.ev_pct) > 0;
}
function byConfidence(a, b) {
  return (Number(b.win_prob) || 0) - (Number(a.win_prob) || 0) || (Number(b.ev_pct) || 0) - (Number(a.ev_pct) || 0);
}
function byEv(a, b) {
  return (Number(b.ev_pct) || 0) - (Number(a.ev_pct) || 0) || (Number(b.win_prob) || 0) - (Number(a.win_prob) || 0);
}
function winPctText(e) {
  return Math.round((Number(e.win_prob) || 0) * 100) + "%";
}
// Keep any "giving them a N% win probability" in the blurb identical to the subtitle's rounded win prob
// (older cached data files wrote the un-adjusted model probability there).
function whyText(e, text) {
  const t = String(text == null ? (e && e.why) || "" : text);
  if (!e || e.win_prob == null) return t;
  return t.replace(/giving them an? \d+(?:\.\d+)?% win probability/g, "giving them a " + winPctText(e) + " win probability");
}

function marketPills(e) {
  const tags = (e && e.market_tags) || [];
  return tags.map((t) => {
    const cls = /Against|Injury Watch/.test(t) ? "badge-warn" : /Injury News/.test(t) ? "badge-injury" : /Sharp Money/.test(t) ? "badge-sharp" : "badge-steam";
    return '<span class="badge ' + cls + '">' + esc(t) + "</span>";
  }).join("");
}

function renderEdgeCard(e, opts) {
  opts = opts || {};
  const tmBadge = e.is_trading_market ? '<span class="badge badge-tm">Trading Mkt</span>' : "";
  const agreeBadge = e.agreement === "strong" ? '<span class="badge badge-agree">KP + Torvik Agree</span>' : "";
  const liveBadge = e.status !== "scheduled" ? '<span class="badge badge-live">' + esc(e.status) + "</span>" : "";
  const fairDisp = e.market.endsWith("ml") ? fmtAmer(e.fair_line) : (e.market.endsWith("spread") ? fmtSigned(e.fair_line) : Number(e.fair_line).toFixed(1));

  return (
    '<article class="card' + (opts.longshot ? " longshot-card" : "") + '">' +
      '<div class="card-top">' +
        '<div>' +
          '<div class="matchup-title">' + esc(e.matchup) + "</div>" +
          '<div class="tip-time">' + esc(fmtTip(e.start_ct)) + " · " + esc(e.market_label) + "</div>" +
        "</div>" +
        '<div class="badges">' +
          '<span class="badge badge-win">' + winPctText(e) + " Win</span>" +
          '<span class="badge badge-ev">+' + Number(e.ev_pct).toFixed(1) + "% EV</span>" +
          (opts.longshot ? '<span class="badge badge-long">🚀 Longshot</span>' : '<span class="badge badge-conf">' + esc(e.confidence) + "</span>") +
        "</div>" +
      "</div>" +
      '<div class="pick-row">' +
        '<div>' +
          '<div class="pick-main">' + esc(e.pick_label) + "</div>" +
          '<div class="pick-sub">Fair: <span class="mono">' + esc(fairDisp) + "</span> · Win Prob: <span class=\"mono\">" + Math.round(e.win_prob * 100) + "%</span></div>" +
        "</div>" +
        '<div class="pick-venue">' +
          '<div class="venue-name">' + esc(e.book) + "</div>" +
          '<div class="venue-price">' + esc(e.price_display) + "</div>" +
        "</div>" +
      "</div>" +
      '<p class="why-text">' + esc(whyText(e)) + "</p>" +
      '<div class="card-foot">' +
        '<div class="badges">' + tmBadge + agreeBadge + liveBadge + marketPills(e) + "</div>" +
        '<button class="btn-expand" data-open-game="' + esc(e.game_id) + '">See Full Breakdown →</button>' +
      "</div>" +
    "</article>"
  );
}

function renderTopTab(d) {
  const el = $("#tab-top");
  let html = "";

  // Mortal Lock Hero Card
  const ml = d.mortal_lock;
  if (ml && isUpcoming(ml)) {
    const factorsHtml = (ml.key_factors || [])
      .map((f) => "<li><strong>" + esc(f.headline) + ":</strong> " + esc(f.detail) + "</li>")
      .join("");
    const tmBadge = ml.is_trading_market ? ' <span class="badge badge-tm">Trading Mkt</span>' : "";
    const fairDisp = ml.market.endsWith("ml") ? fmtAmer(ml.fair_line) : (ml.market.endsWith("spread") ? fmtSigned(ml.fair_line) : Number(ml.fair_line).toFixed(1));
    html +=
      '<div class="mortal-lock">' +
        '<div class="ml-kicker">🔒 MORTAL LOCK OF THE DAY · ' + esc(ml.confidence) + " (" + ml.confidence_score + "/100)</div>" +
        '<div class="ml-grid">' +
          '<div>' +
            '<div class="ml-matchup">' + esc(ml.matchup) + " · " + esc(fmtTip(ml.start_ct)) + " · " + esc(ml.market_label) + "</div>" +
            '<div class="ml-pick">' + esc(ml.pick_label) + " @ " + esc(ml.book) + " " + esc(ml.price_display) + tmBadge + "</div>" +
            '<div class="badges" style="margin-bottom:10px">' +
              '<span class="badge badge-ev">+' + Number(ml.ev_pct).toFixed(1) + "% EV</span>" +
              '<span class="badge badge-agree">Model Fair: ' + esc(fairDisp) + "</span>" +
              '<span class="badge badge-win">' + winPctText(ml) + " Win</span>" +
              marketPills(ml) +
            "</div>" +
            '<p class="ml-thesis">' + esc(whyText(ml, ml.thesis)) + "</p>" +
            '<button class="btn-expand" data-open-game="' + esc(ml.game_id) + '">See Full KenPom + Torvik + Books Breakdown →</button>' +
          "</div>" +
          '<div class="ml-factors">' +
            "<h4>Top Matchup Factors</h4>" +
            "<ul>" + (factorsHtml || "<li>Both KenPom and Bart Torvik align strongly against market consensus.</li>") + "</ul>" +
          "</div>" +
        "</div>" +
      "</div>";
  }

  // Filter bar
  const filters = [
    ["all", "All Picks"],
    ["spread", "Spreads"],
    ["total", "Totals"],
    ["ml", "Moneylines"],
    ["h1", "1st Half"],
    ["tm", "Polymarket & Kalshi Best"],
  ];
  html += '<div class="toolbar"><div class="pills">';
  for (const [k, lbl] of filters) {
    html += '<button class="pill' + (state.topFilter === k ? " active" : "") + '" data-top-filter="' + k + '">' + lbl + "</button>";
  }
  html += "</div></div>";
  html +=
    '<div class="tab-intro">' +
      '<div class="tab-intro-title">Sorted by confidence · highest win probability first</div>' +
      '<div class="tab-intro-sub">Playable +EV bets only (odds between −250 and +250, model win chance 35%+). Undervalued underdogs at +250 or longer live in the 🚀 Longshots tab.</div>' +
    "</div>";

  let items = d.edges.filter(isUpcoming).filter(isPlayableTopPick);
  if (state.topFilter === "spread") items = items.filter((e) => e.market === "full_spread");
  else if (state.topFilter === "total") items = items.filter((e) => e.market === "full_total");
  else if (state.topFilter === "ml") items = items.filter((e) => e.market === "full_ml");
  else if (state.topFilter === "h1") items = items.filter((e) => e.period === "first_half");
  else if (state.topFilter === "tm") items = items.filter((e) => e.is_trading_market);

  if (!items.length) {
    html += '<div class="empty-state">No playable picks match this filter right now. Try toggling off "Upcoming Only" or switching dates.</div>';
  } else {
    items = items.slice().sort(byConfidence);
    html += '<div class="cards-grid">' + items.slice(0, 60).map((e) => renderEdgeCard(e)).join("") + "</div>";
  }
  el.innerHTML = html;
}

function longshotPool(d) {
  return d.edges
    .filter(isUpcoming)
    .filter((e) => isLongshotOdds(e) && Number(e.ev_pct) > 0)
    .sort(byEv);
}

function renderLongshotsTab(d) {
  const el = $("#tab-longshots");
  if (!el) return;
  const items = longshotPool(d);
  let html =
    '<div class="tab-intro longshot-callout">' +
      '<div class="tab-intro-title">🚀 Undervalued longshots · +250 or longer, sorted by +EV%</div>' +
      '<div class="tab-intro-sub">High-payout underdogs our model rates higher than the market. Low win rate, high upside — bet small fractions only, and expect to lose most of them.</div>' +
    "</div>";
  if (!items.length) {
    html += '<div class="empty-state">No undervalued longshots (+250 or longer with positive EV) right now. Check back after the next refresh.</div>';
  } else {
    html += '<div class="cards-grid">' + items.map((e) => renderEdgeCard(e, { longshot: true })).join("") + "</div>";
  }
  el.innerHTML = html;
}

function renderSlateTab(d) {
  const el = $("#tab-slate");
  const q = state.slateQuery.trim().toLowerCase();
  const games = d.games.filter((g) => {
    if (!isUpcoming(g)) return false;
    if (!q) return true;
    return (g.away.name || "").toLowerCase().includes(q) || (g.home.name || "").toLowerCase().includes(q) || ((g.away.odds_name || "") + " " + (g.home.odds_name || "")).toLowerCase().includes(q);
  });

  let html =
    '<div class="toolbar">' +
      '<input id="slateSearch" class="search-input" type="search" placeholder="Search team (e.g. Villanova, UConn)..." value="' + esc(state.slateQuery) + '" />' +
      '<span class="tip-time">' + games.length + " games shown</span>" +
    "</div>";

  if (!games.length) {
    html += '<div class="empty-state">No games match your filter.</div>';
  } else {
    html += '<div class="cards-grid">';
    for (const g of games) {
      const m = g.model;
      const fg = g.odds.full_game || {};
      const cons = fg.consensus || {};
      const fairSp = m ? fmtSigned(m.full_game.fair_spread_home) : "—";
      const fairTot = m ? Number(m.full_game.fair_total).toFixed(1) : "—";
      const mktSp = cons.spread && cons.spread.home != null ? fmtSigned(cons.spread.home) : "—";
      const mktTot = cons.total && cons.total.line != null ? Number(cons.total.line).toFixed(1) : "—";
      const kpA = g.away.kp_rank ? "#" + g.away.kp_rank : "";
      const kpH = g.home.kp_rank ? "#" + g.home.kp_rank : "";
      const nVenues = Object.keys(fg.books || {}).filter((b) => b !== "Consensus" && b !== "Open").length;
      const hasTM = (fg.books && (fg.books.Polymarket || fg.books.Kalshi));

      html +=
        '<article class="card">' +
          '<div class="card-top">' +
            '<div>' +
              '<div class="matchup-title">' + esc(kpA) + " " + esc(g.away.name) + " @ " + esc(kpH) + " " + esc(g.home.name) + "</div>" +
              (g.line_check && g.line_check.message ? '<div class="tip-time" style="color:#ffcc66;margin-top:6px">' + esc(g.line_check.message) + "</div>" : "") +
              '<div class="tip-time">' + esc(fmtTip(g.start_ct)) + (g.neutral_site ? " · Neutral" : "") + " · " + nVenues + " venues</div>" +
            "</div>" +
            '<div class="badges">' +
              (hasTM ? '<span class="badge badge-tm">Poly/Kalshi</span>' : "") +
              (g.line_check && g.line_check.flagged ? '<span class="badge badge-live">Line mismatch · excluded</span>' : "") +
              (g.status !== "scheduled" ? '<span class="badge badge-live">' + esc(g.status) + "</span>" : "") +
            "</div>" +
          "</div>" +
          '<div class="pick-row">' +
            '<div>' +
              '<div class="pick-sub">Home Spread (Model vs Mkt)</div>' +
              '<div class="pick-main mono">' + esc(fairSp) + ' <span style="color:var(--muted);font-size:.86rem">vs ' + esc(mktSp) + "</span></div>" +
            "</div>" +
            '<div class="pick-venue">' +
              '<div class="pick-sub">Total (Model vs Mkt)</div>' +
              '<div class="pick-main mono">' + esc(fairTot) + ' <span style="color:var(--muted);font-size:.86rem">vs ' + esc(mktTot) + "</span></div>" +
            "</div>" +
          "</div>" +
          '<div class="card-foot">' +
            '<span class="tip-time">' + (m && m.factors && m.factors[0] ? esc(m.factors[0].headline) : "Tap for KenPom + Torvik splits") + "</span>" +
            '<button class="btn-expand" data-open-game="' + esc(g.game_id) + '">Breakdown →</button>' +
          "</div>" +
        "</article>";
    }
    html += "</div>";
  }
  el.innerHTML = html;
}

function renderH1Tab(d) {
  const el = $("#tab-h1");
  const filters = [["all", "All 1H"], ["h1_spread", "1H Spreads"], ["h1_total", "1H Totals"], ["h1_ml", "1H Moneylines"]];
  let html = '<div class="toolbar"><div class="pills">';
  for (const [k, lbl] of filters) {
    html += '<button class="pill' + (state.h1Filter === k ? " active" : "") + '" data-h1-filter="' + k + '">' + lbl + "</button>";
  }
  html += "</div></div>";

  let items = d.edges.filter((e) => e.period === "first_half" && isUpcoming(e));
  if (state.h1Filter !== "all") items = items.filter((e) => e.market === state.h1Filter);

  if (!items.length) {
    html += '<div class="empty-state">No 1st-half lines posted yet for this slate (books usually release 1H lines on game morning).</div>';
  } else {
    html += '<div class="cards-grid">' + items.map(renderEdgeCard).join("") + "</div>";
  }
  el.innerHTML = html;
}

function renderPropsTab(d) {
  const el = $("#tab-props");
  const filters = [["all", "All Props"], ["points", "Points"], ["rebounds", "Rebounds"], ["assists", "Assists"], ["threes", "3-Pointers"]];
  let html = '<div class="toolbar"><div class="pills">';
  for (const [k, lbl] of filters) {
    html += '<button class="pill' + (state.propFilter === k ? " active" : "") + '" data-prop-filter="' + k + '">' + lbl + "</button>";
  }
  html += "</div></div>";

  let items = d.props.filter(isUpcoming);
  if (state.propFilter !== "all") items = items.filter((p) => p.stat === state.propFilter);

  if (!items.length) {
    html += '<div class="empty-state">No player props available for this filter yet.</div>';
  } else {
    html += '<div class="cards-grid">';
    for (const p of items.slice(0, 60)) {
      const sideLabel = p.side === "over" ? "OVER" : "UNDER";
      const logsHtml = (p.recent_logs || [])
        .map((l) => '<span class="badge badge-mkt">' + esc(l.val) + "</span>")
        .join(" ");
      html +=
        '<article class="card">' +
          '<div class="card-top">' +
            '<div>' +
              '<div class="matchup-title">' + esc(p.player) + ' <span style="color:var(--muted);font-weight:500">(' + esc(p.team) + ")</span></div>" +
              '<div class="tip-time">' + esc(p.matchup) + " · " + esc(fmtTip(p.start_ct)) + "</div>" +
            "</div>" +
            '<div class="badges">' +
              '<span class="badge badge-ev">+' + Number(p.ev_pct).toFixed(1) + "% EV</span>" +
              '<span class="badge badge-conf">' + esc(p.confidence) + "</span>" +
            "</div>" +
          "</div>" +
          '<div class="pick-row">' +
            '<div>' +
              '<div class="pick-main">' + sideLabel + " " + p.line + " " + esc(p.stat_label) + "</div>" +
              '<div class="pick-sub">Proj: <span class="mono" style="color:var(--cyan)">' + p.proj + "</span> · Avg: <span class=\"mono\">" + p.season_avg + "</span> · L5: <span class=\"mono\">" + p.l5_avg + "</span></div>" +
            "</div>" +
            '<div class="pick-venue">' +
              '<div class="venue-name">' + esc(p.book) + "</div>" +
              '<div class="venue-price">' + esc(p.price_display) + "</div>" +
            "</div>" +
          "</div>" +
          '<p class="why-text">' + esc(p.why) + "</p>" +
          '<div class="card-foot">' +
            '<div class="badges"><span class="badge badge-agree">' + esc(p.hit_rate) + "</span> " + logsHtml + "</div>" +
            '<button class="btn-expand" data-open-game="' + esc(p.game_id) + '">Game →</button>' +
          "</div>" +
        "</article>";
    }
    html += "</div>";
  }
  el.innerHTML = html;
}

function renderArbTab(d) {
  const el = $("#tab-arb");
  const bk = Math.max(10, Number(state.bankroll) || 100);
  const scale = bk / 100.0;

  const arbs = d.arbitrage.guaranteed.filter(isUpcoming);
  const mids = d.arbitrage.middles.filter(isUpcoming);
  const gaps = d.arbitrage.line_gaps.filter(isUpcoming);

  let html =
    '<div class="arb-header">' +
      '<div>' +
        '<div style="font-weight:700;font-size:1rem">⚡ Cross-Market Arbitrage &amp; Line Discrepancy Scanner</div>' +
        '<div class="tip-time">Scans DraftKings, FanDuel, BetMGM, Caesars, BetRivers, bet365, Hard Rock, Fanatics + Polymarket &amp; Kalshi</div>' +
      "</div>" +
      '<label style="display:flex;align-items:center;gap:8px;font-size:.84rem;font-weight:600">' +
        'Bankroll ($): <input id="bankrollInput" class="bankroll-input mono" type="number" min="10" step="10" value="' + bk + '" style="width:110px" />' +
      "</label>" +
    "</div>";

  // 1. Guaranteed Arbitrage
  html += '<h3 class="section-h">🟢 Guaranteed Arbitrage <span class="badge badge-ev">' + arbs.length + "</span></h3>";
  if (!arbs.length) {
    html += '<div class="empty-state">No risk-free guaranteed arbs open right now for this date. Check Middles &amp; Line Gaps below!</div>';
  } else {
    html += '<div class="cards-grid">';
    for (const a of arbs) {
      const stakeA = (a.leg_a.stake_100 * scale).toFixed(2);
      const stakeB = (a.leg_b.stake_100 * scale).toFixed(2);
      const profit = (a.profit_per_100 * scale).toFixed(2);
      html +=
        '<article class="arb-card">' +
          '<div class="card-top">' +
            '<div>' +
              '<div class="matchup-title">' + esc(a.matchup) + "</div>" +
              '<div class="tip-time">' + esc(a.market) + " · " + esc(fmtTip(a.start_ct)) + "</div>" +
            "</div>" +
            '<div class="badges">' +
              '<span class="badge badge-ev">+' + Number(a.roi_pct).toFixed(2) + "% ROI</span>" +
              (a.includes_trading_market ? '<span class="badge badge-tm">Poly/Kalshi</span>' : "") +
            "</div>" +
          "</div>" +
          '<div class="arb-legs">' +
            '<div class="arb-leg">' +
              '<div class="arb-leg-lbl">' + esc(a.leg_a.label) + "</div>" +
              '<div class="arb-leg-book">' + esc(a.leg_a.book) + " · " + esc(a.leg_a.price_display) + "</div>" +
              '<div class="arb-stake">Bet $' + stakeA + "</div>" +
            "</div>" +
            '<div class="arb-leg">' +
              '<div class="arb-leg-lbl">' + esc(a.leg_b.label) + "</div>" +
              '<div class="arb-leg-book">' + esc(a.leg_b.book) + " · " + esc(a.leg_b.price_display) + "</div>" +
              '<div class="arb-stake">Bet $' + stakeB + "</div>" +
            "</div>" +
          "</div>" +
          '<div class="card-foot">' +
            '<span class="mono" style="color:var(--green);font-weight:700;font-size:.86rem">Guaranteed Profit: +$' + profit + " on $" + bk.toFixed(0) + "</span>" +
            '<button class="btn-expand" data-open-game="' + esc(a.game_id) + '">All Books →</button>' +
          "</div>" +
        "</article>";
    }
    html += "</div>";
  }

  // 2. Middles
  html += '<h3 class="section-h">🎯 Cross-Venue Middles <span class="badge badge-agree">' + mids.length + "</span></h3>";
  if (!mids.length) {
    html += '<div class="empty-state">No middles found on this slate.</div>';
  } else {
    html += '<div class="cards-grid">';
    for (const m of mids.slice(0, 24)) {
      html +=
        '<article class="card">' +
          '<div class="card-top">' +
            '<div>' +
              '<div class="matchup-title">' + esc(m.matchup) + "</div>" +
              '<div class="tip-time">' + esc(m.market) + " · " + esc(fmtTip(m.start_ct)) + "</div>" +
            "</div>" +
            '<div class="badges">' +
              '<span class="badge badge-conf">' + m.window_pts + " pt window</span>" +
              (m.includes_trading_market ? '<span class="badge badge-tm">Poly/Kalshi</span>' : "") +
            "</div>" +
          "</div>" +
          '<div class="arb-legs">' +
            '<div class="arb-leg"><div class="arb-leg-lbl">' + esc(m.leg_a.label) + '</div><div class="arb-leg-book">' + esc(m.leg_a.book) + " · " + esc(m.leg_a.price_display) + "</div></div>" +
            '<div class="arb-leg"><div class="arb-leg-lbl">' + esc(m.leg_b.label) + '</div><div class="arb-leg-book">' + esc(m.leg_b.book) + " · " + esc(m.leg_b.price_display) + "</div></div>" +
          "</div>" +
          '<div class="card-foot"><span class="tip-time">Hit both sides if result lands inside the window</span><button class="btn-expand" data-open-game="' + esc(m.game_id) + '">Books →</button></div>' +
        "</article>";
    }
    html += "</div>";
  }

  // 3. Biggest Line & Trading-Market Discrepancies
  html += '<h3 class="section-h">📊 Biggest Line &amp; Trading-Market Discrepancies <span class="badge badge-mkt">' + gaps.length + "</span></h3>";
  if (gaps.length) {
    html += '<div class="cards-grid">';
    for (const g of gaps.slice(0, 24)) {
      html +=
        '<article class="card">' +
          '<div class="card-top">' +
            '<div>' +
              '<div class="matchup-title">' + esc(g.matchup) + "</div>" +
              '<div class="tip-time">' + esc(g.market) + " · " + esc(fmtTip(g.start_ct)) + "</div>" +
            "</div>" +
            '<div class="badges">' +
              '<span class="badge badge-agree">' + esc(g.gap_label) + "</span>" +
              (g.includes_trading_market ? '<span class="badge badge-tm">Poly/Kalshi</span>' : "") +
            "</div>" +
          "</div>" +
          '<p class="why-text">' + esc(g.summary) + "</p>" +
          '<div class="card-foot"><span class="tip-time">Shop best number at ' + esc(g.best_venue) + '</span><button class="btn-expand" data-open-game="' + esc(g.game_id) + '">Compare →</button></div>' +
        "</article>";
    }
    html += "</div>";
  }

  el.innerHTML = html;
}

/* Breakdown Drawer */
function compRow(label, aVal, hVal, lowerIsBetter) {
  if (aVal == null && hVal == null) return "";
  const a = Number(aVal || 0);
  const h = Number(hVal || 0);
  const sum = Math.abs(a) + Math.abs(h) || 1;
  const pctA = Math.max(15, Math.min(85, Math.round((Math.abs(a) / sum) * 100)));
  const aBetter = lowerIsBetter ? a < h : a > h;
  const hBetter = lowerIsBetter ? h < a : h > a;
  return (
    '<div class="comp-row">' +
      '<div class="comp-val" style="color:' + (aBetter ? "var(--cyan)" : "var(--text)") + '">' + (aVal != null ? Number(aVal).toFixed(1) : "—") + "</div>" +
      '<div class="comp-mid">' +
        '<div class="comp-lbl">' + esc(label) + "</div>" +
        '<div class="comp-bar"><div class="comp-bar-a" style="width:' + pctA + '%"></div><div class="comp-bar-h" style="width:' + (100 - pctA) + '%"></div></div>' +
      "</div>" +
      '<div class="comp-val right" style="color:' + (hBetter ? "var(--orange)" : "var(--text)") + '">' + (hVal != null ? Number(hVal).toFixed(1) : "—") + "</div>" +
    "</div>"
  );
}


/* ===================== Market & Line Movement ===================== */
function fmtLineNum(v, signed) {
  if (v == null || v === "") return "—";
  const n = Number(v);
  if (Number.isNaN(n)) return "—";
  return signed ? (n > 0 ? "+" + n : String(n)) : String(n);
}
function moveArrow(delta, unit, towardLabelPos, towardLabelNeg) {
  if (delta == null) return '<span class="mv-flat">—</span>';
  const n = Number(delta);
  if (Math.abs(n) < 0.01) return '<span class="mv-flat">no move</span>';
  const who = n > 0 ? towardLabelPos : towardLabelNeg;
  return '<span class="' + (Math.abs(n) >= (unit === "pp" ? 3 : unit === "total" ? 2.5 : 1.5) ? "mv-big" : "mv-small") + '">' +
    (n > 0 ? "+" : "−") + Math.abs(n).toFixed(1) + (unit === "pp" ? " pp" : "") + (who ? " " + esc(who) : "") + "</span>";
}
function splitBar(label, sp) {
  if (!sp || sp.tickets == null || sp.money == null) {
    return '<div class="split-row"><span class="split-lbl">' + esc(label) + '</span><span class="split-na">No public split data</span></div>';
  }
  const t = Math.round(sp.tickets), m = Math.round(sp.money);
  const gap = m - t;
  const note = gap >= 10 && m >= 50 ? '<span class="split-note sharp">🦈 money > tickets</span>' : gap <= -10 && t >= 50 ? '<span class="split-note pub">public-heavy</span>' : "";
  return '<div class="split-row"><span class="split-lbl">' + esc(label) + '</span>' +
    '<span class="split-val"><span class="mono">' + t + '%</span> tickets · <span class="mono">' + m + '%</span> money</span>' + note + "</div>";
}
function renderMarketSection(d, g) {
  const mk = g.market;
  if (!mk || !mk.available) {
    return '<div class="mkt-move"><h4>📈 Market &amp; Line Movement</h4><div class="mm-empty">Line-movement data not available for this game.</div></div>';
  }
  const fg = mk.full_game, h1 = mk.first_half;
  const home = g.home.name, away = g.away.name;
  let html = '<div class="mkt-move"><div class="mm-head"><h4>📈 Market &amp; Line Movement</h4>' +
    (mk.late_window ? '<span class="badge badge-steam">Late window · ' + Math.max(0, mk.minutes_to_tip) + " min to tip</span>" : "") + "</div>";

  const rows = [];
  const addRows = (per, label) => {
    if (!per || !per.open || !per.consensus) return;
    const o = per.open, c = per.consensus, mv = per.movement || {};
    if (o.spread_home != null || c.spread_home != null) {
      rows.push("<tr><td>" + label + " Spread</td><td>" + esc(home) + " " + fmtLineNum(o.spread_home, true) + "</td><td>" + esc(home) + " " + fmtLineNum(c.spread_home, true) + "</td><td>" +
        moveArrow(mv.spread_move_home != null ? -mv.spread_move_home : null, "pts", "→ " + home, "→ " + away) + "</td></tr>");
    }
    if (o.total != null || c.total != null) {
      rows.push("<tr><td>" + label + " Total</td><td>" + fmtLineNum(o.total) + "</td><td>" + fmtLineNum(c.total) + "</td><td>" +
        moveArrow(mv.total_move, "total", "↑ Over", "↓ Under") + "</td></tr>");
    }
    if (o.ml_home != null || c.ml_home != null) {
      const f = (x) => (x == null ? "—" : (Number(x) > 0 ? "+" : "") + Math.round(Number(x)));
      rows.push("<tr><td>" + label + " ML</td><td>" + esc(home) + " " + f(o.ml_home) + "</td><td>" + esc(home) + " " + f(c.ml_home) + "</td><td>" +
        moveArrow(mv.ml_prob_move_home, "pp", "→ " + home, "→ " + away) + "</td></tr>");
    }
  };
  addRows(fg, "FG");
  addRows(h1, "1H");
  if (rows.length) {
    html += '<table class="odds-table mm-table"><thead><tr><th>Market</th><th>Open</th><th>Current consensus</th><th>Move</th></tr></thead><tbody>' + rows.join("") + "</tbody></table>";
  } else {
    html += '<div class="mm-empty">Open/consensus lines not posted for this game.</div>';
  }

  // Public betting splits (Action Network consensus)
  const sp = fg && fg.splits;
  if (sp) {
    html += '<div class="mm-sub">Public betting splits <span>(Action Network' + (mk.num_bets ? " · " + Number(mk.num_bets).toLocaleString() + " bets tracked" : "") + ")</span></div>";
    html += '<div class="split-list">' +
      splitBar(home + " spread", sp.spread_home) +
      splitBar(away + " spread", sp.spread_away) +
      splitBar("Over", sp.over) +
      splitBar("Under", sp.under) +
      splitBar(home + " ML", sp.ml_home) +
      splitBar(away + " ML", sp.ml_away) +
      "</div>";
  }

  // Injuries
  const inj = mk.injuries || {};
  const injItems = [];
  for (const sideKey of ["away", "home"]) {
    for (const it of inj[sideKey] || []) {
      injItems.push('<li><strong>' + esc(g[sideKey].name) + ":</strong> " + esc(it.player) + (it.position ? " (" + esc(it.position) + ")" : "") +
        " — " + esc(it.status || "Listed") + (it.detail ? " · " + esc(it.detail) : "") + ' <span class="mm-src">' + esc(it.source || "") + "</span></li>");
    }
  }
  html += '<div class="mm-sub">Injury report</div>';
  if (injItems.length) {
    html += '<ul class="mm-inj">' + injItems.join("") + "</ul>";
  } else {
    html += '<div class="mm-empty">No injuries listed for either team in the public RotoWire report.</div>';
  }

  // How the market adjusted our picks in this game
  const picks = (d.edges || []).filter((e) => e.game_id === g.game_id && e.market_info);
  if (picks.length) {
    html += '<div class="mm-sub">How the market affected our picks</div><ul class="mm-adj">';
    for (const e of picks) {
      const mi = e.market_info;
      const changed = mi.base_win_prob != null && Math.round(mi.base_win_prob * 100) !== Math.round(e.win_prob * 100);
      html += "<li>" + marketPills(e) + " <strong>" + esc(e.pick_label) + "</strong>" +
        (changed ? ' <span class="mono">(' + Math.round(mi.base_win_prob * 100) + "% → " + Math.round(e.win_prob * 100) + "%)</span>" : "") +
        "<br>" + esc(mi.explanation || "") + "</li>";
    }
    html += "</ul>";
  }
  if (mk.signals_fetched_at) html += '<div class="mm-src-line">Market data as of ' + esc(fmtTip(mk.signals_fetched_at)) + "</div>";
  html += "</div>";
  return html;
}

function openDrawer(gameId) {
  const d = curData();
  const g = d.games.find((x) => x.game_id === gameId);
  if (!g) return;
  state.drawerGameId = gameId;

  $("#drawerMeta").textContent = fmtTip(g.start_ct) + (g.venue ? " · " + g.venue : "") + (g.neutral_site ? " (Neutral)" : "");
  $("#drawerTitle").textContent = g.away.name + " @ " + g.home.name;

  const m = g.model;
  const a = g.away;
  const h = g.home;
  const per = state.drawerPeriod;
  const oddPer = (g.odds && g.odds[per]) || {};
  const books = oddPer.books || {};
  const best = oddPer.best || {};

  let html = "";
  if (g.line_check && g.line_check.message) {
    html += '<div class="empty-state" style="color:#ffcc66">' + esc(g.line_check.message) + "</div>";
  }

  // Model summary boxes
  if (m) {
    const kpSp = m.kenpom_spread_home != null ? h.name + " " + fmtSigned(m.kenpom_spread_home) : "—";
    const tvSp = m.torvik_spread_home != null ? h.name + " " + fmtSigned(m.torvik_spread_home) : "—";
    html +=
      '<div class="model-boxes">' +
        '<div class="model-box"><div class="k">Blended Fair</div><div class="v" style="color:var(--green)">' + esc(h.name) + " " + fmtSigned(m.full_game.fair_spread_home) + '</div><div class="tip-time">O/U ' + m.full_game.fair_total + " · " + m.proj_tempo + " poss</div></div>" +
        '<div class="model-box"><div class="k">KenPom FanMatch</div><div class="v">' + esc(kpSp) + '</div><div class="tip-time">O/U ' + (m.kenpom_total != null ? m.kenpom_total : "—") + "</div></div>" +
        '<div class="model-box"><div class="k">Bart Torvik</div><div class="v">' + esc(tvSp) + '</div><div class="tip-time">O/U ' + (m.torvik_total != null ? m.torvik_total : "—") + "</div></div>" +
      "</div>";
  }

  // Matchup Factors
  if (m && m.factors && m.factors.length) {
    html += '<div class="ml-factors"><h4>Key Matchup Edges</h4><ul>' +
      m.factors.slice(0, 5).map((f) => "<li><strong>" + esc(f.headline) + ":</strong> " + esc(f.detail) + "</li>").join("") +
      "</ul></div>";
  }

  // Head-to-Head Comparison Bars
  html +=
    '<div>' +
      '<div style="display:flex;justify-content:space-between;font-weight:700;font-size:.86rem;margin-bottom:10px">' +
        '<span style="color:var(--cyan)">' + esc(a.name) + (a.kp_rank ? " (KP #" + a.kp_rank + " / TV #" + a.tv_rank + ")" : "") + "</span>" +
        '<span style="color:var(--orange)">' + esc(h.name) + (h.kp_rank ? " (KP #" + h.kp_rank + " / TV #" + h.tv_rank + ")" : "") + "</span>" +
      "</div>" +
      '<div class="comp-list">' +
        compRow("Adj. Offense (KP+TV)", a.adjo, h.adjo, false) +
        compRow("Adj. Defense (lower=better)", a.adjd, h.adjd, true) +
        compRow("3PT Shooting %", a.fg3_pct, h.fg3_pct, false) +
        compRow("3PT Defense % (lower=better)", a.fg3_pct_d, h.fg3_pct_d, true) +
        compRow("2PT Shooting %", a.fg2_pct, h.fg2_pct, false) +
        compRow("2PT Defense % (lower=better)", a.fg2_pct_d, h.fg2_pct_d, true) +
        compRow("Off. Rebound %", a.orb, h.orb, false) +
        compRow("Turnover % (lower=better)", a.tov, h.tov, true) +
        compRow("Free-Throw Rate", a.ftr, h.ftr, false) +
        compRow("Adj. Tempo", a.adjt, h.adjt, false) +
        compRow("Avg Height (in)", a.height, h.height, false) +
        compRow("Experience (yrs)", a.experience, h.experience, false) +
        compRow("Last-5 Adj. Margin", a.last5_margin, h.last5_margin, false) +
      "</div>" +
    "</div>";

  // Market & Line Movement (open -> consensus, public splits, injuries, model adjustment)
  html += renderMarketSection(d, g);

  // Multi-Book + Polymarket/Kalshi Line Shopping Table
  const venueNames = Object.keys(books).sort((x, y) => {
    const order = ["DraftKings", "FanDuel", "BetMGM", "Caesars", "BetRivers", "bet365", "Hard Rock", "Fanatics", "Polymarket", "Kalshi", "Consensus", "Open"];
    return (order.indexOf(x) === -1 ? 99 : order.indexOf(x)) - (order.indexOf(y) === -1 ? 99 : order.indexOf(y));
  });

  html +=
    '<div>' +
      '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">' +
        '<h4 style="font-size:.9rem">Multi-Book + Trading Market Lines</h4>' +
        '<div class="seg-toggle">' +
          '<button class="seg-btn' + (per === "full_game" ? " active" : "") + '" data-drawer-per="full_game">Full Game</button>' +
          '<button class="seg-btn' + (per === "first_half" ? " active" : "") + '" data-drawer-per="first_half">1st Half</button>' +
        "</div>" +
      "</div>" +
      '<table class="odds-table"><thead><tr><th>Venue</th><th>Home Spread</th><th>Total (O/U)</th><th>Away ML</th><th>Home ML</th></tr></thead><tbody>';

  for (const vn of venueNames) {
    const v = books[vn];
    const isTM = v.is_trading_market;
    const sp = v.spread;
    const tot = v.total;
    const ml = v.moneyline;
    const spTxt = sp && sp.home != null ? fmtSigned(sp.home) + " (" + (isTM && sp.home_cents != null ? Math.round(sp.home_cents) + "¢" : fmtAmer(sp.home_price)) + ")" : "—";
    const totTxt = tot && tot.line != null ? Number(tot.line).toFixed(1) + " (" + (isTM && tot.over_cents != null ? Math.round(tot.over_cents) + "¢" : fmtAmer(tot.over_price)) + ")" : "—";
    const aMlTxt = ml && ml.away != null ? (isTM && ml.away_cents != null ? Math.round(ml.away_cents) + "¢ / " + fmtAmer(ml.away) : fmtAmer(ml.away)) : "—";
    const hMlTxt = ml && ml.home != null ? (isTM && ml.home_cents != null ? Math.round(ml.home_cents) + "¢ / " + fmtAmer(ml.home) : fmtAmer(ml.home)) : "—";

    const spBest = best.spread_home && best.spread_home.book === vn ? " best-cell" : "";
    const totBest = (best.total_over && best.total_over.book === vn) || (best.total_under && best.total_under.book === vn) ? " best-cell" : "";
    const aMlBest = best.ml_away && best.ml_away.book === vn ? " best-cell" : "";
    const hMlBest = best.ml_home && best.ml_home.book === vn ? " best-cell" : "";

    html +=
      "<tr>" +
        '<td class="venue-col">' + esc(vn) + (isTM ? ' <span class="badge badge-tm" style="font-size:.62rem;padding:1px 5px">MKT</span>' : "") + "</td>" +
        '<td class="' + spBest + '">' + esc(spTxt) + "</td>" +
        '<td class="' + totBest + '">' + esc(totTxt) + "</td>" +
        '<td class="' + aMlBest + '">' + esc(aMlTxt) + "</td>" +
        '<td class="' + hMlBest + '">' + esc(hMlTxt) + "</td>" +
      "</tr>";
  }
  html += "</tbody></table></div>";

  $("#drawerBody").innerHTML = html;
  $("#drawerOverlay").classList.add("open");
  $("#drawerOverlay").setAttribute("aria-hidden", "false");
}

function closeDrawer() {
  $("#drawerOverlay").classList.remove("open");
  $("#drawerOverlay").setAttribute("aria-hidden", "true");
}


/* ===================== Track Record ===================== */
function lsGet(key, fallback) {
  try { const v = localStorage.getItem(key); return v == null ? fallback : JSON.parse(v); } catch { return fallback; }
}
function lsSet(key, val) {
  try { localStorage.setItem(key, JSON.stringify(val)); } catch { /* private mode */ }
}

async function loadHistory(force) {
  if (state.history && !force) return state.history;
  try {
    const res = await fetch("./data/pick_history.json", { cache: "no-store" });
    state.history = res.ok ? await res.json() : { picks: [], error: true };
  } catch {
    state.history = { picks: [], error: true };
  }
  return state.history;
}

function oneLine(t) {
  const s = String(t || "").trim();
  const m = s.match(/^.*?[.!?](?=\s|$)/);
  return m ? m[0] : s;
}

function fmtDateLabel(d) {
  if (!d) return "";
  const p = String(d).split("-").map(Number);
  const dt = new Date(Date.UTC(p[0], p[1] - 1, p[2], 12));
  return dt.toLocaleDateString("en-US", { weekday: "short", month: "short", day: "numeric", timeZone: "UTC" });
}

function fmtUnits(u, signed) {
  if (u == null || Number.isNaN(Number(u))) return "—";
  const v = Number(u);
  const s = Math.abs(v).toFixed(2) + "u";
  if (v > 0) return "+" + s;
  if (v < 0) return "−" + s;
  return signed ? "0.00u" : s;
}

function fmtPct(v, signed) {
  if (v == null || Number.isNaN(Number(v))) return "—";
  const n = Number(v);
  return (signed && n > 0 ? "+" : "") + n.toFixed(1) + "%";
}

function recSummary(picks) {
  const w = picks.filter((p) => p.status === "win").length;
  const l = picks.filter((p) => p.status === "loss").length;
  const pu = picks.filter((p) => p.status === "push").length;
  const pend = picks.filter((p) => p.status === "pending" || p.status === "live").length;
  const graded = picks.filter((p) => ["win", "loss", "push"].includes(p.status));
  const units = graded.reduce((s, p) => s + (Number(p.units_profit) || 0), 0);
  const risked = graded.reduce((s, p) => s + (Number(p.units_risked) || 1), 0);
  return { wins: w, losses: l, pushes: pu, pending: pend, win_pct: w + l ? (100 * w) / (w + l) : null, units, roi_pct: risked ? (100 * units) / risked : null };
}

function recordStr(s) {
  return s.wins + "–" + s.losses + (s.pushes ? "–" + s.pushes : "");
}

function statusPill(st) {
  const map = { win: "WIN", loss: "LOSS", push: "PUSH", live: "LIVE", pending: "PENDING", void: "VOID" };
  const k = map[st] ? st : "pending";
  return '<span class="status-pill sp-' + k + '">' + map[k] + "</span>";
}

function priceText(p) {
  if (p.price_display) return p.price_display;
  return fmtAmer(p.price);
}

function fairText(p) {
  if (p.fair_line == null) return "—";
  const m = String(p.market || "");
  if (m.endsWith("ml")) return fmtAmer(p.fair_line);
  if (m.endsWith("spread")) return fmtSigned(p.fair_line);
  return Number(p.fair_line).toFixed(1);
}

function scoreText(p) {
  const isH1 = String(p.market || "").startsWith("h1_");
  if (isH1 && p.h1_away_score != null && p.h1_home_score != null) {
    const fin = p.status === "win" || p.status === "loss" || p.status === "push";
    return (fin ? "1H Final " : "1H ") + esc(p.away) + " " + p.h1_away_score + "–" + p.h1_home_score + " " + esc(p.home);
  }
  if (p.final_away_score != null && p.final_home_score != null && p.status !== "pending") {
    const fin = ["win", "loss", "push"].includes(p.status) && !isH1;
    return (fin ? "Final " : p.status === "live" ? "Live " : "") + esc(p.away) + " " + p.final_away_score + "–" + p.final_home_score + " " + esc(p.home);
  }
  return "";
}

function fmtClv(v) {
  if (v == null || Number.isNaN(Number(v))) return "—";
  const n = Number(v);
  return (n > 0 ? "+" : n < 0 ? "−" : "") + Math.abs(n).toFixed(1) + "% CLV";
}
function clvPill(p) {
  if (p.clv_final && p.clv_pct != null) {
    const cls = p.clv_pct > 0 ? "clv-pos" : p.clv_pct < 0 ? "clv-neg" : "clv-flat";
    return '<span class="clv-pill ' + cls + '" title="Closing consensus: ' + esc(p.closing_text || "") + '">' + fmtClv(p.clv_pct) + "</span>";
  }
  const snap = p.closing_snapshot;
  if (snap && p.status === "pending") {
    const imp = amerToImplied(p.price);
    if (imp != null && snap.novig_prob != null) {
      const v = (snap.novig_prob - imp) * 100;
      return '<span class="clv-pill clv-track" title="Tracking: latest consensus ' + esc(snap.text || "") + ' vs locked price; becomes final CLV at tip-off">' + fmtClv(v).replace(" CLV", "") + " vs now</span>";
    }
  }
  return "";
}
function amerToImplied(a) {
  const n = Number(a);
  if (!n) return null;
  return n > 0 ? 100 / (n + 100) : -n / (-n + 100);
}

function renderRecCard(p) {
  const graded = ["win", "loss", "push"].includes(p.status);
  const units = p.status === "void" ? "0.00u" : graded ? fmtUnits(p.units_profit, true) : p.status === "live" ? "1.00u live" : "1.00u risk";
  const ucls = graded ? (p.units_profit > 0 ? " pos" : p.units_profit < 0 ? " neg" : "") : "";
  const lockBadge = p.is_mortal_lock ? '<span class="badge badge-lock">🔒 Mortal Lock</span>' : (p.top10_rank ? '<span class="badge badge-mkt">Top #' + p.top10_rank + "</span>" : "");
  const score = scoreText(p);
  return (
    '<article class="rec-card st-' + esc(p.status) + (p.is_mortal_lock ? " rec-ml" : "") + '">' +
      '<div>' +
        '<div class="rec-matchup">' + esc(p.matchup) + "</div>" +
        '<div class="rec-meta">' + esc(fmtTip(p.start_ct)) + " · " + esc(p.market_label || p.market) + "</div>" +
        '<div class="badges" style="margin-top:6px">' + lockBadge + (p.grade ? '<span class="badge badge-conf">' + esc(p.grade) + "</span>" : "") + "</div>" +
      "</div>" +
      '<div class="rec-mid">' +
        '<div class="rec-pick">' + esc(p.pick_label) + "</div>" +
        '<div class="rec-venue">' + esc(p.venue) + " · " + esc(priceText(p)) + (p.is_trading_market ? " · Trading Mkt" : "") + "</div>" +
        '<div class="rec-meta">Model fair: <span class="mono">' + esc(fairText(p)) + "</span>" + (p.ev_pct != null ? ' · <span class="mono pos">+' + Number(p.ev_pct).toFixed(1) + "% EV</span>" : "") + "</div>" +
      "</div>" +
      '<div class="rec-right">' +
        statusPill(p.status) +
        clvPill(p) +
        (score ? '<div class="rec-score">' + score + "</div>" : "") +
        '<div class="rec-units' + ucls + '">' + units + "</div>" +
      "</div>" +
      (p.why ? '<p class="rec-why">' + esc(oneLine(p.why)) + "</p>" : "") +
    "</article>"
  );
}

function renderRecordTab() {
  const el = $("#tab-record");
  if (!el) return;
  const h = state.history;
  if (!h) { el.innerHTML = '<div class="loading-box">Loading track record...</div>'; return; }
  const picks = h.picks || [];
  const ov = recSummary(picks);
  const ml = recSummary(picks.filter((p) => p.is_mortal_lock));

  let html =
    '<div class="rec-head"><div>' +
      '<div class="rec-title">📈 Track <span>Record</span></div>' +
      '<div class="rec-sub">Every day\'s Mortal Lock + Top 10 picks, locked before tip-off · 1 unit flat per pick' +
        (h.updated_at ? " · Updated " + esc(fmtTip(h.updated_at)) : "") + "</div>" +
    "</div></div>";

  const ucls = ov.units > 0 ? " pos" : ov.units < 0 ? " neg" : "";
  const rcls = ov.roi_pct > 0 ? " pos" : ov.roi_pct < 0 ? " neg" : "";
  html +=
    '<div class="kpi-grid">' +
      '<div class="kpi"><div class="kpi-k">Overall Record</div><div class="kpi-v">' + recordStr(ov) + "</div>" +
        '<div class="kpi-s">' + ov.pending + " pending · Win " + fmtPct(ov.win_pct) + "</div></div>" +
      '<div class="kpi kpi-orange"><div class="kpi-k">🔒 Mortal Locks</div><div class="kpi-v">' + recordStr(ml) + "</div>" +
        '<div class="kpi-s">' + ml.pending + " pending · Win " + fmtPct(ml.win_pct) + " · " + fmtUnits(ml.units, true) + "</div></div>" +
      '<div class="kpi"><div class="kpi-k">Net Units</div><div class="kpi-v' + ucls + '">' + fmtUnits(ov.units, true) + "</div>" +
        '<div class="kpi-s">Flat 1u per pick at locked odds</div></div>' +
      '<div class="kpi"><div class="kpi-k">ROI</div><div class="kpi-v' + rcls + '">' + fmtPct(ov.roi_pct, true) + "</div>" +
        '<div class="kpi-s">Net units ÷ units risked</div></div>' +
    "</div>";

  const clv = h.clv || null;
  const clvAvg = clv && clv.avg_clv_pct != null ? clv.avg_clv_pct : null;
  html +=
    '<div class="clv-strip">' +
      '<div class="clv-item"><span class="kpi-k">Avg CLV</span><span class="clv-v ' + (clvAvg > 0 ? "pos" : clvAvg < 0 ? "neg" : "") + '">' + (clvAvg != null ? fmtClv(clvAvg) : "—") + "</span></div>" +
      '<div class="clv-item"><span class="kpi-k">Beat Close</span><span class="clv-v">' + (clv && clv.beat_close_pct != null ? fmtPct(clv.beat_close_pct) : "—") + "</span></div>" +
      '<div class="clv-note">' + (clv && clv.count ? clv.count + " pick" + (clv.count === 1 ? "" : "s") + " with a closing line" : "CLV tracking started Dec 22 · closing lines are captured at tip-off") +
        (clv && clv.tracking_pre_tip ? " · " + clv.tracking_pre_tip + " tracking pre-tip" : "") + "</div>" +
    "</div>";

  const mkts = [
    ["Spread", picks.filter((p) => p.market === "full_spread")],
    ["Total", picks.filter((p) => p.market === "full_total")],
    ["Moneyline", picks.filter((p) => p.market === "full_ml")],
    ["1st Half", picks.filter((p) => String(p.market || "").startsWith("h1_"))],
  ];
  html += '<div class="mkt-strip">';
  for (const [lbl, arr] of mkts) {
    const s = recSummary(arr);
    const c = s.units > 0 ? " pos" : s.units < 0 ? " neg" : "";
    html += '<div class="mkt-pill"><span class="mk">' + lbl + '</span><span class="mv">' + recordStr(s) + '</span><span class="mv' + c + '">' + fmtUnits(s.units, true) + "</span></div>";
  }
  html += "</div>";

  const filters = [["all", "All"], ["ml", "Mortal Locks"], ["graded", "Graded"], ["pending", "Pending"]];
  html += '<div class="toolbar"><div class="pills">';
  for (const [k, lbl] of filters) {
    html += '<button class="pill' + (state.recordFilter === k ? " active" : "") + '" data-record-filter="' + k + '">' + lbl + "</button>";
  }
  html += "</div></div>";

  const pass = (p) => {
    if (state.recordFilter === "ml") return !!p.is_mortal_lock;
    if (state.recordFilter === "graded") return ["win", "loss", "push", "void"].includes(p.status);
    if (state.recordFilter === "pending") return p.status === "pending" || p.status === "live";
    return true;
  };

  const dates = Array.from(new Set(picks.map((p) => p.date))).sort().reverse();
  let shown = 0;
  for (const d of dates) {
    const dayAll = picks.filter((p) => p.date === d);
    const day = dayAll.filter(pass).sort((a, b) => (b.is_mortal_lock ? 1 : 0) - (a.is_mortal_lock ? 1 : 0) || (a.top10_rank || 99) - (b.top10_rank || 99));
    if (!day.length) continue;
    shown += day.length;
    const s = recSummary(dayAll);
    html +=
      '<div class="rec-day">' +
        '<div class="rec-day-head"><div class="rec-day-title">' + esc(fmtDateLabel(d)) + "</div>" +
        '<div class="rec-day-sum">' + recordStr(s) + " · " + fmtUnits(s.units, true) + (s.pending ? " · " + s.pending + " pending" : "") + "</div></div>" +
        '<div class="rec-list">' + day.map(renderRecCard).join("") + "</div>" +
      "</div>";
  }
  if (!shown) {
    html += '<div class="empty-state">' + (picks.length ? "No picks match this filter yet." : "No picks locked yet. The Mortal Lock and Top 10 lock automatically before tip-off.") + "</div>";
  }
  html += '<div class="rec-note">Picks lock automatically before tip-off and grade automatically once games go final.</div>';
  el.innerHTML = html;
}

/* ===================== Bankroll ===================== */
const RISK_STYLES = {
  conservative: { label: "Conservative", base: 0.01, kelly: 0.20, maxSingle: 0.03, maxDaily: 0.12 },
  balanced: { label: "Balanced", base: 0.02, kelly: 0.30, maxSingle: 0.05, maxDaily: 0.20 },
  aggressive: { label: "Aggressive", base: 0.03, kelly: 0.45, maxSingle: 0.075, maxDaily: 0.30 },
};

function fmtMoney(v, dec) {
  const n = Number(v) || 0;
  return "$" + n.toLocaleString("en-US", { minimumFractionDigits: dec || 0, maximumFractionDigits: dec || 0 });
}

function decimalOdds(price) {
  const p = Number(price);
  if (!p) return 1.909;
  return p > 0 ? 1 + p / 100 : 1 + 100 / Math.abs(p);
}

function samePick(a, b) {
  return a && b && a.game_id === b.game_id && a.market === b.market && a.side === b.side;
}

function bankrollPlays(d) {
  const ml = d.mortal_lock && isUpcoming(d.mortal_lock) ? d.mortal_lock : null;
  const ranked = d.edges.filter((e) => isUpcoming(e) && e.status === "scheduled" && isPlayableTopPick(e)).sort(byConfidence);
  const seen = new Set();
  const plays = [];
  if (ml && !isLongshotOdds(ml) && !(amerOdds(ml) != null && amerOdds(ml) < HEAVY_CHALK_ODDS)) {
    plays.push(Object.assign({}, ml, { is_mortal_lock: true }));
    seen.add(ml.game_id + "|" + ml.market);
  }
  for (const e of ranked) {
    if (plays.length >= 10) break;
    const key = e.game_id + "|" + e.market;
    if (seen.has(key)) continue;
    if (!isPlayableTopPick(e)) continue;
    seen.add(key);
    plays.push(Object.assign({}, e, { is_mortal_lock: !!(ml && samePick(e, ml)) }));
  }
  // If the mortal lock shares game+market with a different side already added, keep the mortal lock only
  return plays;
}

function sizePlays(plays, bankroll, styleKey) {
  const rs = RISK_STYLES[styleKey] || RISK_STYLES.balanced;
  const unit = bankroll * rs.base;
  const maxU = rs.maxSingle / rs.base;
  const dailyU = rs.maxDaily / rs.base;
  const sized = plays.map((p) => {
    const dec = decimalOdds(p.price);
    const b = dec - 1;
    const wp = Math.max(0, Math.min(1, Number(p.win_prob) || 0));
    const kellyFull = b > 0 ? (b * wp - (1 - wp)) / b : 0;
    const frac = Math.max(0, kellyFull) * rs.kelly;
    let units = frac / rs.base;
    units = Math.max(0.5, Math.min(maxU, units));
    return Object.assign({}, p, { units, kelly_full: kellyFull, dec });
  });
  // Mortal Lock gets clear top-tier sizing: the single-bet cap for this risk style
  const lock = sized.find((p) => p.is_mortal_lock);
  if (lock) lock.units = maxU;
  let total = sized.reduce((s, p) => s + p.units, 0);
  let scaled = false;
  if (total > dailyU && total > 0) {
    const f = dailyU / total;
    sized.forEach((p) => { p.units = p.units * f; });
    scaled = true;
  }
  sized.forEach((p) => { p.units = Math.max(0.25, Math.round(p.units * 4) / 4); });
  // keep the daily cap after quarter-unit rounding
  let guard = 0;
  while (sized.reduce((s, p) => s + p.units, 0) > dailyU + 1e-9 && guard++ < 200) {
    const cands = sized.filter((p) => !p.is_mortal_lock && p.units > 0.25).sort((a, b) => b.units - a.units);
    if (!cands.length) break;
    cands[0].units -= 0.25;
  }
  // keep the Mortal Lock strictly the largest (or tied-largest at the cap) play
  if (lock) {
    const top = Math.max(0, ...sized.filter((p) => p !== lock).map((p) => p.units));
    if (lock.units < top) lock.units = top;
    if (lock.units === top && top > 0.25) {
      // nudge others down a quarter if the lock can't go higher within caps
      sized.filter((p) => p !== lock && p.units === top).forEach((p) => { p.units = top - 0.25; });
    }
  }
  sized.forEach((p) => {
    p.stake = Math.round(p.units * unit * 100) / 100;
    p.to_win = Math.round(p.stake * (p.dec - 1) * 100) / 100;
  });
  sized.sort((a, b) => (b.is_mortal_lock ? 1 : 0) - (a.is_mortal_lock ? 1 : 0) || b.units - a.units || (b.ev_pct || 0) - (a.ev_pct || 0));
  return { sized, unit, scaled, rs, dailyU, maxU };
}

function renderBankrollTab(d) {
  const el = $("#tab-bankroll");
  if (!el || !d) return;
  const bk = Math.max(10, Number(state.bankrollAmt) || 1000);
  const styleKey = RISK_STYLES[state.riskStyle] ? state.riskStyle : "balanced";
  const plays = bankrollPlays(d);
  const { sized, unit, scaled, rs } = sizePlays(plays, bk, styleKey);
  const totalStake = sized.reduce((s, p) => s + p.stake, 0);
  const expProfit = sized.reduce((s, p) => s + p.stake * (Number(p.ev_pct) || 0) / 100, 0);
  const placed = state.placed || {};
  const placedCount = sized.filter((p) => placed[bkPickKey(p)]).length;

  let html =
    '<div class="rec-head"><div>' +
      '<div class="rec-title">💰 Bankroll <span>Manager</span></div>' +
      '<div class="rec-sub">Fractional Kelly sizing on ' + esc(fmtDateLabel(d.date)) + '\'s Mortal Lock + top plays · switch Today / Tomorrow above</div>' +
    "</div></div>";

  html +=
    '<div class="bk-controls">' +
      '<div>' +
        '<div class="bk-lbl">Bankroll</div>' +
        '<div class="bk-input-row"><span class="dollar">$</span>' +
          '<input id="bkRollInput" class="bankroll-input mono" type="number" min="10" step="50" value="' + bk + '" style="width:140px" /></div>' +
        '<div class="bk-presets">' + [250, 500, 1000, 2500, 5000].map((v) =>
          '<button class="pill' + (bk === v ? " active" : "") + '" data-bk-preset="' + v + '">' + fmtMoney(v) + "</button>").join("") + "</div>" +
      "</div>" +
      '<div>' +
        '<div class="bk-lbl">Risk Style</div>' +
        '<div class="seg-toggle risk" role="group" aria-label="Risk style">' +
          Object.keys(RISK_STYLES).map((k) => '<button class="seg-btn' + (styleKey === k ? " active" : "") + '" data-risk="' + k + '">' + RISK_STYLES[k].label + "</button>").join("") +
        "</div>" +
        '<div class="bk-style-note">1u = ' + (rs.base * 100) + "% of roll · " + rs.kelly.toFixed(2) + "x Kelly · max " + (rs.maxSingle * 100) + "% per bet · max " + (rs.maxDaily * 100) + "% per day" +
          (scaled ? ' · <span style="color:var(--orange)">scaled down to daily cap</span>' : "") + "</div>" +
      "</div>" +
    "</div>";

  html +=
    '<div class="kpi-grid">' +
      '<div class="kpi kpi-orange"><div class="kpi-k">1 Unit Size</div><div class="kpi-v">' + fmtMoney(unit, unit % 1 ? 2 : 0) + '</div><div class="kpi-s">' + (rs.base * 100) + "% of " + fmtMoney(bk) + "</div></div>" +
      '<div class="kpi"><div class="kpi-k">Total Recommended Stake</div><div class="kpi-v">' + fmtMoney(totalStake, 2) + '</div><div class="kpi-s">' + (bk ? (100 * totalStake / bk).toFixed(1) : "0.0") + "% of roll</div></div>" +
      '<div class="kpi"><div class="kpi-k">Expected Profit (+EV)</div><div class="kpi-v pos">+' + fmtMoney(expProfit, 2) + '</div><div class="kpi-s">Sum of stake × model edge</div></div>' +
      '<div class="kpi"><div class="kpi-k">Active Plays</div><div class="kpi-v">' + sized.length + '</div><div class="kpi-s">' + placedCount + " marked placed</div></div>" +
    "</div>";

  if (!sized.length) {
    html += '<div class="empty-state">No upcoming bettable plays for this date right now. Try toggling off "Upcoming Only" is not needed here — check back after the next refresh.</div>';
  } else {
    html += '<div class="rec-list">';
    for (const p of sized) {
      const key = bkPickKey(p);
      const isPlaced = !!placed[key];
      html +=
        '<article class="bk-card' + (p.is_mortal_lock ? " rec-ml" : "") + (isPlaced ? " placed" : "") + '">' +
          '<div class="bk-stake">' +
            '<div class="bk-units">' + p.units.toFixed(2).replace(/\.?0+$/, "") + "u</div>" +
            '<div class="bk-dollars">' + fmtMoney(p.stake, 2) + "</div>" +
            '<div class="bk-towin">To win +' + fmtMoney(p.to_win, 2) + "</div>" +
          "</div>" +
          '<div>' +
            '<div class="rec-matchup">' + esc(p.matchup) + "</div>" +
            '<div class="rec-meta">' + esc(fmtTip(p.start_ct)) + " · " + esc(p.market_label || p.market) + "</div>" +
            '<div class="rec-pick" style="margin-top:4px">' + esc(p.pick_label) + "</div>" +
            '<div class="rec-venue">' + esc(p.book) + " · " + esc(p.price_display || fmtAmer(p.price)) + "</div>" +
            '<div class="badges" style="margin-top:6px">' +
              (p.is_mortal_lock ? '<span class="badge badge-lock">🔒 Mortal Lock</span>' : "") +
              '<span class="badge badge-ev">+' + Number(p.ev_pct).toFixed(1) + "% EV</span>" +
              '<span class="badge badge-conf">' + esc(p.confidence) + "</span>" +
            "</div>" +
            (p.why ? '<p class="rec-why" style="margin-top:6px">' + esc(oneLine(p.why)) + "</p>" : "") +
          "</div>" +
          '<div class="bk-right">' +
            '<label class="placed-check' + (isPlaced ? " on" : "") + '"><input type="checkbox" data-placed="' + esc(key) + '"' + (isPlaced ? " checked" : "") + " /> Placed</label>" +
            '<button class="btn-expand" data-open-game="' + esc(p.game_id) + '">Breakdown →</button>' +
          "</div>" +
        "</article>";
    }
    html += "</div>";
  }
  html += '<div class="rec-note">Sizing guide only. Units use fractional Kelly from our model win probability, capped by your risk style. Bet responsibly.</div>';
  el.innerHTML = html;
}

function bkPickKey(p) {
  return state.date + "|" + p.game_id + "|" + p.market + "|" + p.side;
}


/* ===================== 🎟️ Parlays =====================
   Builds up to 3 balanced sportsbook parlays from the slate's +EV edges.
   Leg rules: upcoming, American odds strictly between -190 and +160, EV > 0, model win prob >= 45%,
   real US sportsbooks only (no Polymarket / Kalshi), max one leg per game. */
const PARLAY_BOOKS = ["DraftKings", "FanDuel", "BetMGM", "Caesars", "BetRivers", "bet365", "Hard Rock", "Fanatics"];
const PARLAY_MIN_ODDS = -190;
const PARLAY_MAX_ODDS = 160;
const PARLAY_MIN_WP = 0.45;
const PTS_PROB = { spread: 0.030, total: 0.025 };

function pDec(price) {
  const p = Number(price);
  if (!p) return null;
  return p > 0 ? 1 + p / 100 : 1 + 100 / Math.abs(p);
}
function pAmer(dec) {
  if (!dec || dec <= 1) return null;
  return dec >= 2 ? Math.round((dec - 1) * 100) : Math.round(-100 / (dec - 1));
}
function pAmerText(a) {
  if (a == null) return "—";
  return (a > 0 ? "+" : "") + a;
}
function pFmtLine(market, side, line, teamName) {
  if (market.endsWith("total")) return (side === "over" ? "Over " : "Under ") + Number(line).toFixed(1) + (market.startsWith("h1_") ? " (1H)" : "");
  if (market.endsWith("spread")) {
    const n = Number(line);
    return teamName + " " + (n > 0 ? "+" : "") + n + (market.startsWith("h1_") ? " (1H)" : "");
  }
  return teamName + " ML" + (market.startsWith("h1_") ? " (1H)" : "");
}

// Sportsbook quotes for the same market + side as an edge: [{book, line, price}]
function sportsbookQuotes(g, e) {
  const per = String(e.period) === "first_half" || String(e.market).startsWith("h1_") ? "first_half" : "full_game";
  const books = ((g.odds || {})[per] || {}).books || {};
  const out = [];
  for (const b of PARLAY_BOOKS) {
    const v = books[b];
    if (!v) continue;
    if (e.market.endsWith("spread")) {
      const sp = v.spread;
      if (sp && sp[e.side] != null && sp[e.side + "_price"] != null) out.push({ book: b, line: Number(sp[e.side]), price: Number(sp[e.side + "_price"]) });
    } else if (e.market.endsWith("total")) {
      const to = v.total;
      if (to && to.line != null && to[e.side + "_price"] != null) out.push({ book: b, line: Number(to.line), price: Number(to[e.side + "_price"]) });
    } else if (e.market.endsWith("ml")) {
      const ml = v.moneyline;
      if (ml && ml[e.side] != null) out.push({ book: b, line: null, price: Number(ml[e.side]) });
    }
  }
  return out;
}

// Win probability of the edge's side at a sportsbook line (adjusted from the edge's own line when the number differs)
function wpAtLine(e, line) {
  const wp = Number(e.win_prob) || 0;
  if (e.line == null || line == null) return wp;
  const edgeLine = Number(e.line);
  let better;
  if (e.market.endsWith("spread")) better = Number(line) - edgeLine;            // more points for our side = better
  else if (e.market.endsWith("total")) better = e.side === "over" ? edgeLine - Number(line) : Number(line) - edgeLine;
  else return wp;
  const k = e.market.endsWith("spread") ? PTS_PROB.spread : PTS_PROB.total;
  return Math.max(0.01, Math.min(0.99, wp + better * k));
}

function lineIsAcceptable(e, line) {
  if (e.line == null || line == null) return true;
  const edgeLine = Number(e.line);
  // allow the same number or a better one; allow up to 0.5 pt worse
  let diff;
  if (e.market.endsWith("spread")) diff = Number(line) - edgeLine;
  else if (e.market.endsWith("total")) diff = e.side === "over" ? edgeLine - Number(line) : Number(line) - edgeLine;
  else return true;
  return diff >= -0.5;
}

function parlayCandidates(d) {
  const games = {};
  for (const g of d.games || []) games[g.game_id] = g;
  const bySource = {};
  for (const e of d.edges || []) {
    if (!isUpcoming(e) || e.status !== "scheduled") continue;
    const g = games[e.game_id];
    if (!g) continue;
    let quotes = sportsbookQuotes(g, e).filter((q) => q.price > PARLAY_MIN_ODDS && q.price < PARLAY_MAX_ODDS && lineIsAcceptable(e, q.line));
    if (!quotes.length) continue;
    // Prefer quotes at the edge's own number or better; only fall back to a 0.5-pt worse number if nothing else exists
    const sameOrBetter = quotes.filter((q) => wpAtLine(e, q.line) >= (Number(e.win_prob) || 0) - 1e-9);
    if (sameOrBetter.length) quotes = sameOrBetter;
    // best sportsbook price (by decimal payout)
    quotes.sort((a, b) => pDec(b.price) - pDec(a.price));
    const best = quotes[0];
    const wp = wpAtLine(e, best.line);
    const dec = pDec(best.price);
    const ev = (wp * dec - 1) * 100;
    if (wp < PARLAY_MIN_WP || ev <= 0) continue;
    const teamName = e.side === "home" ? g.home.name : e.side === "away" ? g.away.name : "";
    const offers = {};
    for (const q of quotes) {
      const wq = wpAtLine(e, q.line);
      if (wq < PARLAY_MIN_WP || wq * pDec(q.price) - 1 <= 0) continue;
      if (!offers[q.book] || pDec(q.price) > pDec(offers[q.book].price)) offers[q.book] = { book: q.book, line: q.line, price: q.price, dec: pDec(q.price), wp: wq };
    }
    const leg = {
      game_id: e.game_id,
      matchup: e.matchup,
      start_ct: e.start_ct,
      market: e.market,
      side: e.side,
      label: pFmtLine(e.market, e.side, best.line, teamName),
      book: best.book,
      line: best.line,
      price: best.price,
      dec,
      wp,
      ev,
      offers,
      source_book: e.book,
      market_tags: e.market_tags || [],
    };
    const key = e.game_id + "|" + e.market + "|" + e.side;
    if (!bySource[key] || leg.wp > bySource[key].wp) bySource[key] = leg;
  }
  // one leg per game: highest win probability, then EV
  const byGame = {};
  for (const leg of Object.values(bySource)) {
    const cur = byGame[leg.game_id];
    if (!cur || leg.wp > cur.wp + 1e-9 || (Math.abs(leg.wp - cur.wp) < 1e-9 && leg.ev > cur.ev)) byGame[leg.game_id] = leg;
  }
  return Object.values(byGame).sort((a, b) => b.wp - a.wp || b.ev - a.ev);
}

function combos(arr, k) {
  const out = [];
  const rec = (start, acc) => {
    if (acc.length === k) { out.push(acc.slice()); return; }
    for (let i = start; i < arr.length; i++) { acc.push(arr[i]); rec(i + 1, acc); acc.pop(); }
  };
  rec(0, []);
  return out;
}

function evalCombo(legs) {
  const dec = legs.reduce((s, l) => s * l.dec, 1);
  const wp = legs.reduce((s, l) => s * l.wp, 1);
  return { legs, dec, wp, ev: (wp * dec - 1) * 100 };
}

// Pick the combo with the highest combined win probability among those whose multiplier is in range;
// if none are in range, take the one closest to the range (then highest win probability).
function pickCombo(cands, k, lo, hi) {
  if (cands.length < k) return null;
  const all = combos(cands, k).map(evalCombo);
  const inRange = all.filter((c) => c.dec >= lo && c.dec <= hi);
  if (inRange.length) {
    inRange.sort((a, b) => b.wp - a.wp || b.ev - a.ev);
    return Object.assign(inRange[0], { in_range: true });
  }
  const dist = (c) => (c.dec < lo ? lo - c.dec : c.dec - hi);
  all.sort((a, b) => dist(a) - dist(b) || b.wp - a.wp);
  return Object.assign(all[0], { in_range: false });
}

// If every leg is offered by one sportsbook, price the parlay at the best common book.
function commonBookPricing(legs) {
  let common = PARLAY_BOOKS.filter((b) => legs.every((l) => l.offers[b]));
  if (!common.length) return null;
  let best = null;
  for (const b of common) {
    const dec = legs.reduce((s, l) => s * l.offers[b].dec, 1);
    if (!best || dec > best.dec) best = { book: b, dec };
  }
  return best;
}

function parlayStake(c, bankroll) {
  const rs = RISK_STYLES[state.riskStyle] || RISK_STYLES.balanced;
  const b = c.dec - 1;
  const kelly = b > 0 ? (c.wp * c.dec - 1) / b : 0;
  // quarter-Kelly on the parlay, expressed in units (1u = risk-style base %), capped at 0.25u–0.5u
  let units = Math.max(0, kelly) * 0.25 / rs.base;
  units = Math.max(0.25, Math.min(0.5, units));
  units = Math.round(units * 4) / 4;
  const stake = Math.round(bankroll * rs.base * units * 100) / 100;
  return { units, stake, win: Math.round(stake * (c.dec - 1) * 100) / 100, payout: Math.round(stake * c.dec * 100) / 100 };
}

function buildParlays(d) {
  const cands = parlayCandidates(d);
  const tiers = [
    { key: "featured", n: 3, lo: 5.0, hi: 7.5, badge: "🔥 Featured", title: "Sweet Spot 3-Leg Parlay", sub: "Best balance of win chance and payout (~5x–7.5x)" },
    { key: "safe", n: 2, lo: 2.8, hi: 4.0, badge: "🔒 High-Confidence", title: "High-Confidence 2-Leg Parlay", sub: "Best shot to cash (~2.8x–4x)" },
    { key: "booster", n: 4, lo: 9.0, hi: 15.0, badge: "🚀 Payout Booster", title: "Payout Booster 4-Leg Parlay", sub: "Bigger payout (~9x–15x), every leg still realistic & +EV" },
  ];
  const out = [];
  for (const t of tiers) {
    const c = pickCombo(cands, t.n, t.lo, t.hi);
    if (c) out.push(Object.assign({ tier: t }, c));
  }
  return { cands, parlays: out };
}

function otherDate() {
  const btns = $$("#dateToggle .seg-btn");
  const other = btns.find((b) => b.dataset.date !== state.date);
  return other ? { date: other.dataset.date, label: other.textContent.trim() } : null;
}

function renderParlayCard(p, bankroll) {
  const common = commonBookPricing(p.legs);
  const dec = common ? common.dec : p.dec;
  const amer = pAmer(dec);
  const ev = (p.wp * dec - 1) * 100;
  const st = parlayStake({ dec, wp: p.wp }, bankroll);
  const legsHtml = p.legs.map((l) => {
    const shown = common ? l.offers[common.book] : l;
    const lbl = common && shown.line !== l.line ? pFmtLine(l.market, l.side, shown.line, l.side === "home" ? l.matchup.split(" @ ")[1] : l.matchup.split(" @ ")[0]) : l.label;
    const tags = (l.market_tags || []).map((t) => '<span class="badge ' + (/Against|Injury Watch/.test(t) ? "badge-warn" : /Injury News/.test(t) ? "badge-injury" : /Sharp Money/.test(t) ? "badge-sharp" : "badge-steam") + '">' + esc(t) + "</span>").join("");
    return (
      '<button type="button" class="pl-leg" data-open-game="' + esc(l.game_id) + '" title="See full breakdown">' +
        '<div class="pl-leg-main">' +
          '<div class="pl-leg-pick">' + esc(lbl) + ' <span class="mono pl-leg-odds">' + pAmerText(shown.price) + "</span></div>" +
          '<div class="pl-leg-meta">' + esc(l.matchup) + " · " + esc(fmtTip(l.start_ct)) + " · " + esc(common ? common.book : l.book) + "</div>" +
          (tags ? '<div class="badges pl-leg-tags">' + tags + "</div>" : "") +
        "</div>" +
        '<div class="pl-leg-stats">' +
          '<span class="badge badge-win">' + Math.round(l.wp * 100) + "% Win</span>" +
          '<span class="badge badge-ev">+' + Number(shown.wp != null ? (shown.wp * shown.dec - 1) * 100 : l.ev).toFixed(1) + "% EV</span>" +
          '<span class="pl-leg-arrow">›</span>' +
        "</div>" +
      "</button>"
    );
  }).join("");
  return (
    '<article class="pl-card pl-' + p.tier.key + '">' +
      '<div class="pl-head">' +
        '<div><div class="pl-tier">' + p.tier.badge + '</div><div class="pl-title">' + esc(p.tier.title) + '</div><div class="pl-sub">' + esc(p.tier.sub) + "</div></div>" +
        '<div class="pl-odds"><div class="pl-amer mono">' + pAmerText(amer) + '</div><div class="pl-mult mono">' + dec.toFixed(2) + "x</div></div>" +
      "</div>" +
      '<div class="badges pl-pills">' +
        '<span class="badge badge-win">' + (p.wp * 100).toFixed(1) + "% Combined Win</span>" +
        '<span class="badge ' + (ev > 0 ? "badge-ev" : "badge-conf") + '">' + (ev > 0 ? "+" : "") + ev.toFixed(1) + "% EV</span>" +
        (common ? '<span class="badge badge-book">📍 Place on ' + esc(common.book) + "</span>" : '<span class="badge badge-mkt">Legs span books</span>') +
      "</div>" +
      '<div class="pl-legs">' + legsHtml + "</div>" +
      '<div class="pl-stake">' +
        '<div><span class="pl-stake-k">Suggested stake</span> <span class="mono">' + st.units.toFixed(2) + "u</span></div>" +
        '<div class="pl-stake-v">Bet <span class="mono">' + fmtMoney(st.stake, 2) + '</span> → Win <span class="mono pos">' + fmtMoney(st.win, 2) + "</span></div>" +
      "</div>" +
      (common ? "" : '<div class="pl-note">No single sportsbook offers every leg at these numbers, so combined odds use each leg\'s best sportsbook price. Actual parlay odds depend on the book you use.</div>') +
      (!p.in_range ? '<div class="pl-note">Closest available multiplier to the target range for this slate.</div>' : "") +
    "</article>"
  );
}

function renderParlaysTab(d) {
  const el = $("#tab-parlays");
  if (!el || !d) return;
  const bankroll = Math.max(10, Number(state.bankrollAmt) || Number(lsGet("ce_bankroll", 1000)) || 1000);
  const { cands, parlays } = buildParlays(d);
  let html =
    '<div class="tab-intro parlay-intro">' +
      '<div class="tab-intro-title">🎟️ Smart parlays · best chance to win with a real multiplier</div>' +
      '<div class="tab-intro-sub">Only realistic +EV sportsbook legs (odds between −190 and +160, model win chance 45%+), one leg per game. No heavy-chalk filler. Tap any leg for its full breakdown.</div>' +
    "</div>";

  if (cands.length < 2) {
    const od = otherDate();
    const isToday = $$("#dateToggle .seg-btn").findIndex((b) => b.dataset.date === state.date) === 0;
    html +=
      '<div class="pl-empty">' +
        '<div class="pl-empty-title">' + (cands.length === 0 ? "No qualifying parlay legs" : "Only 1 qualifying parlay leg") + " left for " + esc(fmtDateLabel(d.date)) + "</div>" +
        '<div class="pl-empty-sub">A parlay needs at least 2 upcoming games with a playable +EV sportsbook leg' + (state.upcomingOnly ? "" : "") + ". " +
          (isToday ? "Most of today's games have already tipped." : "") + "</div>" +
        (od && isToday ? '<button type="button" class="pl-switch-btn" data-parlay-date="' + esc(od.date) + '">View Tomorrow\'s Parlays →</button>' : "") +
        (od && !isToday ? '<button type="button" class="pl-switch-btn" data-parlay-date="' + esc(od.date) + '">View Today\'s Parlays →</button>' : "") +
      "</div>";
  }
  if (parlays.length) {
    html += '<div class="pl-grid">' + parlays.map((p) => renderParlayCard(p, bankroll)).join("") + "</div>";
  } else if (cands.length >= 2) {
    html += '<div class="empty-state">Not enough distinct qualifying games to build a parlay.</div>';
  }
  if (cands.length) {
    html +=
      '<div class="pl-pool"><div class="mm-sub">Qualifying legs on this slate (' + cands.length + ')</div>' +
      cands.map((l) => '<button type="button" class="pl-leg pl-pool-leg" data-open-game="' + esc(l.game_id) + '">' +
        '<div class="pl-leg-main"><div class="pl-leg-pick">' + esc(l.label) + ' <span class="mono pl-leg-odds">' + pAmerText(l.price) + "</span></div>" +
        '<div class="pl-leg-meta">' + esc(l.matchup) + " · " + esc(fmtTip(l.start_ct)) + " · " + esc(l.book) + "</div></div>" +
        '<div class="pl-leg-stats"><span class="badge badge-win">' + Math.round(l.wp * 100) + '% Win</span><span class="badge badge-ev">+' + l.ev.toFixed(1) + "% EV</span></div></button>").join("") +
      "</div>";
  }
  html += '<div class="rec-note">Parlay odds multiply, and so does variance. Suggested stakes are small (0.25u–0.5u) on a ' + fmtMoney(bankroll) + " bankroll. Bet responsibly.</div>";
  el.innerHTML = html;
}

function renderAll() {
  const d = curData();
  if (!d) return;
  renderSlateNotice(d);
  renderStats(d);
  renderTopTab(d);
  renderLongshotsTab(d);
  renderParlaysTab(d);
  renderSlateTab(d);
  renderH1Tab(d);
  renderPropsTab(d);
  renderArbTab(d);
  renderRecordTab();
  renderBankrollTab(d);
}

/* Global Event Delegation */
document.addEventListener("click", (ev) => {
  const t = ev.target;
  if (t.matches("[data-date]")) {
    if (!t.dataset.date) return;
    $$("#dateToggle .seg-btn").forEach((b) => b.classList.remove("active"));
    t.classList.add("active");
    state.date = t.dataset.date;
    loadDate(state.date);
    return;
  }
  if (t.matches("[data-parlay-date]")) {
    const btn = $$("#dateToggle .seg-btn").find((b) => b.dataset.date === t.dataset.parlayDate);
    if (btn) btn.click();
    return;
  }
  if (t.matches("[data-tab]")) {
    $$("#mainTabs .tab").forEach((b) => b.classList.remove("active"));
    t.classList.add("active");
    state.tab = t.dataset.tab;
    $$(".tab-panel").forEach((p) => p.classList.remove("active"));
    $("#tab-" + state.tab).classList.add("active");
    return;
  }
  if (t.matches("[data-top-filter]")) {
    state.topFilter = t.dataset.topFilter;
    renderTopTab(curData());
    return;
  }
  if (t.matches("[data-h1-filter]")) {
    state.h1Filter = t.dataset.h1Filter;
    renderH1Tab(curData());
    return;
  }
  if (t.matches("[data-record-filter]")) {
    state.recordFilter = t.dataset.recordFilter;
    renderRecordTab();
    return;
  }
  if (t.matches("[data-bk-preset]")) {
    state.bankrollAmt = Number(t.dataset.bkPreset) || 1000;
    lsSet("ce_bankroll", state.bankrollAmt);
    renderBankrollTab(curData());
    return;
  }
  if (t.matches("[data-risk]")) {
    state.riskStyle = t.dataset.risk;
    lsSet("ce_risk", state.riskStyle);
    renderBankrollTab(curData());
    return;
  }
  if (t.matches("[data-prop-filter]")) {
    state.propFilter = t.dataset.propFilter;
    renderPropsTab(curData());
    return;
  }
  if (t.matches("[data-open-game]")) {
    state.drawerPeriod = "full_game";
    openDrawer(t.dataset.openGame);
    return;
  }
  if (t.matches("[data-drawer-per]")) {
    state.drawerPeriod = t.dataset.drawerPer;
    openDrawer(state.drawerGameId);
    return;
  }
  if (t.id === "closeDrawer" || t.id === "drawerOverlay") {
    closeDrawer();
  }
});

document.addEventListener("input", (ev) => {
  const t = ev.target;
  if (t.id === "slateSearch") {
    state.slateQuery = t.value;
    renderSlateTab(curData());
    const inp = $("#slateSearch");
    if (inp) { inp.focus(); inp.setSelectionRange(inp.value.length, inp.value.length); }
  } else if (t.id === "bkRollInput") {
    state.bankrollAmt = Number(t.value) || 1000;
    lsSet("ce_bankroll", state.bankrollAmt);
    renderBankrollTab(curData());
    const inp = $("#bkRollInput");
    if (inp) { inp.focus(); }
  } else if (t.id === "bankrollInput") {
    state.bankroll = Number(t.value) || 100;
    renderArbTab(curData());
    const inp = $("#bankrollInput");
    if (inp) { inp.focus(); }
  }
});

$("#upcomingOnly").addEventListener("change", (ev) => {
  state.upcomingOnly = ev.target.checked;
  renderAll();
});

document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape") closeDrawer();
});


document.addEventListener("change", (ev) => {
  const t = ev.target;
  if (t.matches && t.matches("[data-placed]")) {
    if (t.checked) state.placed[t.dataset.placed] = true;
    else delete state.placed[t.dataset.placed];
    lsSet("ce_placed", state.placed);
    renderBankrollTab(curData());
  }
});

/* App data loads only after the passcode gate unlocks (see gate code at top of file). */
function startApp() {
  if (window.__ceStarted) return;
  window.__ceStarted = true;
  state.bankrollAmt = Number(lsGet("ce_bankroll", 1000)) || 1000;
  state.riskStyle = lsGet("ce_risk", "balanced");
  state.placed = lsGet("ce_placed", {}) || {};
  loadHistory().then(() => renderRecordTab());
  loadManifest().catch(() => null).then(() => {
    resolveSlateDates();
    state.date = state.today;
    applyDateButtons();
    document.addEventListener("visibilitychange", () => { if (!document.hidden) checkDateRollover(); });
    setInterval(checkDateRollover, 5 * 60 * 1000);
    return loadDate(state.date);
  }).catch((err) => {
    $("#loadingState").style.display = "block";
    $("#loadingState").textContent = "Error loading slate data: " + err.message;
  });
}
