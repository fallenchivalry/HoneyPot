"use strict";
// Honeypot console. No libraries: the flow view is a 2D canvas, the charts are SVG, the rest is DOM.
// Every value that comes from a log (addresses, ports, captured passwords) is attacker-controlled,
// so it only ever reaches the page through textContent or canvas text, never as HTML.
//
// One idea runs the whole page: log records are RELEASED over time by a player. In live mode a record
// is released the moment it arrives; for a recording, a playback clock releases records at their
// capture time (sped up, idle gaps skipped). Every view draws only what has been released, so a
// recording animates exactly like live traffic.

const ACTIONS = ["ALLOW", "WATCH", "REDIRECT", "BLOCK"];
const RULES = [  // the six scoring rules, in ring order; pts = the config key for their points
  { id: "TRAP_HIT", label: "trap port", short: "TRAP", pts: "points_trap" },
  { id: "PORT_SWEEP", label: "port sweep", short: "SWEEP", pts: "points_sweep" },
  { id: "SLOW_SWEEP", label: "slow port sweep", short: "SLOW SWEEP", pts: "points_slow_sweep" },  // the engine reports it as PORT_SWEEP; the explain record's slow=1 tells them apart
  { id: "SYN_RATE", label: "SYN flood", short: "SYN RATE", pts: "points_syn" },
  { id: "BRUTE_FORCE", label: "password guessing", short: "BRUTE", pts: "points_brute" },
  { id: "BAD_FLAGS", label: "forged TCP flags", short: "FLAGS", pts: "points_badflags" },
];
const RULE = Object.fromEntries(RULES.map((r) => [r.id, r]));
const CONTRACT = { points_trap: 60, points_sweep: 40, points_syn: 40, points_badflags: 40, points_brute: 60,
  score_watch: 30, score_redirect: 60, score_block: 90, sweep_window_s: 10, syn_window_s: 5, auth_window_s: 30,
  port_sweep_distinct: 10, syn_rate_max: 50, bruteforce_attempts: 5, ban_s: 60, block_ban_s: 600 };
const ROUTE_OF = { ALLOW: "real", WATCH: "real", REDIRECT: "decoy", BLOCK: "dropped" };
const TCP_BITS = [["FIN", 1], ["SYN", 2], ["RST", 4], ["PSH", 8], ["ACK", 16], ["URG", 32]];

// ---- helpers ------------------------------------------------------------------------------------
const $ = (id) => document.getElementById(id);
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}
function svg(tag, attrs) {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  return e;
}
function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); return n; }
const fmtN = (n) => Number(n || 0).toLocaleString("en-US");
const fmt1 = (x) => (Math.round(Number(x) * 10) / 10).toFixed(1);
const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
const rank = (a) => Math.max(0, ACTIONS.indexOf(a));
const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

async function api(path, body) {
  const opts = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json", "X-Console": "1" }, body: JSON.stringify(body) };
  const r = await fetch(path, opts);
  let data = {};
  try { data = await r.json(); } catch (e) { /* no body */ }
  if (!r.ok) throw new Error(data.error || "HTTP " + r.status);
  return data;
}
let toastTimer = 0;
function toast(msg, isError) {
  const t = $("toast");
  t.textContent = msg;
  t.className = "toast" + (isError ? " error" : "");
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, isError ? 6000 : 3200);
}
function flagsText(f) {
  const on = TCP_BITS.filter(([, b]) => f & b).map(([n]) => n);
  return on.length ? on.join(", ") : "none";
}

// ---- state: everything released so far ------------------------------------------------------------
function freshState(log) {
  return {
    log, records: 0, parseErrors: 0, t0: 0, lastT: 0, config: null, hasExplain: false, malformed: 0,
    kinds: {}, hints: {}, fired: {}, actions: { ALLOW: 0, WATCH: 0, REDIRECT: 0, BLOCK: 0 },
    routes: { real: 0, decoy: 0, dropped: 0 }, actionRoutes: { real: 0, decoy: 0, dropped: 0 }, conns: 0,
    sources: new Map(), captures: [], stats: [], ds: [], raw: [], rows: [], lastEvent: null, latency: [],
  };
}
let S = freshState(null);

function source(addr) {
  let s = S.sources.get(addr);
  if (!s) {
    s = { addr, ex: [], fires: [], events: 0, last: null, lastDecision: null, worst: "ALLOW", firstT: 0, lastT: 0,
      routes: { real: 0, decoy: 0, dropped: 0 }, captures: [] };
    S.sources.set(addr, s);
  }
  return s;
}
function cfg(k, d) { return S.config && S.config[k] !== undefined ? Number(S.config[k]) : d; }

function ingest(r, animate) {
  S.records++;
  if (r.t > 0 && (!S.t0 || r.t < S.t0)) S.t0 = r.t;
  if (r.t > S.lastT) S.lastT = r.t;
  switch (r.type) {
    case "config": S.config = r; break;
    case "event": {
      S.kinds[r.kind] = (S.kinds[r.kind] || 0) + 1;
      if (r.hint && r.hint !== "NONE") S.hints[r.hint] = (S.hints[r.hint] || 0) + 1;
      if (r.hint === "MALFORMED") S.malformed++;
      const s = source(r.src);
      s.events++;
      if (!s.firstT) s.firstT = r.t;
      s.lastT = r.t;
      // Every event becomes a packet-stream row; its explain record (same t, same source, next line)
      // fills in the decision.
      const row = { no: S.rows.length + 1, t: r.t, src: r.src, dst: r.dst, sport: r.sport, dport: r.dport, proto: r.proto,
        flags: r.flags, kind: r.kind, hint: r.hint, ev: r, x: null };
      S.rows.push(row);
      S.lastEvent = row;
      break;
    }
    case "explain": {
      S.hasExplain = true;
      // The engine logs both sweep rules as PORT_SWEEP (the contract has one reason for it); the explain
      // record's slow flag says it was the long-window one, so the console shows it as its own rule.
      if (Number(r.slow) === 1 && r.fired) r.fired = r.fired.split(",").map((f) => (f === "PORT_SWEEP" ? "SLOW_SWEEP" : f)).join(",");
      const s = source(r.src);
      s.ex.push(r);
      s.last = r;
      if (rank(r.action) > rank(s.worst)) s.worst = r.action;
      S.actions[r.action] = (S.actions[r.action] || 0) + 1;
      S.actionRoutes[ROUTE_OF[r.action]]++;
      let row = S.lastEvent;
      if (!row || row.src !== r.src || row.t !== r.t || row.x) {  // no matching event: a row of its own
        row = { no: S.rows.length + 1, t: r.t, src: r.src, dport: r.dport, kind: r.kind, hint: r.hint, ev: null, x: null };
        S.rows.push(row);
      }
      row.x = r;
      row.changed = true;
      const fired = r.fired ? r.fired.split(",") : [];
      for (const f of fired) S.fired[f] = (S.fired[f] || 0) + 1;
      if (fired.length) s.fires.push({ t: r.t, rules: fired, before: Number(r.score_before), after: Number(r.score), action: r.action, row });
      if (animate) Flow.spawn(r, fired);
      if (Player.live && animate && r.t) S.latency.push(Date.now() - r.t / 1000);
      break;
    }
    case "decision": {
      const s = source(r.src);
      s.lastDecision = r;
      if (rank(r.action) > rank(s.worst)) s.worst = r.action;
      break;
    }
    case "conn":
      S.conns++;
      if (r.route in S.routes) S.routes[r.route]++;
      if (r.src && r.route in source(r.src).routes) source(r.src).routes[r.route]++;
      if (!S.hasExplain && animate) Flow.spawn({ src: r.src, action: r.route === "decoy" ? "REDIRECT" : r.route === "dropped" ? "BLOCK" : "ALLOW", t: r.t }, []);
      break;
    case "decoy": {
      const c = { t: r.t, src: r.src, service: r.service, detail: r.detail, fresh: animate };
      S.captures.unshift(c);
      if (S.captures.length > 300) S.captures.pop();
      if (r.src) source(r.src).captures.push(c);
      break;
    }
    case "stat": S.stats.push(r); if (S.stats.length > 600) S.stats.splice(0, 200); break;
    case "ds": S.ds.push(r); if (S.ds.length > 600) S.ds.splice(0, 200); break;
  }
  dirty.all = true;
}

// Where a source stands at time `now`: a ban holds its score, otherwise the score decays.
function standing(s, now) {
  const r = s.last || s.lastDecision;
  if (!r) return { score: 0, action: "ALLOW", banLeft: 0 };
  const score = Number(r.score || 0);
  if ((r.action === "REDIRECT" || r.action === "BLOCK") && r.expires > now) return { score, action: r.action, banLeft: (r.expires - now) / 1e6 };
  const from = r.expires && r.expires > r.t ? Math.min(r.expires, now) : r.t;
  const decayed = Math.max(0, score - cfg("decay_per_s", 0.5) * Math.max(0, now - from) / 1e6);
  return { score: decayed, action: decayed >= cfg("score_watch", 30) ? "WATCH" : "ALLOW", banLeft: 0, decaying: decayed > 0 && decayed < score };
}

// ---- the player ---------------------------------------------------------------------------------------
const Player = {
  live: true, queue: [], qi: 0, clock: 0, tStart: 0, tEnd: 0, speed: 4, playing: true, es: null, log: null,
  now() { return this.live ? Date.now() * 1000 : this.clock; },
  open(log, live) {
    if (this.es) this.es.close();
    this.live = live; this.queue = []; this.qi = 0; this.clock = 0; this.tStart = 0; this.tEnd = 0; this.playing = true; this.log = log;
    resetViews(log);
    $("player").hidden = live;
    updatePlayGlyph();
    if (!log) return;
    this.es = new EventSource("/api/stream?log=" + encodeURIComponent(log));
    this.es.addEventListener("batch", (m) => {
      let lines;
      try { lines = JSON.parse(m.data); } catch (e) { S.parseErrors++; return; }
      for (const line of lines) {
        let r;
        try { r = JSON.parse(line); } catch (e) { S.parseErrors++; S.raw.push({ bad: true, line }); continue; }
        if (!r || typeof r !== "object" || typeof r.type !== "string" || typeof r.t !== "number") { S.parseErrors++; S.raw.push({ bad: true, line }); continue; }
        if (this.live) { S.raw.push({ line, type: r.type }); ingest(r, !document.hidden && Date.now() * 1000 - r.t < 3e6); }  // backlog appears without animation
        else {
          this.queue.push({ r, line });
          if (r.t > 0 && (!this.tStart || r.t < this.tStart)) this.tStart = r.t;
          if (r.t > this.tEnd) this.tEnd = r.t;
        }
      }
      if (S.raw.length > 800) S.raw.splice(0, S.raw.length - 600);
      if (!this.live && !this.clock && this.tStart) this.clock = this.tStart - 1;
      dirty.all = true;
    });
    this.es.addEventListener("reset", () => this.open(log, live));  // the gateway was restarted
  },
  tick(dtMs) {
    if (this.live || !this.playing || !this.queue.length) return;
    this.clock += dtMs * 1000 * this.speed;
    const q = this.queue;
    while (this.qi < q.length && (!(q[this.qi].r.t > 0) || q[this.qi].r.t <= this.clock)) this.release(q[this.qi++], true);
    if (this.qi < q.length) {  // skip idle stretches: nothing waits more than about a second on screen
      const waitMs = (q[this.qi].r.t - this.clock) / (1000 * this.speed);
      if (waitMs > 1100) this.clock = q[this.qi].r.t - 250 * 1000 * this.speed;
    } else {
      this.clock = this.tEnd;  // the end: hold the final picture at the last record's time
      this.playing = false;
      updatePlayGlyph();
    }
  },
  seek(frac) {
    if (this.live || !this.queue.length) return;
    const target = this.tStart + frac * (this.tEnd - this.tStart);
    resetViews(this.log);
    this.qi = 0;
    const q = this.queue;
    while (this.qi < q.length && (!(q[this.qi].r.t > 0) || q[this.qi].r.t <= target)) this.release(q[this.qi++], false);
    this.clock = target;
    this.playing = true;
    updatePlayGlyph();
  },
  release(item, animate) {
    S.raw.push({ line: item.line, type: item.r.type });
    if (S.raw.length > 800) S.raw.splice(0, 200);
    ingest(item.r, animate);
  },
  progress() { return this.live || this.tEnd <= this.tStart ? 0 : Math.min(1, Math.max(0, (this.clock - this.tStart) / (this.tEnd - this.tStart))); },
};
function updatePlayGlyph() {
  $("play-glyph").setAttribute("d", Player.playing ? "M4 3h3v10H4zM9 3h3v10H9z" : "M4 2.5l9 5.5-9 5.5z");
  $("btn-play").setAttribute("aria-label", Player.playing ? "Pause" : "Play");
}

function resetViews(log) {
  S = freshState(log);
  Flow.reset();
  clear($("stream-body"));
  streamRendered = 0;
  clear($("captures"));
  capRendered = 0;
  for (const r of threatRows.values()) r.el.remove();
  threatRows.clear();
  closeStory();
  dirty.all = true;
}

// ---- the flow view (canvas) ---------------------------------------------------------------------------
const Flow = {
  cv: null, ctx: null, w: 0, h: 0, dpr: 1, lanes: [], particles: [], floaters: [], flash: {}, pulse: { real: 0, decoy: 0, dropped: 0 },
  core: 0, sprites: {}, colors: {}, geo: null, budget: 0, judged: 0, laneHit: [],
  init() {
    this.cv = $("flow");
    this.ctx = this.cv.getContext("2d");
    this.colors = { ALLOW: css("--allow"), WATCH: css("--watch"), REDIRECT: css("--redirect"), BLOCK: css("--block"), steel: css("--steel"),
      ink: css("--ink"), muted: css("--muted"), dim: css("--dim"), line: css("--line"), line2: css("--line-2") };
    for (const k of ["ALLOW", "WATCH", "REDIRECT", "BLOCK", "steel"]) this.sprites[k] = this.sprite(this.colors[k]);
    this.resize();
    window.addEventListener("resize", () => this.resize());
    this.cv.addEventListener("click", (e) => {
      const r = this.cv.getBoundingClientRect();
      const x = e.clientX - r.left, y = e.clientY - r.top;
      for (const h of this.laneHit) if (x >= h.x0 && x <= h.x1 && Math.abs(y - h.y) < 14 && h.addr) { openStory(h.addr); return; }
    });
    this.cv.addEventListener("mousemove", (e) => {
      const r = this.cv.getBoundingClientRect();
      const x = e.clientX - r.left, y = e.clientY - r.top;
      this.cv.style.cursor = this.laneHit.some((h) => h.addr && x >= h.x0 && x <= h.x1 && Math.abs(y - h.y) < 14) ? "pointer" : "default";
    });
  },
  sprite(color) {  // a soft glow, drawn once per colour and stamped for every particle
    const c = document.createElement("canvas");
    c.width = c.height = 48;
    const g = c.getContext("2d");
    const grad = g.createRadialGradient(24, 24, 0, 24, 24, 24);
    grad.addColorStop(0, color); grad.addColorStop(0.18, color); grad.addColorStop(0.42, color + "55"); grad.addColorStop(1, color + "00");
    g.fillStyle = grad;
    g.fillRect(0, 0, 48, 48);
    return c;
  },
  resize() {
    const r = this.cv.getBoundingClientRect();
    this.dpr = Math.min(2, window.devicePixelRatio || 1);
    this.w = r.width; this.h = r.height;
    this.cv.width = Math.round(r.width * this.dpr); this.cv.height = Math.round(r.height * this.dpr);
    const w = this.w, h = this.h, narrow = w < 700;
    const lanesN = h < 320 ? 6 : 7;
    const ys = [];
    for (let i = 0; i < lanesN; i++) ys.push(h * 0.13 + (i * (h * 0.74)) / (lanesN - 1));
    const R = narrow ? Math.min(h * 0.15, 44) : Math.min(h * 0.17, 62);
    const boxW = narrow ? 104 : 178, boxH = narrow ? 46 : 56;
    this.geo = {
      srcX: narrow ? 92 : Math.max(150, w * 0.13), ys, ex: w * (narrow ? 0.5 : 0.47), ey: h * 0.5, R,
      boxW, boxH, dx: w - boxW / 2 - (narrow ? 8 : 26), narrow,
      dests: { real: h * 0.2, decoy: h * 0.5, dropped: h * 0.8 },
    };
    while (this.lanes.length < lanesN) this.lanes.push({ addr: null, lastT: 0, born: 0 });
    this.lanes.length = lanesN;
  },
  reset() { this.particles = []; this.floaters = []; this.flash = {}; this.judged = 0; for (const l of this.lanes) { l.addr = null; l.lastT = 0; } },
  lane(addr, now) {
    let i = this.lanes.findIndex((l) => l.addr === addr);
    if (i < 0) {  // a free lane, else the one quiet the longest
      i = this.lanes.findIndex((l) => !l.addr);
      if (i < 0) { i = 0; for (let k = 1; k < this.lanes.length; k++) if (this.lanes[k].lastT < this.lanes[i].lastT) i = k; }
      this.lanes[i] = { addr, lastT: now, born: now };
    }
    this.lanes[i].lastT = now;
    return i;
  },
  spawn(x, fired) {
    this.judged++;
    if (reducedMotion) { this.pulse[ROUTE_OF[x.action]] = performance.now(); if (fired.length) this.fire(x, fired); return; }
    const now = performance.now();
    const lane = this.lane(x.src, now);
    // Dense bursts are thinned on screen only (the counters stay exact); a rule firing always shows.
    if (!fired.length && this.particles.length > 260) return;
    if (!fired.length && this.budget > 14) return;
    this.budget++;
    const quiet = x.hint === "NONE" && x.kind === "PACKET" && x.action === "ALLOW";
    this.particles.push({ lane, ly: this.geo.ys[lane], action: x.action, dest: ROUTE_OF[x.action] || "real", born: now,
      fired, x, small: quiet, jitter: (Math.random() - 0.5) * 10 });
  },
  fire(x, fired) {
    const now = performance.now();
    for (const f of fired) this.flash[f] = { t: now, color: this.colors[x.action] || this.colors.steel };
    const r = fired.map((f) => "+" + Math.round(cfg(RULE[f] ? RULE[f].pts : "", 0) || (Number(x.score) - Number(x.score_before))) + " " + (RULE[f] ? RULE[f].label : f)).join("  ");
    this.floaters.push({ t: now, text: r, sub: x.src + "  " + (x.action === "REDIRECT" ? "sent to a decoy" : x.action === "BLOCK" ? "blocked" : x.action === "WATCH" ? "now watched" : "noted"), color: this.colors[x.action] || this.colors.ink });
    if (this.floaters.length > 3) this.floaters.shift();
  },
  bez(p, t) {
    const u = 1 - t;
    return [u * u * u * p[0] + 3 * u * u * t * p[2] + 3 * u * t * t * p[4] + t * t * t * p[6],
      u * u * u * p[1] + 3 * u * u * t * p[3] + 3 * u * t * t * p[5] + t * t * t * p[7]];
  },
  inPath(ly) {
    const g = this.geo, x0 = g.srcX + 10, x3 = g.ex - g.R * 0.92, y3 = g.ey + (ly - g.ey) * 0.18;
    return [x0, ly, x0 + (x3 - x0) * 0.55, ly, x0 + (x3 - x0) * 0.45, y3, x3, y3];
  },
  outPath(dest) {
    const g = this.geo, dy = g.dests[dest], x0 = g.ex + g.R * 0.92, y0 = g.ey + (dy - g.ey) * 0.18, x3 = g.dx - g.boxW / 2;
    return [x0, y0, x0 + (x3 - x0) * 0.5, y0, x0 + (x3 - x0) * 0.5, dy, x3, dy];
  },
  draw(now) {
    const c = this.ctx, g = this.geo, C = this.colors;
    if (!g) return;
    this.budget = Math.max(0, this.budget - 0.9);  // about 50 new particles a second at most
    c.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    c.clearRect(0, 0, this.w, this.h);
    const idle = !S.records;
    const clockUs = Player.now();

    // destination activity (glow on the path) decays after each arrival
    const act = {};
    for (const d of ["real", "decoy", "dropped"]) act[d] = Math.max(0, 1 - (now - (this.pulse[d] || 0)) / 900);

    // paths: sources -> engine
    this.laneHit = [];
    c.lineWidth = 1;
    this.lanes.forEach((l, i) => {
      const p = this.inPath(g.ys[i]);
      c.strokeStyle = l.addr ? "rgba(127,166,214,.22)" : "rgba(127,166,214,.08)";
      c.beginPath(); c.moveTo(p[0], p[1]); c.bezierCurveTo(p[2], p[3], p[4], p[5], p[6], p[7]); c.stroke();
    });
    // engine -> destinations
    const destColor = { real: C.ALLOW, decoy: C.REDIRECT, dropped: C.BLOCK };
    for (const d of ["real", "decoy", "dropped"]) {
      const p = this.outPath(d);
      c.strokeStyle = destColor[d];
      c.globalAlpha = 0.16 + act[d] * 0.5;
      c.lineWidth = 1.2 + act[d] * 2;
      c.beginPath(); c.moveTo(p[0], p[1]); c.bezierCurveTo(p[2], p[3], p[4], p[5], p[6], p[7]); c.stroke();
    }
    c.globalAlpha = 1;

    // source labels
    c.font = "500 12px " + css("--mono");
    c.textAlign = "right"; c.textBaseline = "middle";
    this.lanes.forEach((l, i) => {
      const y = g.ys[i];
      if (!l.addr) {
        c.fillStyle = "rgba(95,115,146,.45)";
        c.beginPath(); c.arc(g.srcX + 4, y, 2.5, 0, Math.PI * 2); c.fill();
        return;
      }
      const s = S.sources.get(l.addr);
      const st = s ? standing(s, clockUs) : { action: "ALLOW", score: 0 };
      const col = C[st.action];
      const age = Math.min(1, (now - l.born) / 400);
      c.globalAlpha = 0.35 + 0.65 * age;
      const tw = c.measureText(l.addr).width;
      if (st.action !== "ALLOW") {  // a judged source wears its decision
        c.fillStyle = col + "22"; c.strokeStyle = col + "aa";
        roundRect(c, g.srcX - tw - 22, y - 11, tw + 30, 22, 11); c.fill(); c.stroke();
      }
      c.fillStyle = C.ink; c.fillText(l.addr, g.srcX - 4, y);
      c.fillStyle = col;
      c.beginPath(); c.arc(g.srcX + 4, y, 3.5, 0, Math.PI * 2); c.fill();
      if (st.action === "REDIRECT" || st.action === "BLOCK") {
        c.font = "10px " + css("--sans"); c.fillStyle = col;
        c.fillText(st.action === "REDIRECT" ? "decoy " + Math.ceil(st.banLeft || 0) + " s" : "blocked " + Math.ceil(st.banLeft || 0) + " s", g.srcX - 4, y + 15);
        c.font = "500 12px " + css("--mono");
      }
      c.globalAlpha = 1;
      this.laneHit.push({ addr: l.addr, x0: g.srcX - tw - 24, x1: g.srcX + 10, y });
    });
    c.textAlign = "left";
    c.font = "11px " + css("--sans"); c.fillStyle = C.dim;
    c.fillText("Sources", Math.max(10, g.srcX - 120), 14);

    // destinations
    const counts = S.conns ? S.routes : S.actionRoutes;
    const titles = { real: ["Real service", S.conns ? "the protected website" : "would reach the website"],
      decoy: ["Decoy", "HTTP, FTP and banner traps"], dropped: ["Blocked", "connection refused"] };
    for (const d of ["real", "decoy", "dropped"]) {
      const x = g.dx - g.boxW / 2, y = g.dests[d] - g.boxH / 2, col = destColor[d];
      c.save();
      c.shadowColor = col; c.shadowBlur = 6 + act[d] * 22;
      c.fillStyle = "#172640"; c.strokeStyle = col; c.globalAlpha = 1; c.lineWidth = 1.2;
      roundRect(c, x, y, g.boxW, g.boxH, 9); c.fill();
      c.shadowBlur = 0; c.globalAlpha = 0.55 + act[d] * 0.45; c.stroke();
      c.restore();
      c.textBaseline = "alphabetic";
      c.fillStyle = C.ink; c.font = "600 13px " + css("--sans");
      c.fillText(titles[d][0], x + 12, y + (g.boxW < 140 ? 19 : 22));
      if (g.boxW >= 140) { c.fillStyle = C.muted; c.font = "10.5px " + css("--sans"); c.fillText(titles[d][1], x + 12, y + 39); }
      c.textAlign = "right"; c.fillStyle = col; c.font = "500 " + (g.boxW < 140 ? 15 : 19) + "px " + css("--mono");
      c.fillText(fmtN(counts[d]), x + g.boxW - 10, y + (g.boxW < 140 ? 38 : 25));
      c.textAlign = "left";
    }

    // the engine: core plus a ring of rule segments that light up when a rule fires
    const R = g.R, ex = g.ex, ey = g.ey;
    const pulse = Math.max(0, 1 - (now - this.core) / 500);
    const breathe = idle ? 0.5 + 0.5 * Math.sin(now / 900) : 0;
    c.save();
    const grad = c.createRadialGradient(ex, ey, R * 0.1, ex, ey, R);
    grad.addColorStop(0, "#26406a"); grad.addColorStop(1, "#162640");
    c.fillStyle = grad;
    c.shadowColor = C.steel; c.shadowBlur = 10 + pulse * 26 + breathe * 14;
    c.beginPath(); c.arc(ex, ey, R, 0, Math.PI * 2); c.fill();
    c.restore();
    c.strokeStyle = "rgba(127,166,214," + (0.35 + pulse * 0.5) + ")"; c.lineWidth = 1.2;
    c.beginPath(); c.arc(ex, ey, R, 0, Math.PI * 2); c.stroke();
    const seg = (Math.PI * 2) / RULES.length;
    RULES.forEach((rule, i) => {
      const a0 = -Math.PI / 2 + i * seg + 0.07, a1 = a0 + seg - 0.14;
      const f = this.flash[rule.id];
      const k = f ? Math.max(0, 1 - (now - f.t) / 1600) : 0;
      c.save();
      c.lineWidth = 6; c.lineCap = "round";
      c.strokeStyle = k > 0 ? f.color : "rgba(127,166,214,.18)";
      c.globalAlpha = k > 0 ? 0.35 + 0.65 * k : 1;
      if (k > 0) { c.shadowColor = f.color; c.shadowBlur = 18 * k; }
      c.beginPath(); c.arc(ex, ey, R + 11, a0, a1); c.stroke();
      c.restore();
      if (g.narrow) return;  // no room for the labels on a phone: the lit segment still shows
      const am = (a0 + a1) / 2, lr = R + 27;
      c.font = "600 9.5px " + css("--mono");
      c.textAlign = "center"; c.textBaseline = "middle";
      c.fillStyle = k > 0 ? f.color : C.dim;
      c.fillText(rule.short, ex + Math.cos(am) * lr, ey + Math.sin(am) * lr);
    });
    c.textAlign = "center"; c.textBaseline = "alphabetic";
    c.fillStyle = C.muted; c.font = "11px " + css("--sans");
    c.fillText(g.narrow ? "Engine" : "Decision engine", ex, ey - R * 0.28);
    c.fillStyle = C.ink; c.font = "500 " + Math.round(R * 0.42) + "px " + css("--mono");
    c.fillText(fmtN(this.judged || Object.values(S.actions).reduce((a, b) => a + b, 0)), ex, ey + R * 0.16);
    c.fillStyle = C.dim; c.font = "10px " + css("--sans");
    if (!g.narrow) c.fillText("events judged", ex, ey + R * 0.45);

    // particles: steel on the way in, the decision's colour on the way out
    const IN = 650, HOLD = 140, OUT = 780;
    c.globalCompositeOperation = "lighter";
    const keep = [];
    for (const p of this.particles) {
      const age = now - p.born;
      let pos, spr, size;
      if (age < IN) {
        const t = easeIO(age / IN);
        pos = this.bez(this.inPath(p.ly), t);
        spr = this.sprites.steel; size = p.small ? 10 : 16;
        for (let k = 1; k <= 3; k++) {  // a short trail
          const tt = easeIO(Math.max(0, (age - k * 28) / IN));
          const q = this.bez(this.inPath(p.ly), tt);
          c.globalAlpha = 0.25 / k; c.drawImage(spr, q[0] - size / 2, q[1] - size / 2, size, size);
        }
      } else if (age < IN + HOLD) {
        if (!p.judged) { p.judged = true; this.core = now; if (p.fired.length) this.fire(p.x, p.fired); }
        pos = [ex + Math.cos(p.jitter) * R * 0.5, ey + p.jitter * 2]; spr = this.sprites[p.action] || this.sprites.steel; size = p.small ? 10 : 18;
      } else if (age < IN + HOLD + OUT) {
        const t = easeIO((age - IN - HOLD) / OUT);
        pos = this.bez(this.outPath(p.dest), t);
        spr = this.sprites[p.action] || this.sprites.steel; size = (p.small ? 10 : 17) + (p.fired.length ? 8 : 0);
        for (let k = 1; k <= 3; k++) {
          const tt = easeIO(Math.max(0, (age - IN - HOLD - k * 30) / OUT));
          const q = this.bez(this.outPath(p.dest), tt);
          c.globalAlpha = 0.28 / k; c.drawImage(spr, q[0] - size / 2, q[1] - size / 2, size, size);
        }
      } else {
        this.pulse[p.dest] = now;
        continue;
      }
      c.globalAlpha = p.small ? 0.55 : 1;
      c.drawImage(spr, pos[0] - size / 2, pos[1] - size / 2, size, size);
      keep.push(p);
    }
    this.particles = keep;
    c.globalCompositeOperation = "source-over";
    c.globalAlpha = 1;

    // rule firings rise out of the engine and fade
    c.textAlign = "center";
    this.floaters = this.floaters.filter((f) => now - f.t < 2600);
    if (g.narrow && this.floaters.length > 1) this.floaters = this.floaters.slice(-1);
    this.floaters.forEach((f, i) => {
      const k = (now - f.t) / 2600;
      const slot = this.floaters.length - 1 - i;
      const y = ey - R - 40 - slot * 33 - k * 6;
      c.globalAlpha = (k < 0.08 ? k / 0.08 : 1 - Math.max(0, (k - 0.6) / 0.4)) * (slot ? 0.55 : 1);
      c.font = "600 13px " + css("--mono"); c.fillStyle = f.color;
      c.save(); c.shadowColor = f.color; c.shadowBlur = 10; c.fillText(f.text, ex, y); c.restore();
      if (!g.narrow) { c.font = "11px " + css("--mono"); c.fillStyle = C.muted; c.fillText(f.sub, ex, y + 15); }
    });
    c.globalAlpha = 1; c.textAlign = "left";
  },
};
function easeIO(t) { return t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2; }
function roundRect(c, x, y, w, h, r) {
  c.beginPath(); c.moveTo(x + r, y); c.arcTo(x + w, y, x + w, y + h, r); c.arcTo(x + w, y + h, x, y + h, r);
  c.arcTo(x, y + h, x, y, r); c.arcTo(x, y, x + w, y, r); c.closePath();
}

// ---- headline stats (from the engine's stat records) ---------------------------------------------------
const STATS = [
  { k: "events", label: "Events judged", color: "--steel" },
  { k: "tracked_sources", label: "Sources tracked", color: "--steel" },
  { k: "allow", label: "Allowed", color: "--allow" },
  { k: "watch", label: "Watched", color: "--watch" },
  { k: "redirect", label: "Sent to decoy", color: "--redirect" },
  { k: "block", label: "Blocked", color: "--block" },
  { k: "brute_force", label: "Password attacks", color: "--redirect" },
  { k: "bans_expired", label: "Bans expired", color: "--steel" },
];
function buildStats() {
  const box = $("stats");
  for (const s of STATS) {
    const d = el("div", "stat");
    d.title = "stat." + s.k;
    const l = el("div", "lbl");
    const dot = el("i"); dot.style.background = "var(" + s.color + ")";
    l.append(dot, s.label);
    const n = el("div", "num", "-");
    n.id = "st-" + s.k;
    const g = svg("svg", { viewBox: "0 0 120 20", preserveAspectRatio: "none", "aria-hidden": "true" });
    g.appendChild(svg("path", { class: "a", id: "sa-" + s.k, style: "fill:var(" + s.color + ")" }));
    g.appendChild(svg("path", { class: "l", id: "sl-" + s.k, style: "stroke:var(" + s.color + ")" }));
    d.append(l, n, g);
    box.appendChild(d);
  }
}
function renderStats() {
  const last = S.stats[S.stats.length - 1];
  for (const s of STATS) {
    $("st-" + s.k).textContent = last ? fmtN(last[s.k]) : "-";
    const vals = S.stats.slice(-60).map((r) => Number(r[s.k] || 0));
    if (vals.length < 2) { $("sl-" + s.k).setAttribute("d", ""); $("sa-" + s.k).setAttribute("d", ""); continue; }
    const max = Math.max(...vals), min = Math.min(...vals);
    const pts = vals.map((v, i) => [(i / (vals.length - 1)) * 120, 18 - ((v - min) / (max - min || 1)) * 16]);
    const line = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" ");
    $("sl-" + s.k).setAttribute("d", line);
    $("sa-" + s.k).setAttribute("d", line + " L120 20 L0 20 Z");
  }
}

// ---- threat levels ---------------------------------------------------------------------------------------
const threatRows = new Map();
function threatRow(addr) {
  let r = threatRows.get(addr);
  if (r) return r;
  const b = el("button", "threat"); b.type = "button";
  const ipBox = el("div");
  const ip = el("div", "ip", addr), sub = el("div", "addr-sub");
  ipBox.append(ip, sub);
  const meter = el("div", "meter");
  const fill = el("div", "f");
  meter.appendChild(fill);
  const ticks = ["w", "r", "b"].map((k) => { const t = el("div", "t " + k); meter.appendChild(t); return t; });
  const state = el("div", "state");
  const tl = svg("svg", { class: "tl", viewBox: "0 0 200 20", preserveAspectRatio: "none", "aria-hidden": "true" });
  const note = el("div", "note");
  b.append(ipBox, meter, state, el("div"), tl, note);
  ipBox.style.gridRow = "1 / span 2";
  b.addEventListener("click", () => openStory(addr));
  r = { el: b, fill, ticks, state, tl, note, sub };
  threatRows.set(addr, r);
  return r;
}
function renderThreats() {
  const box = $("threats");
  const now = Player.now();
  const list = [...S.sources.values()].filter((s) => s.ex.length || s.lastDecision).map((s) => ({ s, st: standing(s, now) }));
  list.sort((a, b) => rank(b.st.action) - rank(a.st.action) || b.st.score - a.st.score || rank(b.s.worst) - rank(a.s.worst) || (a.s.addr < b.s.addr ? -1 : 1));
  const shown = list.slice(0, 8);
  const keep = new Set(shown.map((x) => x.s.addr));
  for (const [a, r] of threatRows) if (!keep.has(a)) { r.el.remove(); threatRows.delete(a); }
  let empty = box.querySelector(".empty-line");
  if (!shown.length) {
    if (!empty) box.appendChild(el("div", "empty-line", "No sources yet. Every source that sends traffic gets a meter here."));
  } else if (empty) empty.remove();
  const max = Math.max(cfg("score_block", 90) * 1.2, 100);
  const th = [cfg("score_watch", 30), cfg("score_redirect", 60), cfg("score_block", 90)];
  shown.forEach(({ s, st }, i) => {
    const r = threatRow(s.addr);
    r.fill.className = "f bg-" + st.action;
    r.fill.style.width = Math.min(100, (st.score / max) * 100) + "%";
    r.ticks.forEach((t, k) => { t.style.left = (th[k] / max) * 100 + "%"; });
    r.state.className = "state c-" + st.action;
    r.state.textContent = st.action === "REDIRECT" ? "DECOY" : st.action;
    const lastFire = s.fires[s.fires.length - 1];
    r.sub.textContent = lastFire ? lastFire.rules.map((f) => (RULE[f] ? RULE[f].label : f)).join(", ") : s.ex.length + " events";
    r.note.textContent = st.banLeft ? Math.ceil(st.banLeft) + " s left" : st.decaying ? "cooling " + fmt1(st.score) : st.score ? fmt1(st.score) : "";
    drawTimeline(r.tl, s, now, max);
    if (box.children[i] !== r.el) box.insertBefore(r.el, box.children[i] || null);
  });
  if (list.length > shown.length) {
    let more = box.querySelector(".more");
    if (!more) { more = el("div", "empty-line more"); box.appendChild(more); }
    more.textContent = "+" + (list.length - shown.length) + " quieter sources (all in the packet stream)";
    box.appendChild(more);
  } else { const m = box.querySelector(".more"); if (m) m.remove(); }
}
// The last 60 seconds of one source: its score (with decay) and a mark wherever a rule fired.
function drawTimeline(g, s, now, max) {
  clear(g);
  const span = 60e6, t0 = now - span;
  const x = (t) => ((t - t0) / span) * 200, y = (v) => 19 - (Math.min(v, max) / max) * 17;
  g.appendChild(svg("line", { x1: 0, x2: 200, y1: 19.5, y2: 19.5, style: "stroke:var(--line-2)", "vector-effect": "non-scaling-stroke" }));
  const pts = [];
  let prev = null;
  for (const e of s.ex) {
    if (e.t < t0 - 30e6) { prev = e; continue; }
    if (!pts.length && prev) pts.push([x(Math.max(t0, prev.t)), y(Number(prev.score))]);
    pts.push([x(e.t), y(Number(e.score_before))], [x(e.t), y(Number(e.score))]);
    prev = e;
  }
  const st = standing(s, now);
  if (pts.length) pts.push([200, y(st.score)]);
  else if (st.score) pts.push([0, y(st.score)], [200, y(st.score)]);
  if (pts.length > 1) g.appendChild(svg("path", { d: pts.map((p, i) => (i ? "L" : "M") + Math.max(0, p[0]).toFixed(1) + " " + p[1].toFixed(1)).join(" "), fill: "none", style: "stroke:var(--steel)", "stroke-width": 1.2, "vector-effect": "non-scaling-stroke", opacity: 0.8 }));
  for (const f of s.fires) {
    if (f.t < t0) continue;
    g.appendChild(svg("rect", { x: x(f.t) - 1.5, y: 1, width: 3, height: 18, rx: 1, style: "fill:var(--" + f.action.toLowerCase() + ")" }));
  }
}

// ---- decoy captures ---------------------------------------------------------------------------------------
let capRendered = 0;
function captureDetail(c) {
  const box = el("div", "what");
  for (const tok of String(c.detail || "").split(" ")) {
    const eq = tok.indexOf("=");
    if (eq > 0) {
      const k = tok.slice(0, eq), v = tok.slice(eq + 1);
      box.append(el("span", "k", k + " "), el("span", /^(pass|password)$/i.test(k) ? "cred" : "", v || "(empty)"), " ");
    } else box.append(el("span", "", tok), " ");
  }
  return box;
}
function renderCaptures() {
  const ol = $("captures");
  const total = S.captures.length;
  $("capture-count").textContent = total ? fmtN(total) + " captured" : "";
  if (total === capRendered) {
    const msg = Player.live ? "Nothing yet. Attackers sent to a decoy show up here with what they typed."
      : "A recording has no captures: the decoys only answer in the live honeypot. Switch to Live and simulate an attack.";
    const e = ol.querySelector(".empty-line");
    if (!total && !e) ol.appendChild(el("li", "empty-line", msg));
    else if (e && e.textContent !== msg) e.textContent = msg;
    return;
  }
  const fresh = S.captures.slice(0, total - capRendered).reverse();
  const empty = ol.querySelector(".empty-line"); if (empty) empty.remove();
  for (const c of fresh) {
    const li = el("li", "cap" + (c.fresh ? " fresh" : ""));
    li.append(el("span", "svc", c.service), el("span", "who", c.src), el("span", "when", rel(c.t)), captureDetail(c));
    li.addEventListener("click", () => openStory(c.src));
    ol.insertBefore(li, ol.firstChild);
  }
  while (ol.children.length > 60) ol.removeChild(ol.lastChild);
  capRendered = total;
}

// ---- packet stream ------------------------------------------------------------------------------------------
let streamRendered = 0;
const rowEls = new Map();
function rel(t) { return S.t0 && t ? ((t - S.t0) / 1e6).toFixed(3) : "-"; }
function info(row) {
  const parts = [];
  if (row.kind === "AUTH_ATTEMPT") parts.push("failed login at port " + row.dport);
  else if (row.kind === "CONN_OPEN") parts.push((row.sport || "?") + " → " + row.dport + " connected");
  else if (row.proto === "TCP") parts.push((row.sport || "?") + " → " + row.dport + " [" + flagsText(row.flags || 0) + "]");
  else if (row.proto === "UDP") parts.push((row.sport || "?") + " → " + row.dport);
  else parts.push(row.proto || row.kind || "");
  return parts.join(" ");
}
function fillRow(tr, row) {
  clear(tr);
  const x = row.x;
  const action = x ? x.action : "";
  const fired = x && x.fired;
  tr.className = (action ? "d-" + action : "") + (fired ? " fire" : "") + (story.addr === row.src && story.rowNo === row.no ? " sel" : "");
  const td = (cls, text) => { const c = el("td", cls, text); tr.appendChild(c); return c; };
  td("n", row.no); td("n", rel(row.t)); td("", row.src); td("n", row.dport); td("", row.proto || (row.kind === "AUTH_ATTEMPT" ? "FTP" : ""));
  const i = td("info", info(row));
  if (row.hint && row.hint !== "NONE") i.append(" ", el("span", "hint", row.hint));
  const d = td("dec c-" + (action || "x"), action ? (action === "REDIRECT" ? "DECOY" : action) : "");
  if (!action) d.textContent = "";
  td("rule", fired ? x.fired.replace(/,/g, " + ") : x && x.path === "sticky" ? "" : "");
  if (x && x.path === "sticky") { tr.lastChild.textContent = "banned"; tr.lastChild.className = "rule c-" + action; tr.lastChild.style.fontWeight = 400; }
}
function renderStream() {
  const body = $("stream-body");
  const wrap = $("stream");
  const atBottom = wrap.scrollHeight - wrap.scrollTop - wrap.clientHeight < 40;
  const frag = document.createDocumentFragment();
  for (let i = streamRendered; i < S.rows.length; i++) {
    const row = S.rows[i];
    const tr = el("tr");
    fillRow(tr, row);
    row.changed = false;
    tr.addEventListener("click", () => openStory(row.src, row.no));
    rowEls.set(row.no, tr);
    frag.appendChild(tr);
  }
  // rows whose decision arrived after they were drawn
  for (let i = Math.max(0, streamRendered - 40); i < streamRendered; i++) {
    const row = S.rows[i];
    if (row && row.changed && rowEls.get(row.no)) { fillRow(rowEls.get(row.no), row); row.changed = false; }
  }
  streamRendered = S.rows.length;
  if (frag.childNodes.length) body.appendChild(frag);
  while (body.children.length > 600) { const f = body.firstChild; rowEls.delete(Number(f.firstChild.textContent)); body.removeChild(f); }
  $("stream-count").textContent = S.rows.length ? fmtN(S.rows.length) + " events" : "";
  if (!S.rows.length && !body.children.length) {
    const tr = el("tr"); const td = el("td", "empty-line", "No packets yet."); td.colSpan = 8; tr.appendChild(td); body.appendChild(tr);
  } else { const e = body.querySelector(".empty-line"); if (e && S.rows.length) e.parentNode.remove(); }
  if (atBottom || follow) { wrap.scrollTop = wrap.scrollHeight; $("jump").hidden = true; }
  else if (frag.childNodes.length) $("jump").hidden = false;
}
let follow = true;

// ---- the source story (detail pane) ---------------------------------------------------------------------------
const story = { addr: null, rowNo: null };
function openStory(addr, rowNo) {
  story.addr = addr;
  const s = S.sources.get(addr);
  if (rowNo === undefined && s) {  // default to the first rule firing, the moment that matters
    const f = s.fires[0];
    rowNo = f ? f.row.no : (S.rows.filter((r) => r.src === addr).pop() || {}).no;
  }
  story.rowNo = rowNo;
  $("story").hidden = false;
  renderStory();
  for (const [no, tr] of rowEls) tr.classList.toggle("sel", tr.firstChild && tr.childNodes[2].textContent === addr && no === rowNo);
}
function closeStory() { story.addr = null; story.rowNo = null; $("story").hidden = true; for (const tr of rowEls.values()) tr.classList.remove("sel"); }

function scoreChart(s, sel) {
  const W = 600, H = 200, L = 30, R = 74, T = 26, B = 22;
  const ex = s.ex;
  const now = Player.now();
  const first = ex[0].t, last = ex[ex.length - 1].t;
  const t1 = Math.max(last + Math.max(3e6, (last - first) * 0.25), Math.min(now, last + 60e6));
  const t0 = first - Math.max(1e6, (t1 - first) * 0.08);
  const maxS = Math.max(cfg("score_block", 90) * 1.15, ...ex.map((e) => Number(e.score) * 1.1));
  const x = (t) => L + ((t - t0) / (t1 - t0 || 1)) * (W - L - R), y = (v) => T + (1 - v / maxS) * (H - T - B);
  const g = svg("svg", { viewBox: "0 0 " + W + " " + H, class: "chart", role: "img", "aria-label": "Score of " + s.addr + " over time" });
  for (const e of ex) if ((e.action === "REDIRECT" || e.action === "BLOCK") && e.fired && e.expires) {
    const a = x(e.t), b = x(Math.min(e.expires, t1));
    g.appendChild(svg("rect", { x: a, y: T, width: Math.max(1, b - a), height: H - T - B, style: "fill:var(--" + e.action.toLowerCase() + ");opacity:.1" }));
  }
  for (const [k, cls, lbl] of [["score_watch", "watch", "WATCH"], ["score_redirect", "redirect", "DECOY"], ["score_block", "block", "BLOCK"]]) {
    const v = cfg(k, { score_watch: 30, score_redirect: 60, score_block: 90 }[k]);
    g.appendChild(svg("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), style: "stroke:var(--" + cls + ")", "stroke-dasharray": "4 4", opacity: 0.7 }));
    const t = svg("text", { x: W - R + 6, y: y(v) + 3.5, style: "fill:var(--" + cls + ")" }); t.textContent = lbl + " " + v; g.appendChild(t);
  }
  g.appendChild(svg("line", { x1: L, x2: W - R, y1: H - B, y2: H - B, style: "stroke:var(--line-2)" }));
  const ta = svg("text", { x: L, y: H - 6 }); ta.textContent = rel(t0) + " s"; g.appendChild(ta);
  const tb = svg("text", { x: W - R, y: H - 6, "text-anchor": "end" }); tb.textContent = rel(t1) + " s"; g.appendChild(tb);
  let d = "";
  d = "M" + x(t0).toFixed(1) + " " + y(0).toFixed(1);
  ex.forEach((e) => { d += " L" + x(e.t).toFixed(1) + " " + y(Number(e.score_before)).toFixed(1) + " L" + x(e.t).toFixed(1) + " " + y(Number(e.score)).toFixed(1); });
  const st = standing(s, Math.min(now, t1));
  d += " L" + x(Math.min(now, t1)).toFixed(1) + " " + y(st.score).toFixed(1);
  g.appendChild(svg("path", { d, fill: "none", style: "stroke:var(--ink)", "stroke-width": 1.6, opacity: 0.85 }));
  for (const f of s.fires) {
    const cx = x(f.t), cy = y(f.after);
    g.appendChild(svg("circle", { cx, cy, r: 5, style: "fill:var(--" + f.action.toLowerCase() + ");stroke:var(--bg);stroke-width:2" }));
    const t = svg("text", { x: cx, y: cy - 9, "text-anchor": "middle", style: "fill:var(--" + f.action.toLowerCase() + ");font-weight:600" });
    t.textContent = "+" + Math.round(f.after - f.before) + " " + f.rules.map((r) => (RULE[r] ? RULE[r].short : r)).join("+");
    g.appendChild(t);
  }
  if (sel && sel.x) g.appendChild(svg("line", { x1: x(sel.t), x2: x(sel.t), y1: T - 6, y2: H - B, style: "stroke:var(--focus)", "stroke-width": 1.2 }));
  return g;
}

function explainSteps(e) {
  const steps = [];
  const fired = e.fired ? e.fired.split(",") : [];
  if (e.path === "acl") return ["A static ACL entry matched this address, so no rule ran: the ACL decides."];
  if (e.path === "sticky") {
    steps.push("Already under a " + e.action + " ban until " + rel(e.expires) + " s. Bans are sticky: no rules run, the same decision repeats.");
    if (e.kind === "AUTH_ATTEMPT") steps.push("Failed logins are still counted: a burst can lengthen a decoy ban, never escalate it to BLOCK.");
    return steps;
  }
  if (e.kind === "CONN_OPEN") steps.push("A completed connection to port " + e.dport + ". Connections always count as probes.");
  else if (e.kind === "AUTH_ATTEMPT") steps.push("A failed login reported by a decoy.");
  else steps.push("A packet to port " + e.dport + (e.hint && e.hint !== "NONE" ? ", which the parser hinted " + e.hint + "." : " with no probe hint, so the scan rules ignore it."));
  if (Number(e.score_before) > 0) steps.push("Leftover score after decay: " + fmt1(e.score_before) + ".");
  for (const f of fired) {
    const p = cfg(RULE[f] ? RULE[f].pts : "", 0);
    if (f === "TRAP_HIT") steps.push("Port " + e.dport + " is a trap port: +" + p + ".");
    if (f === "PORT_SWEEP") steps.push(e.ports + " distinct ports within " + cfg("sweep_window_s", 10) + " s reached the limit of " + cfg("port_sweep_distinct", 10) + ": +" + p + ".");
    if (f === "SLOW_SWEEP") steps.push(cfg("slow_sweep_distinct", 15) + " distinct ports within " + cfg("slow_sweep_window_s", 300) + " s. Each probe was slow enough to stay under the fast rule (" + cfg("port_sweep_distinct", 10) + " in " + cfg("sweep_window_s", 10) + " s), but together they are a sweep: +" + p + ".");
    if (f === "SYN_RATE") steps.push(e.syn + " half-open connections within " + cfg("syn_window_s", 5) + " s, more than " + cfg("syn_rate_max", 50) + ": +" + p + ".");
    if (f === "BRUTE_FORCE") steps.push(e.auth + " failed logins within " + cfg("auth_window_s", 30) + " s: +" + p + ".");
    if (f === "BAD_FLAGS") steps.push(e.hint + " is a forged-flags packet: +" + p + ". One alone only reaches WATCH, because its sender can be spoofed.");
  }
  if (!fired.length && e.ports >= 0) steps.push("Counted toward the sweep: " + e.ports + " of " + cfg("port_sweep_distinct", 10) + " distinct ports in " + cfg("sweep_window_s", 10) + " s.");
  if (!fired.length && e.slow_ports >= 0) steps.push("Counted toward the slow sweep: " + e.slow_ports + " of " + cfg("slow_sweep_distinct", 15) + " distinct ports in " + cfg("slow_sweep_window_s", 300) + " s.");
  if (!fired.length && e.auth >= 0) steps.push("Failed logins so far: " + e.auth + " of " + cfg("bruteforce_attempts", 5) + " in " + cfg("auth_window_s", 30) + " s.");
  steps.push("Score " + fmt1(e.score_before) + " → " + fmt1(e.score) + " (WATCH at " + cfg("score_watch", 30) + ", decoy at " + cfg("score_redirect", 60) + ", BLOCK at " + cfg("score_block", 90) + ").");
  if (e.cap === "first_offence_block") steps.push("High enough to BLOCK, but a first offence never blocks: it goes to the decoy instead.");
  if (e.cap === "no_fresh_offence") steps.push("Leftover score alone cannot start a ban: WATCH.");
  if (e.cap === "brute_only") steps.push("Password guessing alone keeps the attacker at the decoy, where credentials keep being captured.");
  if ((e.action === "REDIRECT" || e.action === "BLOCK") && fired.length) steps.push((e.action === "REDIRECT" ? "Sent to a decoy" : "Blocked") + " until " + rel(e.expires) + " s.");
  return steps;
}

function treeNode(title, rows, open) {
  const d = el("details");
  if (open) d.open = true;
  d.appendChild(el("summary", "", title));
  for (const [k, v] of rows) {
    const r = el("div", "row");
    r.appendChild(el("span", "k", k));
    const vv = el("span", "v");
    if (v instanceof Node) vv.appendChild(v); else vv.textContent = v === undefined || v === null || v === "" ? "-" : String(v);
    r.appendChild(vv);
    d.appendChild(r);
  }
  return d;
}

function renderStory() {
  if (!story.addr) return;
  const s = S.sources.get(story.addr);
  const title = clear($("story-title"));
  const body = clear($("story-body"));
  if (!s) { body.appendChild(el("p", "empty-line", "No events from this source yet.")); return; }
  const now = Player.now();
  const st = standing(s, now);
  const t = el("div", "story-title");
  const ipl = el("div", "story-ip", s.addr);
  ipl.appendChild(el("span", "pill c-" + st.action, st.action === "REDIRECT" ? "IN DECOY" : st.action));
  t.append(ipl, el("div", "story-sub", fmtN(s.ex.length || s.events) + " events, first seen at " + rel(s.firstT || (s.ex[0] || {}).t) + " s" +
    (st.banLeft ? ", ban ends in " + Math.ceil(st.banLeft) + " s" : st.score ? ", score " + fmt1(st.score) + " and cooling" : "")));
  title.appendChild(t);

  // the journey: where this source's traffic went
  const counts = { real: 0, decoy: 0, dropped: 0 };
  if (s.routes.real + s.routes.decoy + s.routes.dropped) Object.assign(counts, s.routes);
  else for (const e of s.ex) counts[ROUTE_OF[e.action]]++;
  const j = el("div", "journey");
  for (const [k, lbl, cls] of [["real", "reached the real service", "c-ALLOW"], ["decoy", "diverted to a decoy", "c-REDIRECT"], ["dropped", "blocked", "c-BLOCK"]]) {
    const d = el("div"); d.append(el("b", cls, fmtN(counts[k])), el("span", "", lbl)); j.appendChild(d);
  }
  body.appendChild(j);

  const sel = S.rows.find((r) => r.no === story.rowNo);
  if (s.ex.length) {
    const sec = el("section");
    sec.appendChild(el("h3", "", "Threat score over time"));
    sec.appendChild(scoreChart(s, sel));
    body.appendChild(sec);
  }
  if (s.fires.length) {
    const sec = el("section");
    sec.appendChild(el("h3", "", "What tripped the engine"));
    const ul = el("ul", "fires");
    for (const f of s.fires) {
      const li = el("li");
      li.append(el("span", "t", rel(f.t) + " s"), el("span", "", f.rules.map((r) => (RULE[r] ? RULE[r].label : r)).join(" and ") + ", score " + fmt1(f.before) + " → " + fmt1(f.after)),
        el("span", "pts c-" + f.action, "+" + Math.round(f.after - f.before) + "  " + (f.action === "REDIRECT" ? "DECOY" : f.action)));
      li.addEventListener("click", () => { story.rowNo = f.row.no; renderStory(); });
      ul.appendChild(li);
    }
    sec.appendChild(ul);
    body.appendChild(sec);
  }
  if (sel) {
    const sec = el("section");
    sec.appendChild(el("h3", "", "Event " + sel.no + ", decoded"));
    const tree = el("div", "tree");
    tree.appendChild(treeNode("Frame " + sel.no + ": " + (sel.kind || "") + " at " + rel(sel.t) + " s", [
      ["time", rel(sel.t) + " s" + (Player.live ? "  (" + new Date(sel.t / 1000).toLocaleTimeString() + ")" : "")], ["record t", sel.t]], false));
    const bits = el("span", "bits");
    for (const [n, b] of TCP_BITS) bits.appendChild(el("span", (sel.flags || 0) & b ? "on" : "", n));
    const flagsV = el("span", "", "0x" + Number(sel.flags || 0).toString(16).padStart(2, "0"));
    flagsV.appendChild(bits);
    tree.appendChild(treeNode("Event (contract v1)", [["kind", sel.kind], ["proto", sel.proto], ["src", sel.src + (sel.sport ? " port " + sel.sport : "")],
      ["dst", (sel.dst || "-") + " port " + sel.dport], ["tcp_flags", flagsV], ["hint", sel.hint]], true));
    const x = sel.x;
    if (x) {
      const cnt = (v, lim) => (v < 0 ? "not evaluated" : v + " of " + lim);
      tree.appendChild(treeNode("Engine evaluation", [["path", x.path], ["score", fmt1(x.score_before) + " → " + fmt1(x.score)],
        ["fired", x.fired || "nothing"], ["held back by", x.cap || "-"], ["ports in window", cnt(x.ports, cfg("port_sweep_distinct", 10))],
        ["ports in slow window", cfg("slow_sweep_distinct", 15) > 0 ? cnt(x.slow_ports, cfg("slow_sweep_distinct", 15)) : "off"],
        ["SYN-only in window", cnt(x.syn, cfg("syn_rate_max", 50))], ["failed logins", cnt(x.auth, cfg("bruteforce_attempts", 5))], ["strikes", x.strikes]], true));
      tree.appendChild(treeNode("Decision", [["action", x.action], ["reason", x.reason], ["score", Math.trunc(Number(x.score))],
        ["expires", x.expires ? rel(x.expires) + " s" : "no ban"], ["route", ROUTE_OF[x.action] === "decoy" ? "decoy" : ROUTE_OF[x.action] === "dropped" ? "blocked" : "real service"]], true));
      const why = el("details"); why.open = true;
      why.appendChild(el("summary", "", "Why"));
      const ol = el("ol", "why");
      for (const step of explainSteps(x)) ol.appendChild(el("li", "", step));
      why.appendChild(ol);
      tree.appendChild(why);
    }
    sec.appendChild(tree);
    body.appendChild(sec);
  }
  if (s.captures.length) {
    const sec = el("section");
    sec.appendChild(el("h3", "", "What it typed into the decoys"));
    const ol = el("ol", "captures");
    for (const c of s.captures.slice(-12).reverse()) {
      const li = el("li", "cap");
      li.append(el("span", "svc", c.service), el("span", "who", c.src), el("span", "when", rel(c.t)), captureDetail(c));
      ol.appendChild(li);
    }
    sec.appendChild(ol);
    body.appendChild(sec);
  }
  const rows = S.rows.filter((r) => r.src === s.addr);
  if (rows.length) {
    const sec = el("section");
    sec.appendChild(el("h3", "", "All events from " + s.addr));
    const wrap = el("div", "evs");
    const tb = el("table");
    for (const r of rows.slice(-400)) {
      const tr = el("tr", r.no === story.rowNo ? "sel" : "");
      const a = r.x ? r.x.action : "";
      tr.append(el("td", "", r.no), el("td", "", rel(r.t)), el("td", "", r.dport), el("td", "", info(r)), el("td", "c-" + a, a === "REDIRECT" ? "DECOY" : a), el("td", "", r.x && r.x.fired ? r.x.fired : ""));
      tr.addEventListener("click", () => { story.rowNo = r.no; renderStory(); });
      tb.appendChild(tr);
    }
    wrap.appendChild(tb);
    sec.appendChild(wrap);
    body.appendChild(sec);
    const selTr = wrap.querySelector("tr.sel");
    if (selTr) requestAnimationFrame(() => { wrap.scrollTop = selTr.offsetTop - 60; });
  }
}

// ---- empty and status states --------------------------------------------------------------------------------
let info_ = null, preparing = null;
function renderEmpty() {
  const box = $("flow-empty");
  const gw = info_ && info_.jobs.gateway && info_.jobs.gateway.state === "running";
  let show = false, title = "", text = "", live = true, rec = true;
  if (preparing) { show = true; title = "Preparing the recording"; text = "Generating the capture and replaying it through the engine. A few seconds."; live = rec = false; }
  else if (Player.live && !S.rows.length && !gw) { show = true; title = "Waiting for traffic"; text = "The honeypot is stopped. Start it and attack it from this machine, or watch a recorded attack."; }
  else if (Player.live && !S.rows.length && gw) { show = true; title = "Listening"; text = "The honeypot is up on loopback and nothing has connected yet."; $("btn-empty-live").textContent = "Simulate an attack"; }
  if (!gw) $("btn-empty-live").textContent = "Start the honeypot and attack it";
  box.hidden = !show;
  if (show) { $("empty-title").textContent = title; $("empty-text").textContent = text; $("btn-empty-live").hidden = !live; $("btn-empty-rec").hidden = !rec; }
  document.body.classList.toggle("is-live", Player.live && !!gw);
  const st = $("status");
  if (preparing) st.textContent = "Preparing " + preparing + "…";
  else if (Player.live) st.textContent = gw ? "Honeypot running on loopback" : S.rows.length ? "Honeypot stopped: showing its last session" : "Honeypot stopped";
  else st.textContent = "Recorded: " + (Player.log || "").replace(/^console\/replay\//, "").replace(/\.jsonl$/, "").replace(".", ", ") + " SYN mode";
  if (!Player.live) {
    const p = Player.progress();
    $("scrub-fill").style.width = (p * 100).toFixed(1) + "%";
    $("scrub").setAttribute("aria-valuenow", Math.round(p * 100));
    $("ptime").textContent = ((Player.clock - Player.tStart) / 1e6 > 0 ? ((Math.min(Player.clock, Player.tEnd) - Player.tStart) / 1e6).toFixed(1) : "0.0") + " / " + ((Player.tEnd - Player.tStart) / 1e6).toFixed(1) + " s";
  }
}

// ---- debug panel --------------------------------------------------------------------------------------------------
let dtab = "log", lastResult = null;
const OUT = [];
const testResults = [];
function kv(rows) {
  const d = el("div", "kv");
  for (const [k, v, note] of rows) { d.append(el("span", "k", k), el("span", "v", v)); if (note) d.appendChild(el("span", "note", note)); }
  return d;
}
function dsec(title, ...nodes) { const s = el("section", "dsec"); s.appendChild(el("h3", "", title)); s.append(...nodes); return s; }
function bars(obj) {
  const box = el("div", "bars");
  const e = Object.entries(obj).sort((a, b) => b[1] - a[1]);
  const max = Math.max(1, ...e.map((x) => x[1]));
  if (!e.length) box.appendChild(el("div", "empty-line", "none yet"));
  for (const [k, v] of e) {
    const b = el("div", "b"); const i = el("i"); i.style.width = (v / max) * 100 + "%";
    b.append(el("span", "", k), i, el("span", "n", fmtN(v))); box.appendChild(b);
  }
  return box;
}
let rawFilter = "", rawType = "";
function renderDebug() {
  if ($("debug").hidden) return;
  const b = $("dbody");
  const keepScroll = b.scrollTop;
  if (dtab === "log") {
    if (!b.querySelector(".raw")) {
      clear(b);
      const ctl = el("div", "dctl");
      const sel = el("select"); sel.id = "raw-type"; sel.setAttribute("aria-label", "Record type");
      for (const t of ["", "event", "explain", "decision", "conn", "decoy", "stat", "ds", "config"]) sel.appendChild(new Option(t || "all types", t));
      sel.value = rawType;
      sel.addEventListener("change", () => { rawType = sel.value; b.querySelector(".raw").dataset.n = ""; renderDebug(); });
      const q = el("input"); q.type = "search"; q.placeholder = "contains"; q.value = rawFilter; q.setAttribute("aria-label", "Filter raw records");
      q.addEventListener("input", () => { rawFilter = q.value.toLowerCase(); b.querySelector(".raw").dataset.n = ""; renderDebug(); });
      ctl.append(sel, q);
      b.append(dsec("Raw JSONL, newest last", ctl, el("pre", "raw")), el("p", "empty-line", ""));
    }
    const pre = b.querySelector(".raw");
    const sig = S.raw.length + "|" + S.records;
    if (pre.dataset.n === sig) return;
    pre.dataset.n = sig;
    clear(pre);
    const lines = S.raw.filter((r) => (r.bad || !rawType || r.type === rawType) && (!rawFilter || r.line.toLowerCase().includes(rawFilter))).slice(-250);
    for (const r of lines) {
      const d = el("div", r.bad ? "err" : r.type === "decision" ? "decision" : r.type === "decoy" ? "decoy" : "");
      d.textContent = (r.bad ? "PARSE ERROR  " : "") + r.line;
      pre.appendChild(d);
    }
    pre.scrollTop = pre.scrollHeight;
    b.lastChild.textContent = fmtN(S.records) + " records released" + (Player.live ? "" : " of " + fmtN(Player.queue.length)) + ", " + S.parseErrors + " parse errors, data/" + (S.log || "-");
    return;
  }
  clear(b);
  if (dtab === "rules") {
    b.appendChild(dsec("Rule firings", bars(Object.fromEntries(Object.entries(S.fired).map(([k, v]) => [RULE[k] ? RULE[k].label : k, v])))));
    b.appendChild(dsec("Decisions (every event)", bars(S.actions)));
    b.appendChild(dsec("Probe hints from the parser", bars(S.hints)));
    const lat = S.latency.slice(-200).sort((a, z) => a - z);
    b.appendChild(dsec("Health", kv([
      ["Parse errors in this log", fmtN(S.parseErrors)], ["MALFORMED packets", fmtN(S.malformed)],
      ["Update latency, median", lat.length ? Math.round(lat[Math.floor(lat.length / 2)]) + " ms" : Player.live ? "-" : "n/a (recording)"],
      ["Update latency, worst", lat.length ? Math.round(lat[lat.length - 1]) + " ms" : "-"],
      ["Frame time", frameMs.toFixed(1) + " ms"], ["Particles on screen", fmtN(Flow.particles.length)],
    ])));
  } else if (dtab === "engine") {
    const ds = S.ds[S.ds.length - 1], st = S.stats[S.stats.length - 1];
    const cap = cfg("max_tracked_sources", 100000);
    const g = el("div", "gauge"); const gi = el("i"); gi.style.width = ds ? Math.max(0.5, Math.min(100, (ds.tracked_sources / cap) * 100)) + "%" : "0"; g.appendChild(gi);
    b.appendChild(dsec("Source table (hash table with an LRU cap)", kv([["Tracked sources", ds ? fmtN(ds.tracked_sources) : "-"], ["LRU cap", fmtN(cap)]]), g,
      kv([["Table slots", ds ? fmtN(ds.table_slots) : "-"], ["Load factor", ds ? Number(ds.load_factor).toFixed(2) : "-"],
        ["Approx. memory", ds ? (ds.approx_bytes / 1024).toFixed(1) + " KiB" : "-"], ["Per source", ds && ds.tracked_sources ? Math.round(ds.approx_bytes / ds.tracked_sources) + " B" : "-"],
        ["Evicted when idle", st ? fmtN(st.evicted) : "-"], ["Evicted at the cap", st ? fmtN(st.cap_evicted) : "-"], ["Banned evicted", st ? fmtN(st.banned_evicted) : "-"]])));
    b.appendChild(dsec("Ban expiry (min-heap with lazy deletion)", kv([["Pending expiries", ds ? fmtN(ds.pending_expiries) : "-"], ["Bans expired", st ? fmtN(st.bans_expired) : "-"],
      ["Ban extensions", st ? fmtN(st.ban_extensions) : "-"], ["Decoy ban", cfg("ban_s", 60) + " s"], ["Block ban", cfg("block_ban_s", 600) + " s"]])));
    const decay = cfg("decay_per_s", 0.5);
    b.appendChild(dsec("Score decay", kv([["Rate", decay + " points per second"], ["Trap hit (" + cfg("points_trap", 60) + ") to below WATCH", Math.ceil((cfg("points_trap", 60) - cfg("score_watch", 30)) / decay) + " s unbanned"],
      ["Full amnesty after a decoy ban", Math.round(cfg("ban_s", 60) + cfg("points_trap", 60) / decay) + " s"]])));
    b.appendChild(dsec("Engine counters (latest stat record)", st ? kv(Object.entries(st).filter(([k]) => k !== "t" && k !== "type").map(([k, v]) => [k, fmtN(v)])) : el("p", "empty-line", "No stat record yet.")));
  } else if (dtab === "config") {
    if (!S.config) b.appendChild(el("p", "empty-line", "No config record in this log yet (it is written at start with --explain)."));
    else {
      const rows = Object.entries(S.config).filter(([k]) => k !== "t" && k !== "type").map(([k, v]) =>
        [k, String(v), k in CONTRACT && Number(v) !== CONTRACT[k] ? "contract doc says " + CONTRACT[k] + "; set in config/honeypot.cfg" : ""]);
      b.appendChild(dsec("Values the engine is using", kv(rows)));
    }
    if (info_) b.appendChild(dsec("config/honeypot.cfg", kv(info_.config.filter((r) => r.key).map((r) => [r.key, r.value]))));
  } else if (dtab === "eval") {
    const ctl = el("div", "dctl");
    for (const t of ["compare", "mvp"]) {
      const btn = el("button", "btn", "Replay and score " + t); btn.type = "button";
      btn.disabled = !!preparing;
      btn.addEventListener("click", () => prepareRecording(t, true));
      ctl.appendChild(btn);
    }
    b.appendChild(dsec("Ground-truth evaluation", el("p", "empty-line", "Replays a generated capture through the parser and the real engine in both SYN modes, then scores every labelled source."), ctl));
    const ev = lastResult && lastResult.evaluation;
    if (ev) {
      for (const [mode, m] of Object.entries(ev.modes)) {
        const g = el("div", "metric3");
        for (const [k, lbl] of [["precision", "precision"], ["recall", "recall"], ["f1", "F1"]]) { const d = el("div"); d.append(el("b", "", m.tally[k].toFixed(2)), el("span", "", lbl)); g.appendChild(d); }
        const play = el("button", "btn", "Watch this run"); play.type = "button";
        play.addEventListener("click", () => { setMode("replay", false); Player.open(lastResult.logs[mode], false); });
        b.appendChild(dsec(lastResult.trace + ", " + mode + " SYN mode", g, kv([["Attacks caught", m.tally.tp + " of " + (m.tally.tp + m.tally.fn)], ["Benign flagged", m.tally.fp + " of " + (m.tally.fp + m.tally.tn)]]), play));
      }
      const tb = el("table", "dtable");
      const h = el("tr"); for (const x of ["Source", "Class", "Immediate", "Resolved"]) h.appendChild(el("th", "", x)); tb.appendChild(h);
      const im = ev.modes.immediate, rs = ev.modes.resolved;
      for (const s of (im || rs).sources) {
        const o = rs ? rs.sources.find((x) => x.src === s.src) : null;
        const tr = el("tr");
        const cell = (m) => { const td = el("td", "m"); if (m) { td.append(el("span", "v-" + m.verdict.replace("+", ""), m.verdict), " " + m.level + (m.latency_s !== undefined ? " " + m.latency_s.toFixed(1) + " s" : "")); } return td; };
        tr.append(el("td", "m", s.src), el("td", "", s.class), cell(s), cell(o));
        tb.appendChild(tr);
      }
      b.appendChild(dsec("Per source", tb));
    }
  } else if (dtab === "system") {
    if (info_) b.appendChild(dsec("Build", el("pre", "raw", info_.version || "hp_app not found: build first, or start the console with --bin")));
    const run = el("button", "btn", "Run the test suite"); run.type = "button";
    run.addEventListener("click", async () => { testResults.length = 0; try { await api("/api/check", { e2e: false }); toast("Tests running"); } catch (e) { toast(e.message, true); } });
    const ul = el("ul", "tests");
    for (const t of testResults) { const li = el("li"); li.append(el("span", "", t[0]), el("span", t[1] ? "ok" : "bad", t[1] ? "passed" : t[2])); ul.appendChild(li); }
    b.appendChild(dsec("Tests", run, ul));
    if (info_) {
      const jobs = Object.entries(info_.jobs).map(([k, v]) => [k, v.state + (v.rc !== null && v.rc !== undefined ? " (" + v.rc + ")" : "")]);
      b.appendChild(dsec("Processes", jobs.length ? kv(jobs) : el("p", "empty-line", "none started")));
    }
    const out = el("pre", "out");
    for (const l of OUT.slice(-200)) { const d = el("div", l.text.startsWith("$ ") ? "cmd" : ""); d.append(el("span", "job", l.job.padEnd(15) + " "), l.text); out.appendChild(d); }
    b.appendChild(dsec("Command output", out));
    requestAnimationFrame(() => { out.scrollTop = out.scrollHeight; });
    if (info_ && info_.logs.length) {
      const ll = el("div", "dctl");
      for (const l of info_.logs.slice(0, 12)) {
        const btn = el("button", "btn", l.log); btn.type = "button";
        btn.addEventListener("click", () => { const live = l.log === info_.gateway_log; setMode(live ? "live" : "replay", false); Player.open(l.log, live); });
        ll.appendChild(btn);
      }
      b.appendChild(dsec("Open a log", ll));
    }
  }
  b.scrollTop = keepScroll;
}

// ---- controls ------------------------------------------------------------------------------------------------------
let mode = "live";
function setMode(m, open = true) {
  mode = m;
  for (const btn of document.querySelectorAll("#mode-seg button")) btn.setAttribute("aria-pressed", String(btn.dataset.mode === m));
  if (!open) return;
  if (m === "live") Player.open(info_ ? info_.gateway_log : "console/gateway.jsonl", true);
  else prepareRecording("compare", false);
}

async function prepareRecording(trace, forceRun) {
  let r = null;
  if (!forceRun) { try { r = await api("/api/replay/result?trace=" + trace); } catch (e) { r = null; } }
  if (!r || !r.ok) {
    try { await api("/api/replay", { trace }); } catch (e) { toast(e.message, true); return; }
    preparing = trace;
    Player.open(null, false);
    $("player").hidden = true;
    for (;;) {
      await new Promise((res) => setTimeout(res, 500));
      await refreshInfo();
      if (!(info_ && info_.jobs.replay && info_.jobs.replay.state === "running")) break;
    }
    preparing = null;
    try { r = await api("/api/replay/result?trace=" + trace); } catch (e) { toast(e.message, true); return; }
    if (!r.ok) { toast("The replay failed: see Debug, System", true); return; }
  }
  lastResult = r;
  setMode("replay", false);
  Player.open(r.logs.immediate, false);
  dirty.debug = true;
}

async function ensureGateway() {
  await refreshInfo();
  if (info_ && info_.jobs.gateway && info_.jobs.gateway.state === "running") {
    if (mode !== "live" || Player.log !== info_.gateway_log || !Player.live) { setMode("live", false); Player.open(info_.gateway_log, true); }
    return true;
  }
  try {
    const r = await api("/api/gateway/start", { explain: true });
    setMode("live", false);
    Player.open(r.log, true);
    toast("Honeypot started");
    await new Promise((res) => setTimeout(res, 900));
    await refreshInfo();
    return true;
  } catch (e) { toast(e.message, true); return false; }
}

// Each run attacks from a fresh address, so the engine sees a new attacker instead of a banned one.
const simIndex = { scan: 2, sweep: 3, slow: 4, brute: 5, burst: 6, benign: 9 };
let simCounter = 1;
function freshSource(kind) { simCounter = (simCounter % 250) + 1; return "127.0." + simIndex[kind] + "." + (simCounter + 1); }
async function simulate(kind) {
  if (kind === "recorded") { prepareRecording("compare", false); return; }
  if (!(await ensureGateway())) return;
  const run = async (k) => {
    const src = freshSource(k);
    try { await api("/api/attack", { scenario: k, src }); toast(({ scan: "Port scan", sweep: "Port sweep", slow: "Slow sweep (2 s apart)", brute: "Password attack", burst: "Connection burst", benign: "Normal user" })[k] + " from " + src); }
    catch (e) { toast(e.message, true); }
  };
  if (kind !== "demo") { run(kind); return; }
  const plan = [["benign", 0], ["scan", 1500], ["sweep", 4000], ["brute", 17000]];  // the passwords land last, on top of the captures
  for (const [k, at] of plan) setTimeout(() => run(k), at);
}

function wire() {
  for (const btn of document.querySelectorAll("#mode-seg button")) btn.addEventListener("click", () => setMode(btn.dataset.mode));
  $("btn-play").addEventListener("click", () => {
    if (!Player.playing && Player.qi >= Player.queue.length) Player.seek(0);
    else Player.playing = !Player.playing;
    updatePlayGlyph();
  });
  $("btn-restart").addEventListener("click", () => Player.seek(0));
  $("speed").addEventListener("change", (e) => { Player.speed = Number(e.target.value); });
  const scrub = $("scrub");
  const seekAt = (clientX) => { const r = scrub.getBoundingClientRect(); Player.seek(Math.max(0, Math.min(1, (clientX - r.left) / r.width))); };
  scrub.addEventListener("click", (e) => seekAt(e.clientX));
  scrub.addEventListener("keydown", (e) => {
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") { e.preventDefault(); Player.seek(Math.max(0, Math.min(1, Player.progress() + (e.key === "ArrowRight" ? 0.05 : -0.05)))); }
  });
  const menu = $("sim-menu");
  const toggleMenu = (open) => { menu.hidden = !open; $("btn-sim").setAttribute("aria-expanded", String(open)); if (open) menu.querySelector("button").focus(); };
  $("btn-sim").addEventListener("click", (e) => { e.stopPropagation(); toggleMenu(menu.hidden); });
  for (const item of menu.querySelectorAll("button")) item.addEventListener("click", () => { toggleMenu(false); simulate(item.dataset.sim); });
  document.addEventListener("click", (e) => { if (!menu.hidden && !menu.contains(e.target)) toggleMenu(false); });
  $("btn-empty-live").addEventListener("click", () => simulate("demo"));
  $("btn-empty-rec").addEventListener("click", () => simulate("recorded"));
  $("story-close").addEventListener("click", closeStory);
  const dt = $("debug-toggle");
  const setDebug = (on) => {
    dt.checked = on; $("debug").hidden = !on; document.body.classList.toggle("debug-on", on);
    try { localStorage.setItem("hp-debug", on ? "1" : "0"); } catch (e) { /* private window */ }
    setTimeout(() => Flow.resize(), 260);
    dirty.debug = true;
  };
  dt.addEventListener("change", () => setDebug(dt.checked));
  try { if (localStorage.getItem("hp-debug") === "1") setDebug(true); } catch (e) { /* private window */ }
  for (const t of document.querySelectorAll(".dtabs button")) t.addEventListener("click", () => {
    dtab = t.dataset.d;
    for (const x of document.querySelectorAll(".dtabs button")) x.setAttribute("aria-selected", String(x === t));
    clear($("dbody")); dirty.debug = true;
  });
  const stream = $("stream");
  stream.addEventListener("scroll", () => { follow = stream.scrollHeight - stream.scrollTop - stream.clientHeight < 40; if (follow) $("jump").hidden = true; });
  $("jump").addEventListener("click", () => { follow = true; stream.scrollTop = stream.scrollHeight; $("jump").hidden = true; });
  document.addEventListener("keydown", (e) => {
    const typing = /INPUT|SELECT|TEXTAREA/.test((document.activeElement || {}).tagName || "");
    if (e.key === "Escape") { if (!menu.hidden) toggleMenu(false); else closeStory(); }
    if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === "d" || e.key === "D") setDebug(!dt.checked);
    if (e.key === " " && !Player.live && document.activeElement.tagName !== "BUTTON") { e.preventDefault(); $("btn-play").click(); }
  });
}

// ---- server status and command output ----------------------------------------------------------------------------
async function refreshInfo() {
  try { info_ = await api("/api/info"); } catch (e) { $("status").textContent = "Console server unreachable"; return; }
  dirty.debug = true;
}
function startOutput() {
  const src = new EventSource("/api/output");
  src.onmessage = (m) => {
    let l;
    try { l = JSON.parse(m.data); } catch (e) { return; }
    OUT.push(l);
    if (OUT.length > 2000) OUT.splice(0, 500);
    const tm = /Test\s+#\d+:\s+(\S+)\s+\.*\s*(\*{0,3}\w[\w ]*?)\s+[\d.]+ sec/.exec(l.text);
    if (l.job === "check" && tm) testResults.push([tm[1], /Passed/.test(tm[2]), tm[2].replace(/\*/g, "").trim().toLowerCase()]);
    if (/^\[exit/.test(l.text)) refreshInfo();
    if (dtab === "system") dirty.debug = true;
  };
}

// ---- the loop ------------------------------------------------------------------------------------------------------
const dirty = { all: true, debug: true };
let lastFrame = performance.now(), frameMs = 0, slowTick = 0, summaryTick = 0;
function frame(now) {
  const dt = Math.min(250, now - lastFrame);
  lastFrame = now;
  const t0 = performance.now();
  Player.tick(dt);
  Flow.draw(now);
  slowTick += dt;
  if (slowTick > 120) {  // the DOM views refresh about eight times a second
    slowTick = 0;
    renderStream();
    renderThreats();
    renderCaptures();
    renderEmpty();
    if (dirty.all) { renderStats(); if (story.addr) renderStory(); }
    if (dirty.all || dirty.debug) renderDebug();
    dirty.all = false; dirty.debug = false;
  }
  summaryTick += dt;
  if (summaryTick > 3000) {
    summaryTick = 0;
    $("flow-summary").textContent = fmtN(Object.values(S.actions).reduce((a, b) => a + b, 0)) + " events judged: " + S.actionRoutes.real + " to the real service, " + S.actionRoutes.decoy + " to decoys, " + S.actionRoutes.dropped + " blocked.";
  }
  frameMs = frameMs * 0.9 + (performance.now() - t0) * 0.1;
  requestAnimationFrame(frame);
}

async function boot() {
  buildStats();
  Flow.init();
  wire();
  await refreshInfo();
  startOutput();
  const gw = info_ && info_.jobs.gateway && info_.jobs.gateway.state === "running";
  const hasRecording = info_ && info_.results && info_.results.length;
  if (gw || !hasRecording) { setMode("live", false); Player.open(info_ ? info_.gateway_log : "console/gateway.jsonl", true); }
  else { try { lastResult = await api("/api/replay/result?trace=" + (info_.results.includes("compare") ? "compare" : info_.results[0])); } catch (e) { lastResult = null; }
    setMode("live", false); Player.open(info_.gateway_log, true); }
  if (!lastResult) { try { lastResult = await api("/api/replay/result?trace=compare"); } catch (e) { /* none yet */ } }
  setInterval(refreshInfo, 4000);
  requestAnimationFrame(frame);
}
boot();
