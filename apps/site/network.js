// Live network status: polls every node's public /v1/health and /v1/stats directly.
const POLL_MS = 2000, KEEP = 60; // two minutes of history per node
const $ = s => document.querySelector(s);
const h = (tag, attrs = {}, ...kids) => {
  const el = document.createElementNS(/^(svg|path|line|rect|text|g)$/.test(tag) ? 'http://www.w3.org/2000/svg' : 'http://www.w3.org/1999/xhtml', tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null && v !== false) el.setAttribute(k, v);
  el.append(...kids.flat().filter(k => k != null && k !== false));
  return el;
};
const fmt = n => n >= 1e6 ? (n / 1e6).toFixed(1) + 'M' : n >= 1e4 ? (n / 1e3).toFixed(1) + 'k' : String(Math.round(n));
const bytes = b => b >= 1e9 ? (b / 1e9).toFixed(2) + ' GB' : b >= 1e6 ? (b / 1e6).toFixed(1) + ' MB' : (b / 1e3).toFixed(1) + ' KB';
const uptime = s => s >= 86400 ? `${Math.floor(s / 86400)} d ${Math.floor(s % 86400 / 3600)} h` : s >= 3600 ? `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} min` : `${Math.floor(s / 60)} min`;
const host = u => u.replace(/^https?:\/\//, '');

let nodes = [], replicas = 3;

async function poll(n) {
  const t = performance.now();
  try {
    const health = await (await fetch(n.url + '/v1/health', { cache: 'no-store' })).json();
    const rtt = performance.now() - t;
    const stats = await (await fetch(n.url + '/v1/stats', { cache: 'no-store' })).json();
    const now = Date.now(), prev = n.last;
    if (prev && stats.uptime_s >= prev.stats.uptime_s) {
      const dt = (now - prev.at) / 1000;
      const w = Math.max(0, stats.accepted - prev.stats.accepted) / dt;
      const c = Math.max(0, stats.commits - prev.stats.commits) / dt;
      n.series.push({ at: now, writes: w, commits: c });
      if (n.series.length > KEEP) n.series.shift();
    }
    Object.assign(n, { ok: true, rtt, health, last: { at: now, stats }, error: null });
  } catch (e) {
    Object.assign(n, { ok: false, error: 'Not responding' });
    n.series.push({ at: Date.now(), writes: null });
    if (n.series.length > KEEP) n.series.shift();
  }
}

/** One card per node, built once and updated in place (so hovering survives each poll). */
function card(n) {
  const W = 300, H = 56;
  const line = h('path', { fill: 'none', stroke: 'var(--series)', 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round', 'vector-effect': 'non-scaling-stroke' });
  const cross = h('line', { y1: 0, y2: H, stroke: 'var(--ink-3)', 'stroke-width': 1, visibility: 'hidden', 'vector-effect': 'non-scaling-stroke' });
  const svg = h('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', class: 'spark', role: 'img' },
    h('line', { x1: 0, x2: W, y1: H - 4, y2: H - 4, stroke: 'var(--line)', 'stroke-width': 1, 'vector-effect': 'non-scaling-stroke' }),
    line, cross, h('rect', { x: 0, y: 0, width: W, height: H, fill: 'transparent' }));
  const tip = h('div', { class: 'spark-tip', hidden: true });
  const el = {
    root: h('section', { class: 'node-card' }), name: h('h3', {}), status: h('span', { class: 'status' }),
    peak: h('span', {}), facts: h('dl', { class: 'node-facts' }),
  };
  el.root.append(
    h('div', { class: 'node-head' }, el.name, el.status),
    h('div', { class: 'mono node-url' }, host(n.url)),
    h('div', { class: 'spark-label' }, h('span', {}, 'Writes per second'), el.peak),
    h('div', { class: 'spark-box' }, svg, tip),
    el.facts);
  let hover = null; // fraction across the plot, or null
  const geom = () => {
    const pts = n.series, off = KEEP - pts.length, max = Math.max(1, ...pts.map(p => p.writes || 0));
    return { pts, off, max, x: i => (i / (KEEP - 1)) * W, y: v => H - 4 - (v / max) * (H - 10) };
  };
  const showHover = () => {
    const { pts, off, x } = geom();
    if (hover == null || !pts.length) { cross.setAttribute('visibility', 'hidden'); tip.hidden = true; return; }
    const i = Math.max(0, Math.min(pts.length - 1, Math.round(hover * (KEEP - 1)) - off));
    const p = pts[i], xi = x(i + off), r = svg.getBoundingClientRect();
    cross.setAttribute('x1', xi); cross.setAttribute('x2', xi); cross.setAttribute('visibility', 'visible');
    tip.hidden = false;
    tip.textContent = `${p.writes == null ? 'offline' : p.writes.toFixed(1) + ' writes/s'} · ${new Date(p.at).toLocaleTimeString()}`;
    tip.style.left = Math.min(r.width - 150, Math.max(0, (xi / W) * r.width - 60)) + 'px';
  };
  svg.addEventListener('pointermove', e => { const r = svg.getBoundingClientRect(); hover = (e.clientX - r.left) / r.width; showHover(); });
  svg.addEventListener('pointerleave', () => { hover = null; showHover(); });
  el.update = () => {
    const s = n.last?.stats;
    el.root.classList.toggle('down', !n.ok);
    el.name.textContent = s?.name || `Node ${n.i + 1}`;
    el.status.className = 'status ' + (n.ok ? 'up' : 'down');
    el.status.textContent = n.ok ? '● Online' : '▲ Unreachable';
    const { pts, off, max, x, y } = geom();
    let d = '', pen = false;
    pts.forEach((p, i) => { if (p.writes == null) { pen = false; return; } d += `${pen ? 'L' : 'M'}${x(i + off).toFixed(1)},${y(p.writes).toFixed(1)}`; pen = true; });
    line.setAttribute('d', d);
    el.peak.textContent = pts.length > 1 ? 'peak ' + fmt(max) : 'measuring…';
    svg.setAttribute('aria-label', `Writes per second over the last ${Math.round(KEEP * POLL_MS / 60000)} minutes, now ${(pts.at(-1)?.writes ?? 0).toFixed(1)}, peak ${fmt(max)}`);
    el.facts.replaceChildren(...(s ? [
      h('div', {}, h('dt', {}, 'Stored'), h('dd', {}, `${fmt(s.store.ops)} ops · ${bytes(s.store.bytes)}`)),
      h('div', {}, h('dt', {}, 'Streams'), h('dd', {}, fmt(s.store.streams))),
      h('div', {}, h('dt', {}, 'Round trip'), h('dd', {}, n.ok ? `${Math.round(n.rtt)} ms from you` : '–')),
      h('div', {}, h('dt', {}, 'Up for'), h('dd', {}, uptime(s.uptime_s))),
    ] : [h('p', { class: 'note' }, n.error || 'Connecting…')]));
    showHover();
  };
  return el;
}

function render() {
  const up = nodes.filter(n => n.ok);
  const rate = up.reduce((a, n) => a + (n.series.at(-1)?.writes || 0), 0);
  const stored = up.reduce((a, n) => a + (n.last?.stats.store.ops || 0), 0);
  const quorum = Math.floor(replicas / 2) + 1;
  $('#summary').replaceChildren(
    h('div', {}, h('b', {}, `${up.length} of ${nodes.length}`), h('span', {}, 'nodes online')),
    h('div', {}, h('b', {}, rate.toFixed(1)), h('span', {}, 'writes per second, all nodes')),
    h('div', {}, h('b', {}, fmt(stored)), h('span', {}, 'encrypted ops stored (all copies)')),
    h('div', {}, h('b', {}, `${quorum} of ${replicas}`), h('span', {}, 'copies confirm each write')));
  if (!$('#nodes').childElementCount) { for (const n of nodes) { n.card = card(n); $('#nodes').append(n.card.root); } }
  for (const n of nodes) n.card.update();
  const row = (label, f) => h('tr', {}, h('th', { scope: 'row' }, label), ...nodes.map(n => h('td', {}, n.last ? f(n.last.stats, n) : '–')));
  $('#table').replaceChildren(
    h('thead', {}, h('tr', {}, h('th', {}, ''), ...nodes.map(n => h('th', { scope: 'col' }, n.last?.stats.name || `Node ${n.i + 1}`)))),
    h('tbody', {},
      row('Status', (s, n) => n.ok ? 'Online' : 'Unreachable'),
      row('Writes/s now', (s, n) => (n.series.at(-1)?.writes ?? 0).toFixed(1)),
      row('Ops accepted since start', s => fmt(s.accepted)),
      row('Disk commits (client writes and healing)', s => fmt(s.commits)),
      row('Ops healed from peers', s => fmt(s.replicated)),
      row('Forged ops rejected', s => fmt(s.rejected)),
      row('Unauthorized reads refused', s => fmt(s.auth_failures)),
      row('Requests rate-limited', s => fmt(s.rate_limited)),
      row('Key-log cosignatures', s => fmt(s.cosignatures)),
      row('Storage statements signed', s => fmt(s.statements)),
      row('Version', s => s.version || '–'),
      row('Node id', s => h('span', { class: 'mono', title: s.node }, s.node.slice(0, 12) + '…'))));
}

async function start() {
  const { registry } = await (await fetch('/api/config')).json();
  replicas = registry.replicas || 3;
  nodes = registry.nodes.map((n, i) => ({ i, url: n.url.startsWith('/') ? location.origin + n.url : n.url, series: [], last: null, ok: false }));
  const tick = async () => { await Promise.all(nodes.map(poll)); render(); };
  await tick();
  setInterval(tick, POLL_MS);
}
start().catch(e => { $('#summary').textContent = 'Couldn’t load the network registry: ' + e.message; });
