#!/usr/bin/env node
// Markdown copies of the site's pages, for AI agents and anything else that would rather not
// parse HTML: apps/site/docs.html -> docs.md, hosted.html -> hosted.md, self-hosting.html ->
// self-hosting.md, network.html -> network.md. The HTML stays the single source; this only translates the small set of tags
// those pages use.
//
//   node scripts/agent-docs.mjs          # regenerate
//   node scripts/agent-docs.mjs --check  # exit 1 if a committed copy is stale (CI)
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const SITE = join(dirname(fileURLToPath(import.meta.url)), '..', 'apps', 'site');
const PAGES = [['docs.html', 'docs.md'], ['hosted.html', 'hosted.md'], ['self-hosting.html', 'self-hosting.md'], ['network.html', 'network.md']];

const ENTITIES = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'", nbsp: ' ' };
const decode = s => s.replace(/&(#x?[0-9a-f]+|\w+);/gi, (m, e) =>
  e[0] === '#' ? String.fromCodePoint(e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : +e.slice(1)) : ENTITIES[e] ?? m);

// A tiny HTML parser: enough for hand-written pages with balanced tags.
const VOID = new Set(['br', 'img', 'meta', 'link', 'input', 'hr']);
function parse(html) {
  const root = { tag: '#root', attrs: {}, kids: [] };
  const stack = [root];
  const re = /<!--[\s\S]*?-->|<(\/?)([a-zA-Z0-9]+)((?:\s+[^\s=>]+(?:="[^"]*")?)*)\s*\/?>|([^<]+)/g;
  for (let m; (m = re.exec(html));) {
    const top = stack[stack.length - 1];
    if (m[4] !== undefined) { top.kids.push(decode(m[4])); continue; }
    if (!m[2]) continue; // comment
    const tag = m[2].toLowerCase();
    if (m[1]) {
      const i = stack.map(n => n.tag).lastIndexOf(tag);
      if (i > 0) stack.length = i;
      continue;
    }
    const attrs = {};
    for (const a of (m[3] || '').matchAll(/([^\s=]+)(?:="([^"]*)")?/g)) attrs[a[1]] = decode(a[2] ?? '');
    const node = { tag, attrs, kids: [] };
    top.kids.push(node);
    if (!VOID.has(tag)) stack.push(node);
  }
  return root;
}

const find = (n, pred) => {
  if (typeof n === 'string') return null;
  if (pred(n)) return n;
  for (const k of n.kids) { const f = find(k, pred); if (f) return f; }
  return null;
};
const text = n => typeof n === 'string' ? n : n.kids.map(text).join('');

function inline(n) {
  if (typeof n === 'string') return n.replace(/\s+/g, ' ');
  const inner = () => n.kids.map(inline).join('');
  switch (n.tag) {
    case 'b': case 'strong': return `**${inner().trim()}**`;
    case 'i': case 'em': return `*${inner().trim()}*`;
    case 'code': { const t = text(n); return t.includes('`') ? `\`\` ${t} \`\`` : `\`${t}\``; }
    case 'a': return `[${inner().trim()}](${n.attrs.href})`;
    case 'br': return '\n';
    default: return inner();
  }
}
const cell = n => n.kids.map(inline).join('').trim().replace(/\|/g, '\\|');

function block(n, out) {
  if (typeof n === 'string') { if (n.trim()) out.push(n.trim()); return; }
  switch (n.tag) {
    case 'aside': case 'script': case 'style': case 'nav': case 'iframe': return;
    case 'h1': case 'h2': case 'h3': case 'h4':
      out.push(`${'#'.repeat(+n.tag[1])} ${inline(n).trim()}`); return;
    case 'p': case 'figcaption': {
      const t = inline(n).trim();
      out.push(n.attrs.class === 'kicker' ? `*${t}*` : t);
      return;
    }
    case 'pre': out.push('```\n' + text(n).replace(/\n$/, '') + '\n```'); return;
    case 'ul': case 'ol': {
      let i = 0;
      out.push(n.kids.filter(k => k.tag === 'li').map(li => {
        const sub = [];
        const head = li.kids.filter(k => typeof k === 'string' || !['ul', 'ol', 'p', 'h3'].includes(k.tag));
        const rest = li.kids.filter(k => typeof k !== 'string' && ['ul', 'ol', 'p', 'h3'].includes(k.tag));
        for (const k of rest) block(k, sub);
        const first = [head.map(inline).join('').trim(), ...sub].filter(Boolean).join(' ');
        return `${n.tag === 'ol' ? `${++i}.` : '-'} ${first}`;
      }).join('\n'));
      return;
    }
    case 'table': {
      const rows = [];
      const walk = x => { if (typeof x === 'string') return; if (x.tag === 'tr') rows.push(x); else x.kids.forEach(walk); };
      walk(n);
      if (!rows.length) return;
      const cells = rows.map(r => r.kids.filter(k => k.tag === 'td' || k.tag === 'th').map(cell));
      const width = Math.max(...cells.map(c => c.length));
      const hasHead = rows[0].kids.some(k => k.tag === 'th');
      const head = hasHead ? cells.shift() : Array(width).fill('');
      const line = c => `| ${[...c, ...Array(width - c.length).fill('')].join(' | ')} |`;
      out.push([line(head), line(Array(width).fill('---')), ...cells.map(line)].join('\n'));
      return;
    }
    default: n.kids.forEach(k => block(k, out));
  }
}

function toMarkdown(html, file) {
  const doc = parse(html);
  const title = text(find(doc, n => n.tag === 'title') || { kids: [] }).trim();
  const desc = find(doc, n => n.tag === 'meta' && n.attrs.name === 'description')?.attrs.content;
  const body = find(doc, n => n.tag === 'article') || find(doc, n => n.tag === 'main');
  const out = [`<!-- Generated from apps/site/${file} by scripts/agent-docs.mjs. Edit the HTML, then rerun it. -->`];
  const blocks = [];
  block(body, blocks);
  if (!blocks[0]?.startsWith('# ')) blocks.unshift(`# ${title}`);
  if (desc) blocks.splice(1, 0, `> ${desc}`);
  return [...out, ...blocks].join('\n\n') + '\n';
}

const check = process.argv.includes('--check');
let stale = 0;
for (const [src, dst] of PAGES) {
  const md = toMarkdown(readFileSync(join(SITE, src), 'utf8'), src);
  const path = join(SITE, dst);
  let old = '';
  try { old = readFileSync(path, 'utf8'); } catch {}
  if (old === md) continue;
  if (check) { console.error(`apps/site/${dst} is out of date. Run: node scripts/agent-docs.mjs`); stale++; }
  else { writeFileSync(path, md); console.log(`wrote apps/site/${dst}`); }
}
process.exit(stale ? 1 : 0);
