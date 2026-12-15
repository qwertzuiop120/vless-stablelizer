'use strict';
const http = require('http');
const net = require('net');
const tls = require('tls');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const WebSocket = require('ws');

const DATA_FILE = path.join(__dirname, 'data.json');
const KEY_FILE = path.join(__dirname, 'admin-key.txt');
const PUBLIC_HOST = process.env.PUBLIC_HOST || '';

// ---------- admin key: env var, or auto-generated into admin-key.txt ----------
let ADMIN_KEY = process.env.ADMIN_KEY || '';
if (!ADMIN_KEY) {
  try { ADMIN_KEY = fs.readFileSync(KEY_FILE, 'utf8').trim(); } catch (_) {}
  if (!ADMIN_KEY) {
    ADMIN_KEY = crypto.randomBytes(16).toString('hex');
    fs.writeFileSync(KEY_FILE, ADMIN_KEY + '\n');
    console.log('Admin key generated and saved to admin-key.txt');
  }
}

// ---------- storage ----------
let db = { origins: [], users: {} };
try { db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch (_) {}
const save = () => fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2));

// ---------- vless link parsing ----------
function parseVless(link) {
  const u = new URL(String(link).trim());
  if (u.protocol !== 'vless:') throw new Error('Not a vless:// link');
  const q = u.searchParams;
  const p = {
    uuid: decodeURIComponent(u.username),
    host: u.hostname,
    port: Number(u.port || 443),
    type: q.get('type') || 'tcp',
    security: q.get('security') || 'none',
    path: q.get('path') || '/',
    hostHeader: q.get('host') || u.hostname,
    sni: q.get('sni') || q.get('host') || u.hostname,
    name: decodeURIComponent(u.hash.slice(1) || 'node'),
    params: q,
  };
  if (!p.uuid) throw new Error('Link has no UUID');
  if (p.security === 'reality') throw new Error('Reality origins are not supported (relay cannot terminate Reality)');
  if (!['ws', 'tcp'].includes(p.type)) throw new Error('Unsupported transport "' + p.type + '". Use ws or tcp.');
  return p;
}
const origins = () => db.origins.map((o, i) => ({ ...o, i, p: parseVless(o.link) }));

// ---------- health checks ----------
const health = {};
function probe(o) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const s = net.connect({ host: o.p.host, port: o.p.port, timeout: 5000 });
    s.once('connect', () => { s.destroy(); resolve({ ok: true, ms: Date.now() - t0 }); });
    s.once('timeout', () => { s.destroy(); resolve({ ok: false, ms: 9999 }); });
    s.once('error', () => resolve({ ok: false, ms: 9999 }));
  });
}
async function runHealth() {
  try { await Promise.all(origins().map(async (o) => { health[o.link] = await probe(o); })); } catch (_) {}
}
setInterval(runHealth, 30000);
runHealth();

function ranked() {
  return origins().sort((a, b) => {
    const ha = health[a.link] || { ok: true, ms: 5000 };
    const hb = health[b.link] || { ok: true, ms: 5000 };
    if (ha.ok !== hb.ok) return ha.ok ? -1 : 1;
    return ha.ms - hb.ms;
  });
}

// ---------- upstream connect ----------
function connectUpstream(o, onData, onClose) {
  return new Promise((resolve, reject) => {
    const p = o.p;
    let settled = false;
    const fail = (e) => { if (!settled) { settled = true; reject(e); } };

    if (p.type === 'ws') {
      const secure = p.security === 'tls';
      const ws = new WebSocket(`${secure ? 'wss' : 'ws'}://${p.host}:${p.port}${p.path}`, {
        headers: { Host: p.hostHeader },
        servername: p.sni,
        rejectUnauthorized: false,
        handshakeTimeout: 6000,
        perMessageDeflate: false,
      });
      ws.on('open', () => {
        settled = true;
        ws.on('message', (d) => onData(d));
        ws.on('close', onClose);
        ws.on('error', onClose);
        resolve({ send: (d) => ws.readyState === 1 && ws.send(d), close: () => ws.terminate() });
      });
      ws.on('error', fail);
    } else {
      const secure = p.security === 'tls';
      const s = secure
        ? tls.connect({ host: p.host, port: p.port, servername: p.sni, rejectUnauthorized: false })
        : net.connect({ host: p.host, port: p.port });
      s.setTimeout(8000);
      s.once(secure ? 'secureConnect' : 'connect', () => {
        settled = true;
        s.setTimeout(0);
        s.on('data', onData);
        s.on('close', onClose);
        s.on('error', onClose);
        resolve({ send: (d) => s.write(d), close: () => s.destroy() });
      });
      s.on('timeout', () => { s.destroy(); fail(new Error('timeout')); });
      s.on('error', fail);
    }
  });
}

// ---------- helpers ----------
const json = (res, code, obj) => {
  res.writeHead(code, { 'content-type': 'application/json' });
  res.end(JSON.stringify(obj));
};
const readBody = (req) => new Promise((r) => {
  let b = '';
  req.on('data', (c) => { b += c; if (b.length > 1e6) req.destroy(); });
  req.on('end', () => { try { r(JSON.parse(b || '{}')); } catch { r({}); } });
});
const validUser = (t) => {
  const u = db.users[t];
  return u && (!u.expires || Date.now() < u.expires) && u.active !== false;
};
const hostOf = (req) => PUBLIC_HOST || req.headers['x-forwarded-host'] || req.headers.host;
const keyOk = (req) => {
  const k = String(req.headers['x-admin-key'] || '');
  return k.length === ADMIN_KEY.length && crypto.timingSafeEqual(Buffer.from(k), Buffer.from(ADMIN_KEY));
};

function buildLink(token, host) {
  const list = ranked();
  if (!list.length) return null;
  const base = list[0].p;
  const q = new URLSearchParams({
    encryption: base.params.get('encryption') || 'none',
    security: 'tls', type: 'ws', host, sni: host,
    path: `/ws/${token}`, fp: 'chrome',
  });
  return `vless://${base.uuid}@${host}:443?${q.toString()}#${encodeURIComponent(db.users[token].name || 'Stabilized')}`;
}

// ---------- http server ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const host = hostOf(req);

  // admin panel page
  if (url.pathname === '/panel') {
    try {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
      return res.end(fs.readFileSync(path.join(__dirname, 'public', 'panel.html')));
    } catch (_) { res.writeHead(500); return res.end('panel.html missing'); }
  }

  // subscription
  let m = url.pathname.match(/^\/sub\/([A-Za-z0-9_-]+)$/);
  if (m) {
    if (!validUser(m[1])) { res.writeHead(404); return res.end('not found'); }
    const link = buildLink(m[1], host);
    if (!link) { res.writeHead(503); return res.end('no origins configured'); }
    const u = db.users[m[1]];
    res.writeHead(200, {
      'content-type': 'text/plain; charset=utf-8',
      'profile-update-interval': '6',
      'profile-title': u.name || 'Stabilized',
      'subscription-userinfo': `upload=0; download=0; total=0; expire=${Math.floor((u.expires || 0) / 1000)}`,
    });
    return res.end(url.searchParams.get('format') === 'raw' ? link : Buffer.from(link).toString('base64'));
  }

  // admin api
  if (url.pathname.startsWith('/admin/')) {
    if (!keyOk(req)) return json(res, 401, { error: 'Wrong admin key' });

    if (req.method === 'GET' && url.pathname === '/admin/status') {
      return json(res, 200, {
        origins: origins().map((o) => ({
          index: o.i, name: o.p.name, host: o.p.host, port: o.p.port, type: o.p.type,
          ok: (health[o.link] || {}).ok, ms: (health[o.link] || {}).ms,
        })),
        users: Object.entries(db.users).map(([token, u]) => ({
          token, name: u.name, active: u.active !== false, expires: u.expires || 0,
          expired: !!u.expires && Date.now() > u.expires,
          sub: `https://${host}/sub/${token}`,
        })),
      });
    }
    if (req.method === 'POST' && url.pathname === '/admin/origins') {
      const { link } = await readBody(req);
      try { parseVless(link); } catch (e) { return json(res, 400, { error: e.message }); }
      db.origins.push({ link: String(link).trim() }); save(); runHealth();
      return json(res, 200, { ok: true });
    }
    m = url.pathname.match(/^\/admin\/origins\/(\d+)$/);
    if (req.method === 'DELETE' && m) { db.origins.splice(Number(m[1]), 1); save(); return json(res, 200, { ok: true }); }

    if (req.method === 'POST' && url.pathname === '/admin/users') {
      const { name, days } = await readBody(req);
      const token = crypto.randomBytes(12).toString('base64url');
      db.users[token] = { name: String(name || 'user').slice(0, 60), expires: Number(days) > 0 ? Date.now() + Number(days) * 864e5 : 0, active: true };
      save();
      return json(res, 200, { token, sub: `https://${host}/sub/${token}` });
    }
    m = url.pathname.match(/^\/admin\/users\/([\w-]+)\/toggle$/);
    if (req.method === 'POST' && m && db.users[m[1]]) {
      db.users[m[1]].active = db.users[m[1]].active === false; save(); return json(res, 200, { ok: true });
    }
    m = url.pathname.match(/^\/admin\/users\/([\w-]+)$/);
    if (req.method === 'DELETE' && m) { delete db.users[m[1]]; save(); return json(res, 200, { ok: true }); }
    return json(res, 404, { error: 'unknown endpoint' });
  }

  // camouflage
  res.writeHead(200, { 'content-type': 'text/html' });
  res.end('<!doctype html><title>Welcome</title><h1>It works!</h1>');
});

// ---------- websocket relay ----------
const wss = new WebSocket.Server({ noServer: true, perMessageDeflate: false });

server.on('upgrade', (req, socket, head) => {
  const m = new URL(req.url, 'http://x').pathname.match(/^\/ws\/([A-Za-z0-9_-]+)$/);
  if (!m || !validUser(m[1])) { socket.destroy(); return; }

  wss.handleUpgrade(req, socket, head, async (client) => {
    const queue = [];
    let upstream = null, closed = false;
    const shutdown = () => {
      if (closed) return; closed = true;
      try { client.terminate(); } catch (_) {}
      try { upstream && upstream.close(); } catch (_) {}
    };
    client.on('message', (d) => { if (upstream) upstream.send(d); else queue.push(d); });
    client.on('close', shutdown);
    client.on('error', shutdown);

    for (const o of ranked()) {
      if (closed) return;
      try {
        upstream = await connectUpstream(o, (d) => client.readyState === 1 && client.send(d, { binary: true }), shutdown);
        break;
      } catch (_) { health[o.link] = { ok: false, ms: 9999 }; }
    }
    if (!upstream) return shutdown();
    if (closed) return upstream.close();
    queue.splice(0).forEach((d) => upstream.send(d));
  });
});

process.on('uncaughtException', (e) => console.error('uncaught:', e.message));
server.listen(process.env.PORT || 3000);
