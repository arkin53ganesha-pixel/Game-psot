'use strict';
/* Server Blood Peak: menayangkan game + akun online, simpan progres, peringkat. Tanpa paket tambahan. */
const http = require('http'), fs = require('fs'), path = require('path'), zlib = require('zlib'), crypto = require('crypto');
const { promisify } = require('util');
const scrypt = promisify(crypto.scrypt);

const PORT = process.env.PORT || 3000;
const VOLUME = process.env.RAILWAY_VOLUME_MOUNT_PATH || '';
const DATA = process.env.DATA_DIR || VOLUME || path.join(__dirname, 'data');
const PERSIST = !!(process.env.DATA_DIR || VOLUME) || !process.env.RAILWAY_ENVIRONMENT;
const OWNER_PASSWORD = process.env.OWNER_PASSWORD || '';
const MAX_USERS = Number(process.env.MAX_USERS) || 2000;
const MAX_SAVE = 20000, MAX_BODY = 40000, MAX_TOKENS = 5;
const DIR = path.join(DATA, 'users');
fs.mkdirSync(DIR, { recursive: true });

const page = fs.readFileSync(path.join(__dirname, 'index.html'));
const pageGz = zlib.gzipSync(page, { level: 9 });
const etag = '"' + crypto.createHash('sha1').update(page).digest('hex') + '"';

/* ---------- data ---------- */
const users = new Map(), sessions = new Map();
const fileOf = key => path.join(DIR, Buffer.from(key).toString('hex') + '.json');
for (const f of fs.readdirSync(DIR)) {
  if (!f.endsWith('.json')) continue;
  try {
    const u = JSON.parse(fs.readFileSync(path.join(DIR, f), 'utf8'));
    users.set(u.key, u);
    for (const t of u.tokens) sessions.set(t, u.key);
  } catch (e) { console.error('File data rusak, dilewati:', f); }
}
function write(u) {
  const file = fileOf(u.key);
  fs.writeFileSync(file + '.tmp', JSON.stringify(u));
  fs.renameSync(file + '.tmp', file);
}
function remove(u) {
  for (const t of u.tokens) sessions.delete(t);
  users.delete(u.key);
  fs.rmSync(fileOf(u.key), { force: true });
}
const newUser = (key, name) => ({ key, name, salt: '', hash: '', tokens: [], save: {}, rev: 0, cid: '', gifts: [], seen: Date.now() });
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const same = (a, b) => crypto.timingSafeEqual(Buffer.from(sha(a)), Buffer.from(sha(b)));
function session(u) {
  const token = crypto.randomBytes(32).toString('hex'), h = sha(token);
  u.tokens.push(h); sessions.set(h, u.key);
  while (u.tokens.length > MAX_TOKENS) sessions.delete(u.tokens.shift());
  u.seen = Date.now(); write(u);
  return token;
}
const pub = (u, token) => ({ token, key: u.key, name: u.name, owner: u.key === 'owner', save: u.save, rev: u.rev, gifts: u.gifts });

/* ---------- batas percobaan ---------- */
const hits = new Map();
function tooMany(id, max, ms) {
  const now = Date.now(); let h = hits.get(id);
  if (!h || h.until < now) hits.set(id, h = { n: 0, until: now + ms });
  return ++h.n > max;
}
setInterval(() => { for (const [k, h] of hits) if (h.until < Date.now()) hits.delete(k); }, 60000).unref();
const ipOf = req => String(req.headers['x-real-ip'] || (req.headers['x-forwarded-for'] || '').split(',').pop().trim() || req.socket.remoteAddress);

/* ---------- http ---------- */
function send(res, code, obj) {
  res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
  res.end(JSON.stringify(obj));
}
const fail = (res, code, error) => send(res, code, { error });
function body(req) {
  return new Promise((ok, no) => {
    let size = 0; const parts = [];
    req.on('data', c => { size += c.length; if (size > MAX_BODY) { no(413); req.destroy(); } else parts.push(c); });
    req.on('end', () => { try { const j = JSON.parse(Buffer.concat(parts).toString() || '{}'); j && typeof j === 'object' ? ok(j) : no(400); } catch (e) { no(400); } });
    req.on('error', () => no(400));
  });
}
const NAME = /^[A-Za-z0-9_ ]{3,14}$/;
const plain = o => !!o && typeof o === 'object' && !Array.isArray(o);
const rpOf = (u, k) => { const n = Number(plain(u.save.rp) ? u.save.rp[k] : 0); return Number.isFinite(n) ? Math.max(0, Math.min(100000, Math.floor(n))) : 0; };

const api = {
  async 'POST /api/register'(req, res) {
    const b = await body(req), name = String(b.name || '').trim(), key = name.toLowerCase(), pw = String(b.password || '');
    if (!NAME.test(name)) return fail(res, 400, 'Nama 3-14 huruf atau angka.');
    if (pw.length < 4 || pw.length > 32) return fail(res, 400, 'Kata sandi 4-32 karakter.');
    if (key === 'owner') return fail(res, 403, 'Nama owner tidak bisa didaftarkan. Pakai tombol Masuk.');
    if (tooMany('reg:' + ipOf(req), 10, 3600e3)) return fail(res, 429, 'Terlalu banyak akun baru. Coba lagi nanti.');
    const salt = crypto.randomBytes(16).toString('hex'), hash = (await scrypt(pw, salt, 32)).toString('hex');
    if (users.has(key)) return fail(res, 409, 'Nama sudah dipakai.');
    if (users.size >= MAX_USERS) return fail(res, 503, 'Server penuh.');
    const u = Object.assign(newUser(key, name), { salt, hash });
    users.set(key, u);
    send(res, 200, pub(u, session(u)));
  },
  async 'POST /api/login'(req, res) {
    const b = await body(req), key = String(b.name || '').trim().toLowerCase(), pw = String(b.password || '');
    if (!NAME.test(key) || !pw || pw.length > 64) return fail(res, 400, 'Nama atau kata sandi salah.');
    const id = 'in:' + ipOf(req) + ':' + key;
    if (tooMany(id, 10, 300e3) || tooMany('name:' + key, 100, 900e3)) return fail(res, 429, 'Terlalu banyak percobaan. Tunggu beberapa menit.');
    let u = users.get(key);
    if (key === 'owner') {
      if (OWNER_PASSWORD.length < 6) return fail(res, 403, 'Akun owner belum aktif. Isi OWNER_PASSWORD (minimal 6 karakter) di Railway.');
      if (!same(pw, OWNER_PASSWORD)) return fail(res, 401, 'Kata sandi owner salah.');
      if (!u) users.set(key, u = newUser('owner', 'Owner'));
    } else {
      const hash = u && (await scrypt(pw, u.salt, 32)).toString('hex');
      if (!u || !same(hash, u.hash)) return fail(res, 401, 'Nama atau kata sandi salah.');
    }
    hits.delete(id);
    send(res, 200, pub(u, session(u)));
  },
  'POST /api/logout'(req, res, u, h) {
    u.tokens = u.tokens.filter(t => t !== h); sessions.delete(h); write(u); send(res, 200, { ok: true });
  },
  'GET /api/me'(req, res, u) { send(res, 200, pub(u)); },
  async 'PUT /api/save'(req, res, u) {
    const b = await body(req), cid = String(b.cid || '').slice(0, 40);
    if (!plain(b.save) || JSON.stringify(b.save).length > MAX_SAVE) return fail(res, 400, 'Data simpanan tidak valid.');
    if (users.get(u.key) !== u) return fail(res, 401, 'Akun sudah dihapus.');
    /* perangkat lain sudah menyimpan lebih dulu: pakai data server */
    if (b.rev !== u.rev && cid !== u.cid) return send(res, 409, pub(u));
    u.save = b.save; u.rev++; u.cid = cid; u.seen = Date.now();
    const got = Array.isArray(b.save.got) ? b.save.got : [];
    u.gifts = u.gifts.filter(g => !got.includes(g.id));
    write(u); send(res, 200, { rev: u.rev, gifts: u.gifts });
  },
  'GET /api/leaderboard'(req, res) {
    const top = k => [...users.values()].filter(u => u.key !== 'owner' && rpOf(u, k) > 0)
      .map(u => ({ name: u.name, rp: rpOf(u, k) })).sort((a, b) => b.rp - a.rp).slice(0, 20);
    send(res, 200, { br: top('br'), cs: top('cs') });
  },
  'GET /api/admin/players'(req, res) {
    const list = [...users.values()].filter(u => u.key !== 'owner').sort((a, b) => b.seen - a.seen).slice(0, 200)
      .map(u => ({ key: u.key, name: u.name, br: rpOf(u, 'br'), cs: rpOf(u, 'cs'), seen: u.seen }));
    send(res, 200, { total: users.size - (users.has('owner') ? 1 : 0), persist: PERSIST, list });
  },
  async 'POST /api/admin/gift'(req, res) {
    const b = await body(req), u = users.get(String(b.key));
    const n = v => Math.max(0, Math.min(100000, Math.floor(Number(v) || 0)));
    if (!u || u.key === 'owner') return fail(res, 404, 'Pemain tidak ditemukan.');
    if (u.gifts.length >= 20) return fail(res, 409, 'Hadiah yang belum diambil sudah terlalu banyak.');
    u.gifts.push({ id: crypto.randomBytes(6).toString('hex'), coin: n(b.coin), gem: n(b.gem) });
    write(u); send(res, 200, { ok: true });
  },
  async 'POST /api/admin/delete'(req, res) {
    const b = await body(req), u = users.get(String(b.key));
    if (!u || u.key === 'owner') return fail(res, 404, 'Pemain tidak ditemukan.');
    remove(u); send(res, 200, { ok: true });
  }
};
/* ---------- main bareng ---------- */
const rooms = new Map();
const num = (v, lo, hi) => Math.max(lo, Math.min(hi, Number(v) || 0));
api['POST /api/mp'] = async (req, res, u) => {
  const b = await body(req), code = String(b.room || '').replace(/[^A-Z0-9]/g, '').slice(0, 10), now = Date.now();
  if (!code) return fail(res, 400, 'Kode room kosong.');
  let room = rooms.get(code);
  if (!room) { if (rooms.size >= 50) return fail(res, 503, 'Room penuh.'); rooms.set(code, room = { p: new Map(), msg: '' }); }
  for (const [k, o] of room.p) if (now - o.seen > 5000) room.p.delete(k);
  if (b.leave) { room.p.delete(u.key); if (!room.p.size) rooms.delete(code); return send(res, 200, { ok: true }); }
  let me = room.p.get(u.key);
  if (!me) {
    if (room.p.size >= 10) return fail(res, 409, 'Room ini sudah 10 pemain.');
    const max = num(b.max, 100, 200);
    room.p.set(u.key, me = { id: u.key, name: u.name, max, hp: max, k: 0, d: 0, back: 0, last: 0, s: [0, 0, 0, 0, 0] });
  }
  me.seen = now; me.c = Math.floor(num(b.c, 0, 50)); me.shots = num(b.shots, 0, 1e7);
  if (Array.isArray(b.s)) me.s = [0, 1, 2, 3, 4].map(i => num(b.s[i], -10000, 10000));
  if (me.hp <= 0 && now >= me.back) me.hp = me.max;
  if (me.hp > 0) {
    me.hp = Math.min(me.max, me.hp + num(b.heal, 0, 100));
    for (const h of Array.isArray(b.hits) ? b.hits.slice(0, 5) : []) {
      const t = Array.isArray(h) && room.p.get(String(h[0]));
      if (!t || t === me || t.hp <= 0 || now - (t.back || 0) < 1500) continue;
      t.hp -= num(h[1], 0, 200);
      if (t.hp > 0) continue;
      t.hp = 0; t.back = now + 3000; t.d++; me.k++;
      if (me.k >= 10) { room.msg = me.name + ' menang! Skor diulang. #' + (now % 1000); for (const o of room.p.values()) o.k = o.d = 0; break; }
    }
  }
  const view = o => ({ id: o.id, name: o.name, c: o.c, s: o.s, shots: o.shots, hp: o.hp, k: o.k });
  send(res, 200, { me: { hp: me.hp, k: me.k, d: me.d }, msg: room.msg, others: [...room.p.values()].filter(o => o !== me).map(view) });
};
setInterval(() => { for (const [c, r] of rooms) if ([...r.p.values()].every(o => Date.now() - o.seen > 30000)) rooms.delete(c); }, 30000).unref();

const OPEN = ['POST /api/register', 'POST /api/login', 'GET /api/leaderboard'];

const server = http.createServer(async (req, res) => {
  const url = req.url.split('?')[0], route = req.method + ' ' + url;
  try {
    if (url === '/health') return send(res, 200, { ok: true, persist: PERSIST });
    if (url === '/' || url === '/index.html') {
      if (req.headers['if-none-match'] === etag) { res.writeHead(304); return res.end(); }
      const gz = /\bgzip\b/.test(req.headers['accept-encoding'] || '');
      res.writeHead(200, Object.assign({ 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache', etag, vary: 'accept-encoding', 'x-content-type-options': 'nosniff' }, gz ? { 'content-encoding': 'gzip' } : {}));
      return res.end(gz ? pageGz : page);
    }
    if (!Object.prototype.hasOwnProperty.call(api, route)) return fail(res, 404, 'Tidak ada.');
    let user, h;
    if (!OPEN.includes(route)) {
      h = sha(String(req.headers.authorization || '').replace(/^Bearer /, ''));
      user = users.get(sessions.get(h));
      if (!user) return fail(res, 401, 'Sesi habis, masuk lagi.');
      if (url.startsWith('/api/admin/') && user.key !== 'owner') return fail(res, 403, 'Khusus owner.');
    }
    await api[route](req, res, user, h);
  } catch (e) {
    if (typeof e === 'number') return res.headersSent || res.destroyed ? null : fail(res, e, 'Permintaan tidak valid.');
    console.error(e);
    if (!res.headersSent) fail(res, 500, 'Server bermasalah.');
  }
});
server.listen(PORT, '0.0.0.0', () => {
  console.log(`Blood Peak jalan di port ${PORT}, data di ${DATA}, ${users.size} akun.`);
  if (!PERSIST) console.warn('PERINGATAN: belum ada Volume. Akun akan HILANG saat server di-deploy ulang.');
  if (OWNER_PASSWORD.length < 6) console.warn('Akun owner nonaktif: isi OWNER_PASSWORD minimal 6 karakter.');
});
