require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const app = express();
app.use(cors(), express.json());

const { PORT = 5000, AI_URL = 'http://localhost:8000', MONGO_URI, ABUSEIPDB_KEY, N8N_WEBHOOK } = process.env;

// Storage: MongoDB if MONGO_URI is set, otherwise in-memory
let Event = null, mem = [];
if (MONGO_URI) {
  const mongoose = require('mongoose');
  mongoose.connect(MONGO_URI).then(() => console.log('MongoDB connected')).catch(e => console.error(e.message));
  Event = mongoose.model('Event', new mongoose.Schema({
    siteId: String, siteName: String, source: String, user: String, ip: String, country: String, reason: String, score: Number, severity: String,
    features: Object, createdAt: { type: Date, default: Date.now }
  }));
}
const save = async d => Event ? (await Event.create(d)).toObject() : (mem.unshift({ createdAt: new Date(), ...d }), mem.length > 500 && mem.pop(), mem[0]);
const list = async site => Event ? Event.find(site && site !== 'all' ? { siteId: site } : {}).sort({ createdAt: -1 }).limit(200).lean() : mem.filter(e => !site || site === 'all' || e.siteId === site).slice(0, 200);


// ---------- Auth (JWT + bcrypt) ----------
const jwt = require('jsonwebtoken'), bcrypt = require('bcryptjs');
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-me', INGEST_KEY = process.env.INGEST_KEY || 'dev-ingest-key';
let User = null; const users = [];
if (MONGO_URI) { const m = require('mongoose'); User = m.model('User', new m.Schema({ name: String, email: { type: String, unique: true }, hash: String, role: String, createdAt: { type: Date, default: Date.now } })); }
const findUser = async e => User ? User.findOne({ email: e }).lean() : users.find(u => u.email === e);
const addUser = async d => User ? (await User.create(d)).toObject() : (users.push(d), d);
const crypto = require('crypto');
let Site = null; const sites = [];
if (MONGO_URI) { const m = require('mongoose'); Site = m.model('Site', new m.Schema({ name: String, domain: String, url: String, type: String, host: String, monitor: Object, key: { type: String, index: true }, createdAt: { type: Date, default: Date.now } })); }
const findSite = async k => Site ? Site.findOne({ key: k }).lean() : sites.find(x => x.key === k);
const sid = x => String(x._id || x.id);
const countUsers = async () => User ? User.countDocuments() : users.length;
const pub = u => ({ name: u.name, email: u.email, role: u.role });
const tok = u => jwt.sign({ id: String(u._id || u.email), ...pub(u) }, JWT_SECRET, { expiresIn: '7d' });
const tries = {};
const limited = ip => { const n = Date.now(), a = (tries[ip] || []).filter(t => n - t < 6e4); a.push(n); tries[ip] = a; return a.length > 8; };

app.post('/api/auth/signup', async (req, res) => {
  const { name = '', email = '', password = '' } = req.body, em = String(email).trim().toLowerCase();
  if (!String(name).trim() || !/^\S+@\S+\.\S+$/.test(em)) return res.status(400).json({ error: 'Enter a valid name and email.' });
  if (String(password).length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters.' });
  if (process.env.ALLOW_SIGNUP === 'false' && (await countUsers()) > 0) return res.status(403).json({ error: 'Signup is disabled. Ask an admin for access.' });
  if (await findUser(em)) return res.status(409).json({ error: 'An account with this email already exists.' });
  const u = await addUser({ name: String(name).trim(), email: em, hash: await bcrypt.hash(String(password), 10), role: (await countUsers()) === 0 ? 'admin' : 'analyst' });
  res.status(201).json({ token: tok(u), user: pub(u) });
});
app.post('/api/auth/login', async (req, res) => {
  if (limited(req.ip)) return res.status(429).json({ error: 'Too many attempts. Try again in a minute.' });
  const u = await findUser(String(req.body.email || '').trim().toLowerCase());
  if (!u || !(await bcrypt.compare(String(req.body.password || ''), u.hash))) return res.status(401).json({ error: 'Incorrect email or password.' });
  res.json({ token: tok(u), user: pub(u) });
});
// Every other /api route needs a login token. Connectors use x-api-key to POST events.
app.use('/api', async (req, res, next) => {
  if (req.path.startsWith('/auth')) return next();
  const k = req.headers['x-api-key'];
  if (k && req.method === 'GET' && req.path === '/blocklist' && await findSite(k)) return next();
  if (k && req.method === 'POST' && req.path === '/events') {
    if (k === INGEST_KEY) return next();
    const st = await findSite(k);
    if (st) { req.site = { id: sid(st), name: st.name }; return next(); }
  }
  try { req.user = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Unauthorized' }); }
});
app.get('/api/auth/me', (req, res) => res.json(req.user));

// ---------- Websites / systems to protect + external monitoring ----------
const { scanTarget, resolveSafe } = require('./monitor');
const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE_TARGETS === 'true', MAX_TARGETS = +process.env.MAX_TARGETS || 20;
const WT = { Critical: 40, High: 20, Medium: 8, Low: 3 }, SC = { Critical: 92, High: 70, Medium: 45, Low: 15 };
const gradeOf = f => { const p = 100 - f.reduce((a, x) => a + WT[x.severity], 0); return p >= 90 ? 'A' : p >= 75 ? 'B' : p >= 60 ? 'C' : p >= 40 ? 'D' : 'F'; };
const allSites = async () => Site ? Site.find().lean() : sites;
const siteView = x => ({ id: sid(x), name: x.name, domain: x.domain, url: x.url, host: x.host, type: x.type || 'agent', key: x.key, createdAt: x.createdAt, monitor: x.monitor || null });

async function runScan(x) {
  const prev = x.monitor || {};
  const r = await scanTarget(x, { allowPrivate: ALLOW_PRIVATE });
  const keys = r.findings.map(f => f.check + ':' + f.title);
  const mon = { ...r, grade: r.up ? gradeOf(r.findings) : 'F', lastCheck: new Date(), keys, history: [...(prev.history || []), { t: Date.now(), up: r.up, ms: r.ms }].slice(-60) };
  if (Site) await Site.updateOne({ _id: x._id }, { $set: { monitor: mon } }); else x.monitor = mon;
  // Only create an event for NEW findings, so the dashboard is not spammed every scan.
  const out = r.findings.filter((f, i) => !(prev.keys || []).includes(keys[i]));
  if (prev.up === false && r.up) out.push({ check: 'uptime', severity: 'Low', title: 'Your website is back online', detail: '' });
  for (const f of out) {
    const doc = await save({ siteId: sid(x), siteName: x.name, source: 'Monitor', user: 'external-scan', ip: x.host || x.domain || 'target', reason: f.title, score: SC[f.severity], severity: f.severity, features: { check: f.check, detail: f.detail } });
    if (N8N_WEBHOOK && ['High', 'Critical'].includes(f.severity)) fetch(N8N_WEBHOOK, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(doc) }).catch(() => {});
    notify(doc);
  }
  return mon;
}

const lastActivity = async id => { const e = Event ? await Event.findOne({ siteId: id, source: { $ne: 'Monitor' } }).sort({ createdAt: -1 }).lean() : mem.find(x => x.siteId === id && x.source !== 'Monitor'); return e ? e.createdAt : null; };
app.get('/api/sites', async (req, res) => res.json(await Promise.all((await allSites()).slice().reverse().map(async x => ({ ...siteView(x), lastActivity: await lastActivity(sid(x)) })))));
app.post('/api/sites', async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Only an admin can add targets.' });
  const n = String(req.body.name || '').trim(), t = String(req.body.target || req.body.domain || '').trim();
  if (!n && !t) return res.status(400).json({ error: 'Enter your website link.' });
  if (t && !req.body.confirm) return res.status(400).json({ error: 'Confirm that you own this target or have written permission to monitor it.' });
  if ((await allSites()).length >= MAX_TARGETS) return res.status(400).json({ error: `Limit of ${MAX_TARGETS} targets reached.` });
  const d = { name: n, key: 'cs_' + crypto.randomBytes(24).toString('hex'), createdAt: new Date() };
  if (t) {
    d.type = req.body.type === 'system' ? 'system' : 'website';
    try {
      if (d.type === 'website') { const u = new URL(/^https?:\/\//i.test(t) ? t : 'https://' + t); d.url = u.href; d.domain = u.hostname; await resolveSafe(u.hostname, ALLOW_PRIVATE); }
      else { d.host = t.replace(/^https?:\/\//i, '').split(/[/:]/)[0]; d.domain = d.host; await resolveSafe(d.host, ALLOW_PRIVATE); }
    } catch (e) { return res.status(400).json({ error: 'Cannot use this target: ' + e.message }); }
  }
  if (!d.name) d.name = d.domain || t;
  const x = Site ? (await Site.create(d)).toObject() : (sites.push({ id: crypto.randomUUID(), ...d }), sites[sites.length - 1]);
  res.status(201).json(siteView(x));
  if (x.url || x.host) runScan(x).catch(e => console.error('scan:', e.message));
});
const lastScan = {};
app.post('/api/sites/:id/scan', async (req, res) => {
  const x = (await allSites()).find(s => sid(s) === req.params.id);
  if (!x || !(x.url || x.host)) return res.status(404).json({ error: 'This site has no URL or host to scan.' });
  if (Date.now() - (lastScan[x.key] || 0) < 10000) return res.status(429).json({ error: 'Wait a few seconds before scanning again.' });
  lastScan[x.key] = Date.now();
  try { res.json(await runScan(x)); } catch (e) { res.status(500).json({ error: e.message }); }
});
app.delete('/api/sites/:id', async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Only an admin can remove targets.' });
  if (Site) await Site.findByIdAndDelete(req.params.id).catch(() => {}); else { const i = sites.findIndex(x => x.id === req.params.id); if (i > -1) sites.splice(i, 1); }
  res.json({ ok: true });
});

const blocked = new Set();

// Phone alerts (optional): Telegram and/or Discord. High and Urgent problems only.
const { TG_TOKEN, TG_CHAT, DISCORD_WEBHOOK } = process.env;
function notify(d) {
  if (!['High', 'Critical'].includes(d.severity)) return;
  const text = `${d.severity === 'Critical' ? 'URGENT' : 'High risk'}: ${d.reason}\nWebsite: ${d.siteName}\nAddress: ${d.ip}`;
  const post = (u, b) => fetch(u, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) }).catch(() => {});
  if (TG_TOKEN && TG_CHAT) post(`${process.env.TG_API || 'https://api.telegram.org'}/bot${TG_TOKEN}/sendMessage`, { chat_id: TG_CHAT, text });
  if (DISCORD_WEBHOOK) post(DISCORD_WEBHOOK, { content: text });
}

async function abuseScore(ip) {
  if (!ABUSEIPDB_KEY) return 0;
  try {
    const r = await fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${ip}`, { headers: { Key: ABUSEIPDB_KEY, Accept: 'application/json' } });
    return (await r.json()).data.abuseConfidenceScore || 0;
  } catch { return 0; }
}

async function aiScore(f) {
  try {
    const r = await fetch(`${AI_URL}/score`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(f) });
    return await r.json();
  } catch { // fallback if AI engine is offline
    const s = Math.min(100, Math.round(f.failed_attempts * 8 + f.ip_reputation * 0.6 + f.new_device * 15));
    return { score: s, severity: s >= 85 ? 'Critical' : s >= 60 ? 'High' : s >= 30 ? 'Medium' : 'Low', is_anomaly: s >= 60, fallback: true };
  }
}

// POST a login/log event -> scored -> stored -> alert
app.post('/api/events', async (req, res) => {
  let st = req.site;
  if (!st) {
    const x = (await allSites()).find(q => sid(q) === String(req.body.site_id || ''));
    if (!x) return res.status(400).json({ error: "Unknown site. Send the website's own API key in x-api-key, or a valid site_id." });
    st = { id: sid(x), name: x.name };
  }
  const { source = 'API', min_score = 0, user = 'unknown', ip = '0.0.0.0', country = '', reason = '', failed_attempts = 0, hour = new Date().getHours(), new_device = 0, requests_per_min = 30 } = req.body;
  const ip_reputation = await abuseScore(ip);
  const features = { failed_attempts, hour, new_device, ip_reputation, requests_per_min };
  const ai = await aiScore(features);
  const score = Math.max(ai.score, +min_score || 0), severity = score >= 85 ? 'Critical' : score >= 60 ? 'High' : score >= 30 ? 'Medium' : 'Low';
  const doc = await save({ siteId: st.id, siteName: st.name, source, user, ip, country, reason, score, severity, features });
  notify(doc);
  if (N8N_WEBHOOK && ['High', 'Critical'].includes(severity))
    fetch(N8N_WEBHOOK, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(doc) }).catch(() => {});
  res.status(201).json(doc);
});

app.get('/api/events', async (req, res) => res.json(await list(req.query.site)));

app.get('/api/stats', async (req, res) => {
  const ev = await list(req.query.site), by = { Low: 0, Medium: 0, High: 0, Critical: 0 };
  ev.forEach(e => by[e.severity]++);
  const ips = {}; ev.filter(e => e.score >= 60).forEach(e => ips[e.ip] = (ips[e.ip] || 0) + 1);
  res.json({ total: ev.length, bySeverity: by, topIPs: Object.entries(ips).sort((a, b) => b[1] - a[1]).slice(0, 5) });
});

app.get('/api/report/:range(daily|weekly)', async (req, res) => {
  const days = req.params.range === 'daily' ? 1 : 7, since = Date.now() - days * 864e5;
  const ev = (await list(req.query.site)).filter(e => +new Date(e.createdAt) >= since);
  res.json({ range: req.params.range, generatedAt: new Date(), events: ev.length, critical: ev.filter(e => e.severity === 'Critical').length, high: ev.filter(e => e.severity === 'High').length });
});

app.get('/api/ips', async (req, res) => {
  const m = {};
  (await list(req.query.site)).filter(e => e.source !== 'Monitor').forEach(e => { const x = m[e.ip] ||= { ip: e.ip, country: e.country, count: 0, maxScore: 0, rep: e.features?.ip_reputation || 0 }; x.count++; x.maxScore = Math.max(x.maxScore, e.score); });
  res.json(Object.values(m).map(x => ({ ...x, blocked: blocked.has(x.ip) })).sort((a, b) => b.maxScore - a.maxScore));
});
app.post('/api/ips/:ip/block', (req, res) => { const ip = req.params.ip; blocked.has(ip) ? blocked.delete(ip) : blocked.add(ip); res.json({ ip, blocked: blocked.has(ip) }); });

app.get('/api/blocklist', (req, res) => res.json([...blocked]));
app.get('/api/config', (req, res) => res.json({ phoneAlerts: !!((TG_TOKEN && TG_CHAT) || DISCORD_WEBHOOK), workflow: !!N8N_WEBHOOK, ipReputation: !!ABUSEIPDB_KEY, savedData: !!MONGO_URI }));
app.get('/api/agent-file', (req, res) => res.download(path.join(__dirname, 'agent', 'cybershield-agent.js')));

app.use(express.static(path.join(__dirname, '../frontend-react/dist')));

// Old demo data (siteId 'default') is fake, so remove it. Nothing fake is created any more.
async function purgeDemo() { try { if (Event) await Event.deleteMany({ siteId: 'default' }); else mem = mem.filter(e => e.siteId !== 'default'); } catch {} }
app.listen(PORT, () => {
  console.log(`CyberShield API: http://localhost:${PORT}`); purgeDemo();
  const every = Math.max(1, +process.env.MONITOR_INTERVAL_MIN || 5) * 60000;
  setInterval(async () => { try { for (const x of await allSites()) if (x.url || x.host) await runScan(x).catch(() => {}); } catch {} }, every);
});
