// External monitoring: checks a website URL or a server/IP the owner has registered.
// Only passive, low-volume checks. Private/internal addresses are blocked (SSRF protection).
const https = require('https'), http = require('http'), net = require('net'), dns = require('dns').promises;
const UA = 'CyberShieldMonitor/1.0 (security monitoring requested by the site owner)';

const isPrivate = ip => {
  if (net.isIPv6(ip)) { const x = ip.toLowerCase(); return x === '::' || x === '::1' || /^(fc|fd|fe80)/.test(x) || /^::ffff:(127|10|192\.168|169\.254)\./.test(x); }
  const [a, b] = ip.split('.').map(Number);
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
};
async function resolveSafe(host, allowPrivate) {
  const h = host.replace(/^\[|\]$/g, '');
  const l = net.isIP(h) ? [{ address: h, family: net.isIP(h) }] : await dns.lookup(h, { all: true });
  if (!l.length) throw new Error('DNS lookup failed');
  if (!allowPrivate && l.some(x => isPrivate(x.address))) throw new Error('Private or internal addresses are blocked');
  return l;
}

// One HTTP(S) request pinned to the validated IP (prevents DNS-rebinding). Reads the TLS certificate too.
async function request(u, { max = 150000, timeout = 10000, allowPrivate } = {}) {
  const url = new URL(u), host = url.hostname.replace(/^\[|\]$/g, ''), a = (await resolveSafe(host, allowPrivate))[0];
  return new Promise((resolve, reject) => {
    const lib = url.protocol === 'https:' ? https : http, t0 = Date.now();
    const req = lib.request({
      hostname: host, port: url.port || undefined, path: url.pathname + url.search, method: 'GET', timeout, rejectUnauthorized: false,
      servername: net.isIP(host) ? undefined : host, headers: { 'User-Agent': UA, Accept: '*/*' },
      lookup: (h, o, cb) => (o && o.all ? cb(null, [{ address: a.address, family: a.family }]) : cb(null, a.address, a.family)),
    }, res => {
      let n = 0, finished = false; const chunks = [];
      // Read TLS details now: the socket may be gone by the time the body ends.
      const sock = res.socket; let cert = null;
      try { if (url.protocol === 'https:') cert = sock.getPeerCertificate(); } catch {}
      const authorized = sock ? sock.authorized : undefined, authError = sock ? sock.authorizationError : undefined;
      res.on('data', c => { n += c.length; n <= max ? chunks.push(c) : res.destroy(); });
      res.on('error', () => {});
      const done = () => {
        if (finished) return; finished = true;
        resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8'), ms: Date.now() - t0, cert, authorized, authError, url: u });
      };
      res.on('end', done); res.on('close', done);
    });
    req.on('timeout', () => req.destroy(new Error('Timed out')));
    req.on('error', reject); req.end();
  });
}
async function fetchFollow(u, o) {
  let cur = u, last;
  for (let i = 0; i < 5; i++) {
    last = await request(cur, o);
    if ([301, 302, 303, 307, 308].includes(last.status) && last.headers.location) { cur = new URL(last.headers.location, cur).href; if (!/^https?:/.test(cur)) break; continue; }
    break;
  }
  return last;
}

const EXPOSED = [
  ['/.env', /^[A-Z][A-Z0-9_]+\s*=/m, 'Your secret passwords file (.env) is public', 'Critical'],
  ['/.git/config', /\[core\]/, 'Your source code folder (.git) is public', 'Critical'],
  ['/phpinfo.php', /PHP Version/, 'A server details page (phpinfo) is public', 'High'],
  ['/server-status', /Apache Server Status/i, 'A server activity page is public', 'Medium'],
  ['/wp-config.php.bak', /DB_PASSWORD/, 'A WordPress password backup file is public', 'Critical'],
  ['/backup.sql', /CREATE TABLE|INSERT INTO/i, 'A database backup file (backup.sql) is public', 'Critical'],
];

async function scanWebsite(url, o) {
  const f = [], add = (check, severity, title, detail = '') => f.push({ check, severity, title, detail });
  let r;
  try { r = await fetchFollow(url, o); }
  catch (e) {
    const blocked = /blocked/.test(e.message);
    return { up: false, ms: null, findings: [{ check: blocked ? 'target' : 'uptime', severity: blocked ? 'Low' : 'Critical', title: blocked ? 'This address cannot be checked (it is on a private network)' : 'Your website is not opening', detail: e.message }] };
  }
  const fu = new URL(r.url), h = r.headers;
  if (r.status >= 500) add('uptime', 'Critical', `Your website is showing an error (${r.status})`, 'Visitors may be seeing an error page.');
  else if (r.status >= 400 && ![401, 403].includes(r.status)) add('uptime', 'High', `Your home page is not loading properly (${r.status})`, 'Check that the page exists and the website is working.');
  if (r.ms > 3000) add('speed', 'Medium', `Your website is slow (${(r.ms / 1000).toFixed(1)} seconds)`, 'Very slow pages can mean heavy load, a problem, or an attack.');

  let ssl = null;
  if (fu.protocol === 'http:') add('ssl', 'High', 'Your website is not secure (no padlock)', 'What visitors type, like passwords, can be seen by others. Turn on HTTPS.');
  else {
    if (!r.authorized) add('ssl', 'High', 'Your security certificate has a problem', String(r.authError || 'Invalid certificate'));
    if (r.cert && r.cert.valid_to) {
      const days = Math.floor((Date.parse(r.cert.valid_to) - Date.now()) / 864e5);
      ssl = { days, issuer: r.cert.issuer?.O || r.cert.issuer?.CN || 'Unknown', validTo: r.cert.valid_to };
      if (days < 0) add('ssl', 'Critical', 'Your security certificate has expired', `It expired ${-days} days ago. Visitors see a warning. Renew it now.`);
      else if (days < 7) add('ssl', 'High', `Your security certificate expires in ${days} days`, 'Renew it now so visitors do not see a warning.');
      else if (days < 21) add('ssl', 'Medium', `Your security certificate expires in ${days} days`, 'Renew it soon so visitors do not see a warning.');
    }
    if (!h['strict-transport-security']) add('headers', 'Medium', 'Browsers are not told to always use the secure version', 'Ask your developer to turn on the HSTS setting.');
  }
  const csp = h['content-security-policy'] || '';
  if (!csp) add('headers', 'Medium', 'No protection against harmful scripts being added to your pages', 'Ask your developer to add a Content-Security-Policy setting.');
  if (!h['x-frame-options'] && !/frame-ancestors/i.test(csp)) add('headers', 'Low', 'Your site can be hidden inside another site to trick visitors', 'Ask your developer to add the X-Frame-Options setting.');
  if (!/nosniff/i.test(h['x-content-type-options'] || '')) add('headers', 'Low', 'Browsers may misread files from your site', 'Ask your developer to add the X-Content-Type-Options setting.');
  if (!h['referrer-policy']) add('headers', 'Low', 'Your site shares which page visitors came from', 'Minor. Ask your developer to add a Referrer-Policy setting.');
  if (/\d/.test(h.server || '') || h['x-powered-by']) add('headers', 'Low', 'Your server shows which software it runs (this helps hackers)', `${h.server || ''} ${h['x-powered-by'] || ''}`.trim());
  const ck = [].concat(h['set-cookie'] || []);
  if (ck.some(c => !/httponly/i.test(c))) add('headers', 'Low', 'Login cookies can be read by scripts', 'Ask your developer to mark cookies as HttpOnly.');
  if (fu.protocol === 'https:' && ck.some(c => !/;\s*secure/i.test(c))) add('headers', 'Low', 'Cookies can travel over an insecure connection', 'Ask your developer to mark cookies as Secure.');

  const res = await Promise.allSettled(EXPOSED.map(([p]) => request(fu.origin + p, { max: 20000, timeout: 6000, allowPrivate: o.allowPrivate })));
  res.forEach((x, i) => { if (x.status === 'fulfilled' && x.value.status === 200 && EXPOSED[i][1].test(x.value.body)) add('exposure', EXPOSED[i][3], EXPOSED[i][2], EXPOSED[i][0]); });
  const title = (/<title[^>]*>([^<]{0,120})/i.exec(r.body) || [])[1]?.trim() || '';
  return { up: r.status < 500, status: r.status, ms: r.ms, ssl, title, findings: f };
}

const PORTS = [21, 22, 23, 25, 80, 443, 445, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 27017];
const RISKY = { 21: ['File transfer (FTP)', 'High'], 23: ['Remote login (Telnet)', 'Critical'], 445: ['File sharing (SMB)', 'Critical'], 1433: ['Database (SQL Server)', 'Critical'], 3306: ['Database (MySQL)', 'Critical'], 3389: ['Remote Desktop', 'High'], 5432: ['Database (PostgreSQL)', 'Critical'], 5900: ['Remote screen (VNC)', 'High'], 6379: ['Database (Redis)', 'Critical'], 9200: ['Database (Elasticsearch)', 'Critical'], 27017: ['Database (MongoDB)', 'Critical'] };
const probe = (ip, port) => new Promise(res => { const s = net.connect({ host: ip, port, timeout: 1500 }); s.on('connect', () => { s.destroy(); res(true); }); s.on('timeout', () => { s.destroy(); res(false); }); s.on('error', () => res(false)); });

async function scanPorts(host, o) {
  let ip; try { ip = (await resolveSafe(host, o.allowPrivate))[0].address; } catch (e) { return { up: false, ms: null, open: [], findings: [{ check: 'target', severity: 'Low', title: 'This address cannot be checked', detail: e.message }] }; }
  const t0 = Date.now(), open = (await Promise.all(PORTS.map(async p => (await probe(ip, p)) ? p : null))).filter(Boolean), f = [];
  open.forEach(p => { if (RISKY[p]) f.push({ check: 'ports', severity: RISKY[p][1], title: `${RISKY[p][0]} is open to everyone on the internet (port ${p})`, detail: 'Close it, or allow only your own computers, using a firewall.' }); });
  if (!open.length) f.push({ check: 'uptime', severity: 'Critical', title: 'Your server is not responding', detail: ip });
  return { up: open.length > 0, ms: Date.now() - t0, open, findings: f };
}

const scanTarget = (site, o) => (site.type === 'system' ? scanPorts(site.host, o) : scanWebsite(site.url, o));
module.exports = { scanTarget, resolveSafe };
