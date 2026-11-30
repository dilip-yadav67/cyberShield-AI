// Forwards Wazuh, Suricata and OWASP ZAP findings to the CyberShield API.
// Run: node connectors/forward.js   (add --from-start to replay existing log files)
require('dotenv').config({ path: require('path').join(__dirname, '../.env') });
const fs = require('fs');
const { API_URL = 'http://localhost:5000/api/events', WAZUH_ALERTS, SURICATA_EVE, ZAP_URL, ZAP_KEY = '', ZAP_TARGET = '' } = process.env;
const FROM_START = process.argv.includes('--from-start');

const send = e => fetch(API_URL, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-api-key': process.env.SITE_KEY || process.env.INGEST_KEY || 'dev-ingest-key' }, body: JSON.stringify(e) })
  .then(r => console.log(r.ok ? 'sent' : 'API ' + r.status, e.source, e.ip, e.reason)).catch(() => console.error('API offline'));

// Wazuh: /var/ossec/logs/alerts/alerts.json (one JSON per line)
const wazuh = a => {
  const l = a.rule?.level || 0;
  if (l < 5 || !a.data?.srcip) return null;
  return { source: 'Wazuh', user: a.data.srcuser || a.agent?.name || 'unknown', ip: a.data.srcip, reason: a.rule.description,
    failed_attempts: a.rule.firedtimes || 1, requests_per_min: l * 30, min_score: l >= 12 ? 85 : l >= 10 ? 60 : l >= 7 ? 30 : 0 };
};
// Suricata: /var/log/suricata/eve.json (alert severity 1 = highest)
const suricata = e => {
  if (e.event_type !== 'alert') return null;
  const s = e.alert.severity || 3;
  return { source: 'Suricata', user: 'network', ip: e.src_ip, reason: e.alert.signature,
    failed_attempts: (4 - s) * 10, requests_per_min: (4 - s) * 100, min_score: s === 1 ? 85 : s === 2 ? 60 : 30 };
};

function tail(file, parse) {
  let pos = FROM_START ? 0 : fs.existsSync(file) ? fs.statSync(file).size : 0, buf = '';
  setInterval(() => {
    if (!fs.existsSync(file)) return;
    const st = fs.statSync(file);
    if (st.size < pos) pos = 0;
    if (st.size === pos) return;
    const fd = fs.openSync(file, 'r'), b = Buffer.alloc(st.size - pos);
    fs.readSync(fd, b, 0, b.length, pos); fs.closeSync(fd); pos = st.size;
    const lines = (buf + b.toString()).split('\n'); buf = lines.pop();
    lines.forEach(l => { try { const e = parse(JSON.parse(l)); e && send(e); } catch {} });
  }, 1000);
  console.log('watching', file);
}

// OWASP ZAP: polls the ZAP API for alerts on the target site
const seen = new Set(), RISK = { High: 60, Medium: 30, Low: 0 };
async function zap() {
  try {
    const r = await fetch(`${ZAP_URL}/JSON/alert/view/alerts/?baseurl=${encodeURIComponent(ZAP_TARGET)}&apikey=${ZAP_KEY}`);
    for (const a of (await r.json()).alerts || []) {
      const k = a.pluginId + a.url; if (seen.has(k) || !(a.risk in RISK)) continue; seen.add(k);
      const u = new URL(a.url);
      send({ source: 'OWASP ZAP', user: 'web-scan', ip: u.hostname, reason: `${a.alert} @ ${u.pathname}`, min_score: RISK[a.risk] });
    }
  } catch (e) { console.error('ZAP unreachable:', e.message); }
}

if (WAZUH_ALERTS) tail(WAZUH_ALERTS, wazuh);
if (SURICATA_EVE) tail(SURICATA_EVE, suricata);
if (ZAP_URL && ZAP_TARGET) { zap(); setInterval(zap, 60000); console.log('polling ZAP', ZAP_URL); }
if (!WAZUH_ALERTS && !SURICATA_EVE && !ZAP_URL) console.log('Set WAZUH_ALERTS, SURICATA_EVE or ZAP_URL in .env');
