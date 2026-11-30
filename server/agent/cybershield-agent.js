// Put this file next to your website's server file (Node.js / Express, Node 18+).
//   const guard = require('./cybershield-agent')({ url: 'https://YOUR-CYBERSHIELD/api/events', key: 'cs_xxx' })
//   app.use(guard.watch())                          // watches visitors and blocks addresses you blocked
//   guard.login(req, passwordIsCorrect, email)      // inside your login code. Send the email only, never the password.
module.exports = ({ url, key, ipHeader = 'x-forwarded-for', blockRefreshMs = 30000 }) => {
  const fails = {}, errs = {}, blocked = new Set();
  const ipOf = req => String(req.headers[ipHeader] || req.socket.remoteAddress || '').split(',')[0].trim().replace(/^::ffff:/, '');
  const send = e => fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-api-key': key }, body: JSON.stringify({ source: 'Website agent', hour: new Date().getHours(), new_device: 0, ...e }) }).catch(() => {});
  const refresh = () => fetch(url.replace(/\/events$/, '/blocklist'), { headers: { 'x-api-key': key } }).then(r => r.json()).then(l => { blocked.clear(); (Array.isArray(l) ? l : []).forEach(i => blocked.add(i)); }).catch(() => {});
  return {
    login(req, ok, user) {
      const ip = ipOf(req); fails[ip] = ok ? 0 : (fails[ip] || 0) + 1;
      const n = fails[ip];
      if (!ok && !(n === 3 || n === 5 || n === 10 || (n > 10 && n % 25 === 0))) return;   // ignore typos, and do not flood you with alerts
      send({ user: String(user || 'unknown').slice(0, 80), ip, reason: ok ? 'Successful login' : `Wrong password entered ${fails[ip]} times in a row`, failed_attempts: fails[ip], requests_per_min: 20 + fails[ip] * 10 });
    },
    watch() {
      refresh(); setInterval(refresh, blockRefreshMs).unref();
      setInterval(() => { for (const k in errs) delete errs[k]; }, 60000).unref();
      return (req, res, next) => {
        const ip = ipOf(req);
        if (blocked.has(ip)) return res.status(403).send('Blocked');
        res.on('finish', () => {
          if (![401, 403, 404].includes(res.statusCode)) return;
          errs[ip] = (errs[ip] || 0) + 1;
          if (errs[ip] === 10 || errs[ip] % 50 === 0) send({ user: 'visitor', ip, reason: `Someone is opening many pages that do not exist or are not allowed (${errs[ip]} in a minute)`, failed_attempts: 0, requests_per_min: errs[ip] * 10 });
        });
        next();
      };
    },
  };
};
