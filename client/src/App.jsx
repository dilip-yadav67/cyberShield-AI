import { useEffect, useMemo, useRef, useState, useCallback } from 'react'
import { api } from './api'
import Auth from './Auth'
import DYLogo from './DYLogo'
import { APP_NAME } from './brand'
import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, BarChart, Bar, Cell, ScatterChart, Scatter, ReferenceLine } from 'recharts'

const SEV = ['Low', 'Medium', 'High', 'Critical']
const COL = { Low: '#22c55e', Medium: '#eab308', High: '#f97316', Critical: '#ef4444' }
const sevOf = s => (s >= 85 ? 'Critical' : s >= 60 ? 'High' : s >= 30 ? 'Medium' : 'Low')
// Plain words for people. The data still uses Low / Medium / High / Critical underneath.
const LABEL = { Low: 'Minor', Medium: 'Medium', High: 'Serious', Critical: 'Urgent' }
const lab = s => LABEL[s] || s
const SRC = { Monitor: 'Website check', 'Website agent': 'Your website', Wazuh: 'Server logs', Suricata: 'Network watcher', 'OWASP ZAP': 'Website scanner', API: 'Other' }
const tokenNow = () => { try { return JSON.parse(localStorage.getItem('cs_auth')).token } catch { return '' } }
const tm = d => new Date(d).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
const PAGES = [['dash', 'Dashboard', '▦'], ['logins', 'Suspicious logins', '⚿'], ['logs', 'Activity log', '☰'], ['anom', 'Unusual activity', '◈'], ['ips', 'Visitors', '⌖'], ['reports', 'Reports', '▤'], ['sites', 'My websites', '◎']]

const Badge = ({ s, score }) => (
  <span className="px-2.5 py-0.5 rounded-full text-xs font-bold" style={{ background: COL[s] + '26', color: COL[s] }}>{lab(s)}{score != null && ` · ${score}`}</span>
)
const Card = ({ title, right, children, className = '' }) => (
  <div className={`bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 min-w-0 ${className}`}>
    {title && <div className="flex justify-between items-center mb-3"><h3 className="font-bold text-sm">{title}</h3><span className="text-xs text-slate-500">{right}</span></div>}
    {children}
  </div>
)
const Table = ({ head, rows, empty }) => (
  <div className="overflow-x-auto">
    <table className="w-full text-sm whitespace-nowrap">
      <thead><tr>{head.map(h => <th key={h} className="text-left font-semibold text-slate-500 px-2 py-2 border-b border-slate-200 dark:border-slate-800">{h}</th>)}</tr></thead>
      <tbody>{rows.map((r, i) => <tr key={i} className="border-b last:border-0 border-slate-100 dark:border-slate-800">{r.map((c, j) => <td key={j} className="px-2 py-2.5">{c}</td>)}</tr>)}</tbody>
    </table>
    {!rows.length && <p className="text-center text-slate-500 py-6 text-sm">{empty || 'Nothing here yet.'}</p>}
  </div>
)
const Btn = ({ primary, className = '', ...p }) => (
  <button {...p} className={`px-3 py-1.5 rounded-lg text-sm font-semibold border focus-visible:outline focus-visible:outline-2 focus-visible:outline-blue-500 ${primary ? 'bg-blue-600 border-blue-600 text-white hover:bg-blue-500' : 'border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800'} ${className}`} />
)
const mono = 'font-mono text-xs'

const isLogin = e => !['Monitor', 'Wazuh', 'Suricata', 'OWASP ZAP'].includes(e.source)
const RANK = { Critical: 0, High: 1, Medium: 2, Low: 3 }

function Empty({ title, text, action, onAction }) {
  return <Card className="text-center py-10"><div className="text-4xl mb-2">🛡️</div><h2 className="font-extrabold text-lg">{title}</h2><p className="text-sm text-slate-500 max-w-md mx-auto mt-1">{text}</p>{action && <Btn primary className="mt-4" onClick={onAction}>{action}</Btn>}</Card>
}

const stepsOf = (s, cfg = {}) => {
  const m = s.monitor, f = m?.findings || [], target = s.url || s.host, out = [{ key: 'added', title: 'Website added', done: true, text: `CyberShield now knows about ${s.name}.` }]
  if (target) out.push({ key: 'check', title: 'First safety check', done: !!m, text: m ? `Done. Your website is ${m.up ? 'online' : 'offline'} and its safety grade is ${m.grade}.` : 'Checking now. This takes about 20 seconds.' })
  if (m) out.push({ key: 'fix', title: 'Fix the problems we found', done: f.length === 0, text: f.length ? `${f.length} thing${f.length > 1 ? 's' : ''} to fix. The most important are listed below.` : 'No problems found in the last check.' })
  out.push({ key: 'logins', title: 'Watch who logs in', done: !!s.lastActivity, text: s.lastActivity ? `Working. Last activity received at ${tm(s.lastActivity)}.` : 'From the outside we cannot see who tries wrong passwords. Add a small piece of code to your website so it can tell us.' })
  out.push({ key: 'phone', title: 'Get alerts on your phone', done: !!cfg.phoneAlerts, text: cfg.phoneAlerts ? 'On. Serious and urgent problems are sent to your phone.' : 'Optional. Get a Telegram or Discord message when something serious happens. Ask whoever set up CyberShield to turn it on.' })
  return out
}

function SetupGuide({ s, cfg = {}, dash }) {
  const [copied, setCopied] = useState('')
  const steps = stepsOf(s, cfg), done = steps.filter(x => x.done).length, f = (s.monitor?.findings || []).slice().sort((a, b) => RANK[a.severity] - RANK[b.severity])
  const local = /^(localhost|127\.0\.0\.1)$/.test(location.hostname)
  const code = `const guard = require('./cybershield-agent')({ url: '${location.origin}/api/events', key: '${s.key}' })\napp.use(guard.watch())\n\n// Inside your login code, right after the password is checked:\nguard.login(req, passwordIsCorrect, email)`
  const copy = () => { navigator.clipboard?.writeText(code); setCopied(true); setTimeout(() => setCopied(false), 1500) }
  const download = async () => {
    const r = await fetch('/api/agent-file', { headers: { Authorization: 'Bearer ' + tokenNow() } })
    const a = document.createElement('a'); a.href = URL.createObjectURL(await r.blob()); a.download = 'cybershield-agent.js'; a.click()
  }
  const extra = {
    fix: f.slice(0, 3).map((x, i) => <div key={i} className="flex gap-2 mt-2"><span className="mt-0.5"><Badge s={x.severity} /></span><div className="text-xs"><div className="font-semibold">{x.title}</div><div className="text-slate-500">What to do: {x.detail || 'Ask your developer to fix this.'}</div></div></div>),
    logins: <div className="mt-2 space-y-2 text-xs">
      <p><b>1.</b> Download this file and put it in your website’s folder, next to its main file (usually <span className={mono}>app.js</span> or <span className={mono}>server.js</span>).</p>
      <Btn onClick={download}>Download cybershield-agent.js</Btn>
      <p><b>2.</b> Paste these lines in your website’s code. The first two go near the top, the last one goes inside your login code. Send the email only, never the password.</p>
      <pre className={mono + ' p-3 rounded-lg bg-slate-100 dark:bg-slate-800 overflow-x-auto'}>{code}</pre>
      <Btn onClick={copy}>{copied ? 'Copied' : 'Copy these lines'}</Btn>
      <p><b>3.</b> Restart your website, then type a wrong password 3 times on it. It will show up here within a minute.</p>
      <p className="text-amber-600 dark:text-amber-400">This works for websites built with Node.js (Express). {local && 'You opened CyberShield on your own computer, so a website on the internet cannot reach it yet. Put CyberShield online first, for example on Vercel and Render.'}</p>
    </div>,
  }
  return (
    <div className="mt-4 rounded-xl border border-blue-500/30 bg-blue-500/5 p-4">
      <div className="flex items-center justify-between gap-2 flex-wrap"><h4 className="font-bold">What to do next{dash ? ` for ${s.name}` : ''}</h4><span className="text-xs text-slate-500">{done} of {steps.length} done</span></div>
      <div className="h-1.5 rounded bg-slate-200 dark:bg-slate-800 mt-2 overflow-hidden"><div className="h-full bg-blue-500" style={{ width: (done / steps.length) * 100 + '%' }} /></div>
      <ol className="mt-3 space-y-3">{steps.map((x, i) => (
        <li key={x.key} className="flex gap-3">
          <span className={`w-6 h-6 rounded-full grid place-items-center text-xs font-bold shrink-0 ${x.done ? 'bg-emerald-500 text-white' : 'bg-slate-200 dark:bg-slate-700'}`}>{x.done ? '✓' : i + 1}</span>
          <div className="min-w-0"><div className="font-semibold text-sm">{x.title}</div><div className="text-xs text-slate-500">{x.text}</div>{!x.done && extra[x.key]}</div>
        </li>))}</ol>
    </div>
  )
}

function ScanButton({ id, reload }) {
  const [busy, setBusy] = useState(false)
  const go = async () => { setBusy(true); await api.post(`/api/sites/${id}/scan`); setBusy(false); reload() }
  return <Btn onClick={go} disabled={busy}>{busy ? 'Checking…' : 'Check now'}</Btn>
}

function Dashboard({ events, ips, sites, site, goSites, reload, cfg }) {
  const targets = site === 'all' ? sites : sites.filter(s => s.id === site)
  const findings = targets.flatMap(t => (t.monitor?.findings || []).map(f => ({ ...f, target: t.name }))).sort((a, b) => RANK[a.severity] - RANK[b.severity])
  const hourly = useMemo(() => Array.from({ length: 24 }, (_, i) => {
    const end = Date.now() - (23 - i) * 36e5, start = end - 36e5
    const inB = events.filter(e => { const t = +new Date(e.createdAt); return t > start && t <= end })
    return { h: new Date(end).getHours() + ':00', events: inB.length, threats: inB.filter(e => e.score >= 60).length }
  }), [events])
  if (!sites.length || (site !== 'all' && !sites.some(s => s.id === site))) return <Empty title="Nothing to show yet" text="Add your website first. Everything here comes from real checks of your own website." action="Add my website" onAction={goSites} />
  const bySev = SEV.map(s => ({ s, n: events.filter(e => e.severity === s).length }))
  const avg = events.length ? (events.reduce((a, e) => a + e.score, 0) / events.length / 100).toFixed(2) : '0.00'
  const kpis = [['Problems right now', events.filter(e => e.score >= 60).length], ['Urgent problems', events.filter(e => e.severity === 'Critical').length], ['Blocked visitors', ips.filter(i => i.blocked).length], ['Average risk (0 to 1)', avg]]
  const crit = events.some(e => e.severity === 'Critical')
  const level = crit ? 'Urgent, please check' : events.some(e => e.score >= 60) ? 'Needs attention' : 'Good'
  const pending = targets.find(t => stepsOf(t, cfg || {}).some(x => !x.done))
  return (
    <div className="space-y-4">
      <div className="rounded-2xl p-5 text-white bg-gradient-to-r from-blue-600 to-violet-600">
        <h2 className="text-xl font-extrabold">Safety level: {level}</h2>
        <p className="opacity-90 text-sm mt-1 max-w-xl">{events.length} activities have been checked by our smart checker. Serious and urgent problems can be sent to your phone once alerts are turned on.</p>
      </div>
      {pending && <SetupGuide s={pending} cfg={cfg || {}} dash />}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">{kpis.map(([l, v]) => <Card key={l}><div className="text-xs text-slate-500 font-semibold">{l}</div><div className="text-3xl font-extrabold">{v}</div></Card>)}</div>
      <div className="grid lg:grid-cols-3 gap-4">
        <Card title="Activity in the last 24 hours" right="activities per hour" className="lg:col-span-2">
          <div className="h-60"><ResponsiveContainer><AreaChart data={hourly}><CartesianGrid strokeDasharray="3 3" stroke="#64748b33" /><XAxis dataKey="h" tick={{ fontSize: 11 }} interval={3} /><YAxis allowDecimals={false} tick={{ fontSize: 11 }} width={28} /><Tooltip contentStyle={{ background: '#0f172a', border: 0, borderRadius: 8, color: '#fff' }} /><Area name="Activities" dataKey="events" stroke="#3b82f6" fill="#3b82f633" /><Area name="Serious problems" dataKey="threats" stroke="#ef4444" fill="#ef444433" /></AreaChart></ResponsiveContainer></div>
        </Card>
        <Card title="How serious the problems are">
          <div className="h-60"><ResponsiveContainer><BarChart data={bySev}><XAxis dataKey="s" tickFormatter={lab} tick={{ fontSize: 11 }} /><YAxis allowDecimals={false} width={28} tick={{ fontSize: 11 }} /><Tooltip contentStyle={{ background: '#0f172a', border: 0, borderRadius: 8, color: '#fff' }} /><Bar name="Count" dataKey="n" radius={[6, 6, 0, 0]}>{bySev.map(d => <Cell key={d.s} fill={COL[d.s]} />)}</Bar></BarChart></ResponsiveContainer></div>
        </Card>
      </div>
      <Card title="Website status" right="latest check, updates every 5 seconds">
        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {targets.map(t => { const m = t.monitor, target = t.url || t.host; return (
            <div key={t.id} className="rounded-lg border border-slate-200 dark:border-slate-800 p-3">
              <div className="flex items-center gap-3">
                {m ? <div className="w-10 h-10 rounded-lg grid place-items-center text-xl font-extrabold text-white shrink-0" style={{ background: GR[m.grade] }} title="Safety grade">{m.grade}</div> : <div className="w-10 h-10 rounded-lg bg-slate-200 dark:bg-slate-800 shrink-0" />}
                <div className="min-w-0 flex-1"><div className="font-bold truncate">{t.name}</div><div className="text-xs text-slate-500 truncate">{target || 'No link added (login watching only)'}</div></div>
              </div>
              <div className="flex items-center justify-between gap-2 mt-3 text-xs text-slate-500">
                <span>{m ? <><b className="text-sm" style={{ color: m.up ? '#22c55e' : '#ef4444' }}>{m.up ? 'Online' : 'Offline'}</b>{m.ms != null && ` · ${m.ms} ms`}{m.ssl && ` · secure lock valid for ${m.ssl.days} more days`}</> : target ? 'Checking for the first time…' : 'No website scan'}</span>
                {target && <ScanButton id={t.id} reload={reload} />}
              </div>
            </div>) })}
        </div>
      </Card>
      <Card title="Problems found on your website" right="from the latest check">
        {findings.length ? findings.map((f, i) => <div key={i} className="flex gap-3 py-2 border-b last:border-0 border-slate-100 dark:border-slate-800"><span className="mt-0.5"><Badge s={f.severity} /></span><div className="min-w-0"><div className="font-semibold text-sm">{f.title}</div><div className="text-xs text-slate-500 break-words">{f.target}{f.detail ? ` · ${f.detail}` : ''}</div></div></div>)
          : <p className="text-sm py-2">{targets.some(t => t.monitor) ? <span className="text-emerald-500 font-semibold">✓ No problems found in the last check.</span> : <span className="text-slate-500">Checking your website for the first time…</span>}</p>}
      </Card>
      <Card title="Recent problems and activity"><EventTable events={events.slice(0, 6)} empty="Nothing yet. This fills up after the first check, or when your website’s CyberShield code reports activity." /></Card>
    </div>
  )
}

const EventTable = ({ events, empty }) => (
  <Table empty={empty} head={['Time', 'Where from', 'Person', 'Address', 'What happened', 'How serious']} rows={events.map(e => [tm(e.createdAt), SRC[e.source] || e.source || 'Other', e.user, <span className={mono}>{e.ip}</span>, e.reason, <Badge s={e.severity} score={e.score} />])} />
)

function Logs({ events }) {
  const [f, setF] = useState('All')
  return (
    <div>
      <div className="flex gap-2 mb-3 flex-wrap">{['All', ...SEV].map(x => <Btn key={x} onClick={() => setF(x)} className={f === x ? '!bg-blue-600/15 !border-blue-500 text-blue-500' : ''}>{x === 'All' ? 'All' : lab(x)}</Btn>)}</div>
      <Card title="Activity log" right="everything CyberShield noticed"><EventTable events={events.filter(e => f === 'All' || e.severity === f)} empty="Nothing has happened yet." /></Card>
    </div>
  )
}

function Anomalies({ events }) {
  const ev = events.filter(isLogin)
  const pts = ev.map((e, i) => ({ x: i, y: e.score / 100, bad: e.score >= 60 }))
  return (
    <div className="space-y-4">
      <div className="grid lg:grid-cols-3 gap-4">
        <Card title="How unusual each activity is" right="each dot is one activity; higher means more unusual" className="lg:col-span-2">
          {!ev.length ? <p className="text-sm text-slate-500 py-16 text-center">Nothing to show yet. Each login and server activity gets a score once your website sends it.</p> : <div className="h-64"><ResponsiveContainer><ScatterChart><CartesianGrid strokeDasharray="3 3" stroke="#64748b33" /><XAxis dataKey="x" hide /><YAxis dataKey="y" domain={[0, 1]} width={30} tick={{ fontSize: 11 }} /><Tooltip cursor={false} contentStyle={{ background: '#0f172a', border: 0, borderRadius: 8, color: '#fff' }} /><ReferenceLine y={0.6} stroke="#ef4444" strokeDasharray="5 4" /><Scatter data={pts}>{pts.map((p, i) => <Cell key={i} fill={p.bad ? '#ef4444' : '#3b82f6'} />)}</Scatter></ScatterChart></ResponsiveContainer></div>}
        </Card>
        <Card title="How serious is it?">
          {[['Low', '0–29', 'Just noted. No action needed.'], ['Medium', '30–59', 'Take a look within a day.'], ['High', '60–84', 'Serious. You get an alert.'], ['Critical', '85–100', 'Urgent. You get an alert. Consider blocking the visitor.']].map(([k, r, d]) => (
            <div key={k} className="flex gap-3 py-2 border-b last:border-0 border-slate-100 dark:border-slate-800"><i className="w-1 rounded" style={{ background: COL[k] }} /><div><b>{lab(k)}</b> <span className="text-xs text-slate-500">{r}</span><div className="text-xs text-slate-500">{d}</div></div></div>
          ))}
        </Card>
      </div>
      <Card title="Unusual activity found"><EventTable events={ev.filter(e => e.score >= 60).slice(0, 15)} empty="Nothing unusual found yet." /></Card>
    </div>
  )
}

function IPs({ ips, reload }) {
  const toggle = async ip => { await api.post(`/api/ips/${ip}/block`); reload() }
  return (
    <Card title="Visitors being watched" right="blocking works once the CyberShield code is on your website">
      <Table empty="No visitors recorded yet. They appear once your website sends login activity." head={['Address', 'Country', 'Risk', 'Times seen', 'How serious', 'Status', '']} rows={ips.map(i => [
        <span className={mono}>{i.ip}</span>, i.country,
        <div className="w-24 h-2 rounded bg-slate-200 dark:bg-slate-800 overflow-hidden"><div className="h-full" style={{ width: i.maxScore + '%', background: COL[sevOf(i.maxScore)] }} /></div>,
        i.count, <Badge s={sevOf(i.maxScore)} />, i.blocked ? 'Blocked' : i.maxScore >= 60 ? 'Watching' : 'Allowed',
        <Btn onClick={() => toggle(i.ip)}>{i.blocked ? 'Unblock' : 'Block'}</Btn>])} />
    </Card>
  )
}


const GR = { A: '#22c55e', B: '#84cc16', C: '#eab308', D: '#f97316', F: '#ef4444' }
const Spark = ({ h = [] }) => {
  if (h.length < 2) return null
  const mx = Math.max(...h.map(x => x.ms || 0), 1), n = h.length
  const pts = h.map((x, i) => `${(i / (n - 1)) * 200},${36 - ((x.ms || 0) / mx) * 32}`).join(' ')
  return <svg viewBox="0 0 200 40" preserveAspectRatio="none" className="w-full h-10" aria-label="Response time history"><polyline points={pts} fill="none" stroke="#3b82f6" strokeWidth="2" vectorEffect="non-scaling-stroke" />{h.map((x, i) => !x.up && <circle key={i} cx={(i / (n - 1)) * 200} cy="36" r="3" fill="#ef4444" />)}</svg>
}
const Stat = ({ l, v }) => <div className="rounded-lg bg-slate-100 dark:bg-slate-800 px-3 py-2"><div className="text-xs text-slate-500">{l}</div><div className="font-bold">{v}</div></div>
const field = 'px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-transparent min-w-0'

function SiteCard({ s, isAdmin, reload, cfg }) {
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState('')
  const [copied, setCopied] = useState('')
  const m = s.monitor, target = s.url || s.host
  const up = m ? m.history.filter(x => x.up).length / m.history.length * 100 : null
  const scan = async () => { setBusy(true); setMsg(''); const d = await api.post(`/api/sites/${s.id}/scan`); if (d.error) setMsg(d.error); setBusy(false); reload() }
  const del = async () => { if (confirm(`Remove ${s.name}? Checking stops and its code key stops working.`)) { await fetch('/api/sites/' + s.id, { method: 'DELETE', headers: { Authorization: 'Bearer ' + JSON.parse(localStorage.getItem('cs_auth')).token } }); reload() } }
  const copy = (t, k) => { navigator.clipboard?.writeText(t); setCopied(k); setTimeout(() => setCopied(''), 1500) }
  return (
    <Card>
      <div className="flex flex-wrap items-start gap-3">
        {m && <div className="w-12 h-12 rounded-xl grid place-items-center text-2xl font-extrabold text-white shrink-0" style={{ background: GR[m.grade] }} title="Safety grade">{m.grade}</div>}
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2 flex-wrap"><h3 className="font-extrabold text-base truncate">{s.name}</h3>
            {m ? <span className="text-xs font-bold px-2 py-0.5 rounded-full" style={{ background: (m.up ? '#22c55e' : '#ef4444') + '26', color: m.up ? '#22c55e' : '#ef4444' }}>{m.up ? 'Online' : 'Offline'}</span> : target && <span className="text-xs text-slate-500">Checking for the first time…</span>}</div>
          <div className="text-sm text-slate-500 break-all">{target || 'No link added (login watching only)'}</div>
        </div>
        <div className="flex gap-2 flex-wrap">{target && <Btn primary onClick={scan} disabled={busy}>{busy ? 'Checking…' : 'Check now'}</Btn>}{isAdmin && <Btn onClick={del} className="text-red-500">Remove</Btn>}</div>
      </div>
      {msg && <p role="alert" className="text-sm text-red-500 mt-2">{msg}</p>}
      {m && <>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 mt-4">
          <Stat l="Speed" v={m.ms != null ? m.ms + ' ms' : '–'} />
          <Stat l={s.type === 'system' ? 'Open doors (ports)' : 'Secure lock expires'} v={s.type === 'system' ? (m.open?.length ? m.open.join(', ') : 'none') : m.ssl ? m.ssl.days + ' days' : 'n/a'} />
          <Stat l={`Online time (last ${m.history.length} checks)`} v={up.toFixed(0) + '%'} />
          <Stat l="Last checked" v={tm(m.lastCheck)} />
        </div>
        <div className="mt-3"><Spark h={m.history} /></div>
        <div className="mt-2">
          {m.findings.length ? m.findings.map((f, i) => (
            <div key={i} className="flex gap-3 py-2 border-b last:border-0 border-slate-100 dark:border-slate-800"><span className="mt-0.5"><Badge s={f.severity} /></span><div className="min-w-0"><div className="font-semibold text-sm">{f.title}</div>{f.detail && <div className="text-xs text-slate-500 break-words">{f.detail}</div>}</div></div>
          )) : <p className="text-sm text-emerald-500 font-semibold py-2">✓ No problems found in the last check.</p>}
        </div>
      </>}
      <SetupGuide s={s} cfg={cfg} />
    </Card>
  )
}

function Sites({ sites, reload, isAdmin, cfg }) {
  const [f, setF] = useState({ type: 'website', name: '', target: '', confirm: false })
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const [note, setNote] = useState('')
  const add = async e => {
    e.preventDefault(); setErr(''); setNote(''); setBusy(true)
    const d = await api.post('/api/sites', f)
    setBusy(false)
    if (d.error) return setErr(d.error)
    setNote('Added. The first safety check is running now. Follow “What to do next” on the card below.')
    setF({ type: 'website', name: '', target: '', confirm: false }); reload()
  }
  return (
    <div className="space-y-4">
      <Card title="Add your website" right="only websites you own or may test">
        {isAdmin ? (
          <form onSubmit={add} className="space-y-3">
            <div className="grid sm:grid-cols-[150px_1fr_1.4fr] gap-2">
              <select value={f.type} onChange={e => setF({ ...f, type: e.target.value })} className={field + ' bg-white dark:bg-slate-900'} aria-label="Target type"><option value="website">Website link</option><option value="system">Server address (IP)</option></select>
              <input required placeholder="Name (e.g. My Shop)" autoComplete="off" value={f.name} onChange={e => setF({ ...f, name: e.target.value })} className={field} />
              <input required autoComplete="off" placeholder={f.type === 'website' ? 'https://shop.example.com' : 'server.example.com or 203.0.113.10'} value={f.target} onChange={e => setF({ ...f, target: e.target.value })} className={field} />
            </div>
            <label className="flex gap-2 items-start text-sm"><input type="checkbox" checked={f.confirm} onChange={e => setF({ ...f, confirm: e.target.checked })} className="mt-1" />I own this website or server, or I have written permission to check it.</label>
            <div className="flex items-center gap-3 flex-wrap"><Btn primary type="submit" disabled={busy || !f.confirm}>{busy ? 'Adding…' : 'Add and check'}</Btn>
              <span className="text-xs text-slate-500">Every 5 minutes we check: is it online, is the secure lock valid, are its settings safe, is anything private exposed{f.type === 'system' ? ', which doors (ports) are open' : ''}.</span></div>
          </form>
        ) : <p className="text-sm text-slate-500">Only an admin can add websites.</p>}
        {err && <p role="alert" className="text-sm text-red-500 mt-2">{err}</p>}
        {note && <p role="status" className="text-sm text-emerald-500 mt-2">{note}</p>}
      </Card>
      {sites.map(s => <SiteCard key={s.id} s={s} isAdmin={isAdmin} reload={reload} cfg={cfg} />)}
      {!sites.length && <p className="text-sm text-slate-500 text-center py-6">No websites yet. Add your website link above to start.</p>}
    </div>
  )
}

function Reports({ events, site }) {
  const [r, setR] = useState({})
  useEffect(() => { Promise.all(['daily', 'weekly'].map(x => api.get('/api/report/' + x + '?site=' + site))).then(([d, w]) => setR({ d, w })) }, [events.length, site])
  const csv = () => {
    const rows = [['time', 'user', 'ip', 'country', 'reason', 'score', 'severity'], ...events.map(e => [e.createdAt, e.user, e.ip, e.country, e.reason, e.score, e.severity])]
    const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([rows.map(x => x.join(',')).join('\n')], { type: 'text/csv' })); a.download = 'cybershield-report.csv'; a.click()
  }
  return (
    <div className="grid md:grid-cols-2 gap-4">
      {[["Today’s report", r.d], ["This week’s report", r.w]].map(([t, d]) => (
        <Card key={t} title={t} right="from real activity">
          <div className="grid grid-cols-3 gap-2 text-center my-3">{[['Activities', d?.events], ['Serious', d?.high], ['Urgent', d?.critical]].map(([l, v]) => <div key={l}><div className="text-2xl font-extrabold">{v ?? '–'}</div><div className="text-xs text-slate-500">{l}</div></div>)}</div>
          <Btn primary onClick={csv}>Download as Excel file (CSV)</Btn>
        </Card>
      ))}
    </div>
  )
}

function Dash({ user, onLogout }) {
  const [page, setPage] = useState('dash')
  const [open, setOpen] = useState(false)
  const [events, setEvents] = useState([])
  const [ips, setIps] = useState([])
  const [toasts, setToasts] = useState([])
  const [site, setSite] = useState('all')
  const [sites, setSites] = useState([])
  const seen = useRef(null)
  const first = useRef(true)
  const [cfg, setCfg] = useState({})
  useEffect(() => { api.get('/api/config').then(c => setCfg(c || {})).catch(() => {}) }, [])
  const [loaded, setLoaded] = useState(false)
  const load = useCallback(async () => {
    try {
      const [e, i, st] = await Promise.all([api.get('/api/events?site=' + site), api.get('/api/ips?site=' + site), api.get('/api/sites')])
      if (Array.isArray(st)) {
        setSites(st)
        if (first.current) { first.current = false; setLoaded(true); if (!st.length) setPage('sites') }
        if (site !== 'all' && !st.some(x => x.id === site)) setSite('all')
      }
      if (!Array.isArray(e)) return
      const ids = new Set(e.map(x => x._id || x.createdAt))
      if (seen.current) e.filter(x => !seen.current.has(x._id || x.createdAt) && x.score >= 60).slice(0, 3).forEach(x => {
        const t = { id: Math.random(), x }; setToasts(p => [t, ...p].slice(0, 3)); setTimeout(() => setToasts(p => p.filter(y => y.id !== t.id)), 6000)
      })
      seen.current = ids; setEvents(e); setIps(i)
    } catch { /* API offline */ }
  }, [site])
  useEffect(() => { seen.current = null; load(); const t = setInterval(load, 5000); return () => clearInterval(t) }, [load])
  const cur = PAGES.find(p => p[0] === page)
  const nav = (
    <nav className="flex flex-col gap-1">
      {PAGES.map(([k, l, ic]) => <button key={k} onClick={() => { setPage(k); setOpen(false) }} className={`flex gap-3 items-center px-3 py-2 rounded-lg text-left font-semibold text-sm ${page === k ? 'bg-blue-600/15 text-blue-500' : 'text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800'}`}><span>{ic}</span>{l}</button>)}
    </nav>
  )
  const Logo = <div className="flex items-center gap-2 font-extrabold text-lg px-2 pb-5"><svg width="26" height="26" viewBox="0 0 32 32"><path d="M16 2 4 7v8c0 7.5 5 13 12 15 7-2 12-7.5 12-15V7z" fill="#3b82f6" /><path d="m10.5 16 4 4 7-8" stroke="#fff" strokeWidth="2.6" fill="none" strokeLinecap="round" /></svg>{APP_NAME}</div>
  const Foot = <div className="mt-auto flex items-center gap-3 p-3 rounded-xl border border-slate-200 dark:border-slate-800"><DYLogo size={32} /><div className="text-xs leading-tight"><div className="font-bold">Dilip Yadav</div><div className="text-slate-500">Creator · {APP_NAME}</div></div></div>
  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[230px_1fr]">
      <aside className="hidden lg:flex lg:flex-col sticky top-0 h-screen bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 p-3">{Logo}{nav}{Foot}</aside>
      {open && <div className="lg:hidden fixed inset-0 z-30 bg-black/50" onClick={() => setOpen(false)}><aside className="w-64 h-full flex flex-col bg-white dark:bg-slate-900 p-3" onClick={e => e.stopPropagation()}>{Logo}{nav}{Foot}</aside></div>}
      <div className="min-w-0">
        <header className="sticky top-0 z-20 flex items-center gap-2 px-4 sm:px-6 py-3 bg-white/90 dark:bg-slate-900/90 backdrop-blur border-b border-slate-200 dark:border-slate-800">
          <Btn className="lg:hidden" aria-label="Menu" onClick={() => setOpen(true)}>☰</Btn>
          <h1 className="flex-1 font-extrabold truncate">{cur[1]}</h1>
          <select aria-label="Website" value={site} onChange={e => setSite(e.target.value)} className="max-w-[7.5rem] sm:max-w-[14rem] px-2 py-1.5 rounded-lg text-sm font-semibold border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900"><option value="all">All websites</option>{sites.map(x => <option key={x.id} value={x.id}>{x.name}</option>)}</select>
          <span className="hidden sm:grid w-8 h-8 rounded-full bg-blue-600 text-white place-items-center font-bold" title={user.email}>{user.name[0].toUpperCase()}</span>
          <Btn onClick={() => document.documentElement.classList.toggle('dark')}>Theme</Btn>
          <Btn onClick={onLogout}>Log out</Btn>
        </header>
        <main className="p-4 sm:p-6">
          {!sites.length && loaded && page !== 'sites' ? <Empty title="Add your first website" text="Enter the link of a website you own. CyberShield will check it for real and show only its data." action="Add my website" onAction={() => setPage('sites')} /> : <>
            {page === 'dash' && <Dashboard events={events} ips={ips} sites={sites} site={site} goSites={() => setPage('sites')} reload={load} cfg={cfg} />}
            {page === 'logins' && <Card title="Suspicious login attempts"><EventTable events={events.filter(isLogin)} empty="No login data yet. Install the agent on the website (Websites, then Login monitoring) to see suspicious logins here." /></Card>}
            {page === 'logs' && <Logs events={events.filter(e => !isLogin(e))} />}
            {page === 'anom' && <Anomalies events={events} />}
            {page === 'ips' && <IPs ips={ips} reload={load} />}
            {page === 'reports' && <Reports events={events} site={site} />}
            {page === 'sites' && <Sites sites={sites} reload={load} isAdmin={user.role === 'admin'} cfg={cfg} />}
          </>}
        </main>
      </div>
      <div className="fixed bottom-4 right-4 left-4 sm:left-auto sm:w-80 z-40 space-y-2">
        {toasts.map(({ id, x }) => <div key={id} className="bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-xl p-3 shadow-xl text-sm" style={{ borderLeft: `4px solid ${COL[x.severity]}` }}><b>{lab(x.severity)} problem</b><div className="text-slate-500">{x.reason} · <span className={mono}>{x.ip}</span></div></div>)}
      </div>
    </div>
  )
}

export default function App() {
  const [auth, setAuth] = useState(() => { try { return JSON.parse(localStorage.getItem('cs_auth')) } catch { return null } })
  const out = () => { localStorage.removeItem('cs_auth'); setAuth(null) }
  return auth?.token ? <Dash user={auth.user} onLogout={out} /> : <Auth onAuth={setAuth} />
}
