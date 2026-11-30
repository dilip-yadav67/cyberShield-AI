const token = () => { try { return JSON.parse(localStorage.getItem('cs_auth'))?.token } catch { return null } }
const call = async (p, o = {}) => {
  const r = await fetch(p, { ...o, headers: { 'Content-Type': 'application/json', ...(token() ? { Authorization: 'Bearer ' + token() } : {}) } })
  if (r.status === 401 && !p.includes('/auth/')) { localStorage.removeItem('cs_auth'); location.reload() }
  return r.json()
}
export const api = { get: p => call(p), post: (p, b) => call(p, { method: 'POST', body: JSON.stringify(b || {}) }) }
