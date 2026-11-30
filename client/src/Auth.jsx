import { useState } from 'react'
import { api } from './api'
import DYLogo from './DYLogo'
import { APP_NAME } from './brand'

const field = 'w-full px-3.5 py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-sm outline-none focus:border-blue-500 focus:ring-2 focus:ring-blue-500/30'

const Shield = ({ size = 34 }) => (
  <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
    <path d="M16 2 4 7v8c0 7.5 5 13 12 15 7-2 12-7.5 12-15V7z" fill="#3b82f6" />
    <path d="m10.5 16 4 4 7-8" stroke="#fff" strokeWidth="2.6" fill="none" strokeLinecap="round" />
  </svg>
)

// 0-3 based on length and character variety
const strength = p => {
  let n = 0
  if (p.length >= 8) n++
  if (/[A-Z]/.test(p) && /[a-z]/.test(p)) n++
  if (/\d/.test(p) && /[^A-Za-z0-9]/.test(p)) n++
  return n
}

export default function Auth({ onAuth }) {
  const [mode, setMode] = useState('login')
  const [f, setF] = useState({ name: '', email: '', password: '', confirm: '' })
  const [show, setShow] = useState(false)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const signup = mode === 'signup'
  const set = k => e => setF({ ...f, [k]: e.target.value })

  const submit = async e => {
    e.preventDefault()
    setErr('')
    if (signup && f.password !== f.confirm) return setErr('Passwords do not match.')
    setBusy(true)
    try {
      const d = await api.post('/api/auth/' + mode, { name: f.name, email: f.email, password: f.password })
      if (d.error) setErr(d.error)
      else { localStorage.setItem('cs_auth', JSON.stringify(d)); onAuth(d) }
    } catch {
      setErr('Cannot reach the server. Please try again.')
    }
    setBusy(false)
  }

  const s = strength(f.password)
  return (
    <div className="min-h-screen flex flex-col items-center justify-center px-4 py-10">
      <div className="flex items-center gap-2.5 font-extrabold text-2xl mb-6"><Shield />{APP_NAME}</div>

      <form onSubmit={submit} className="w-full max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-sm p-6 sm:p-8">
        <h1 className="text-xl font-extrabold">{signup ? 'Create your account' : 'Sign in'}</h1>
        <p className="text-sm text-slate-500 mt-1 mb-6">{signup ? 'Start monitoring your websites in minutes.' : 'Welcome back. Enter your details to continue.'}</p>

        {signup && (
          <label className="block mb-4 text-sm font-semibold">Full name
            <input className={field + ' mt-1.5 font-normal'} value={f.name} onChange={set('name')} autoComplete="name" required />
          </label>
        )}
        <label className="block mb-4 text-sm font-semibold">Email
          <input type="email" className={field + ' mt-1.5 font-normal'} value={f.email} onChange={set('email')} autoComplete="email" required />
        </label>
        <label className="block mb-4 text-sm font-semibold">Password
          <div className="relative mt-1.5">
            <input type={show ? 'text' : 'password'} minLength={8} className={field + ' pr-16 font-normal'} value={f.password} onChange={set('password')} autoComplete={signup ? 'new-password' : 'current-password'} required />
            <button type="button" onClick={() => setShow(!show)} className="absolute right-3 top-1/2 -translate-y-1/2 text-xs font-semibold text-blue-500 hover:text-blue-400">{show ? 'Hide' : 'Show'}</button>
          </div>
          {signup && f.password && (
            <div className="mt-2 flex items-center gap-2" aria-live="polite">
              <div className="flex-1 grid grid-cols-3 gap-1">{[1, 2, 3].map(i => <i key={i} className="h-1 rounded-full" style={{ background: i <= s ? ['#ef4444', '#eab308', '#22c55e'][s - 1] : 'rgb(148 163 184 / .3)' }} />)}</div>
              <span className="text-xs font-normal text-slate-500">{['Too short', 'Weak', 'Good', 'Strong'][s]}</span>
            </div>
          )}
        </label>
        {signup && (
          <label className="block mb-4 text-sm font-semibold">Confirm password
            <input type={show ? 'text' : 'password'} className={field + ' mt-1.5 font-normal'} value={f.confirm} onChange={set('confirm')} autoComplete="new-password" required />
          </label>
        )}

        {err && <div role="alert" className="mb-4 text-sm rounded-lg px-3 py-2 bg-red-500/10 text-red-500 border border-red-500/30">{err}</div>}

        <button disabled={busy} className="w-full py-2.5 rounded-lg font-bold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-60 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-500">
          {busy ? 'Please wait…' : signup ? 'Create account' : 'Sign in'}
        </button>

        <p className="text-sm text-center mt-6 text-slate-500">
          {signup ? 'Already have an account? ' : 'Don’t have an account? '}
          <button type="button" className="font-bold text-blue-500 hover:text-blue-400" onClick={() => { setMode(signup ? 'login' : 'signup'); setErr('') }}>
            {signup ? 'Sign in' : 'Sign up'}
          </button>
        </p>
      </form>

      <p className="flex items-center gap-2 text-xs text-slate-500 mt-6"><DYLogo size={20} />© 2026 {APP_NAME}. Built by Dilip Yadav.</p>
    </div>
  )
}
