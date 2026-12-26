import React, { Suspense, lazy, useCallback, useEffect, useRef, useState } from 'react'
import { api, signIn, signOut } from './api.js'
import { go, parseHash } from './route.js'
import Dashboard from './pages/Dashboard.jsx'
import Rematch from './pages/Rematch.jsx'
import Alerts from './pages/Alerts.jsx'
import Files from './pages/Files.jsx'
import FileView from './pages/FileView.jsx'
import Vulns from './pages/Vulns.jsx'
import Servers from './pages/Servers.jsx'
import Server from './pages/Server.jsx'
import Manual from './pages/Manual.jsx'
import Jobs from './pages/Jobs.jsx'
import Settings from './pages/Settings.jsx'

const Fleet = lazy(() => import('./fleet/Fleet.jsx')) // three.js loads only with this page

const ICONS = {
  live: 'M12 3l8 4.5v9L12 21l-8-4.5v-9zM12 12l8-4.5M12 12v9M12 12L4 7.5',
  dashboard: 'M4 20V10M10 20V4M16 20v-7M21 20H3',
  alerts: 'M12 4l9 16H3zM12 10v4M12 17v.01',
  files: 'M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6',
  vulns: 'M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6zM9.5 9.5l5 5M14.5 9.5l-5 5',
  servers: 'M4 4h16v6H4zM4 14h16v6H4zM8 7v.01M8 17v.01',
  manual: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21c0-4 4-6 8-6s8 2 8 6',
  jobs: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 7v5l3 2',
  settings: 'M4 7h9M17 7h3M4 17h3M11 17h9M15 9.5v-5M9 19.5v-5',
}
const PAGES = [['live', 'Live fleet'], ['dashboard', 'Dashboard'], ['alerts', "Doesn't look right"], ['files', 'Weekly files'], ['vulns', 'Vulnerabilities'],
  ['servers', 'Servers'], ['manual', 'Manual checks'], ['jobs', 'Jobs & reports'], ['settings', 'Settings']]
const PARENT = { file: 'files', rematch: 'dashboard', server: 'servers' }

export default function App() {
  const [me, setMe] = useState(undefined) // undefined = asking, null = signed out
  const ask = useCallback(() => api.get('/api/me').then(setMe).catch((e) => setMe((m) => (m === undefined || e.message === 'Signed out' ? null : m))), [])
  useEffect(() => {
    const out = () => setMe(null)
    window.addEventListener('rhsa-signed-out', out)
    ask()
    return () => window.removeEventListener('rhsa-signed-out', out)
  }, [ask])
  if (me === undefined) return <div className="loading full">Loading</div>
  return me ? <Shell me={me} /> : <Login onDone={ask} />
}

const REASONS = {
  'not-allowed': 'This WSO2 account may not use this app. Ask the administrator to add it.', cancelled: 'The WSO2 sign-in was cancelled.',
  unreachable: 'WSO2 does not answer right now. Try again in a moment.', off: 'Sign-in with WSO2 is turned off.',
  expired: 'The sign-in took too long. Try again.', failed: 'The WSO2 sign-in did not work. The administrator finds the reason in Settings, Sign-in.',
}

function Login({ onDone }) {
  const [why] = useState(() => new URLSearchParams(window.location.search).get('signin'))
  const [err, setErr] = useState(REASONS[why] || '')
  const [refused, setRefused] = useState('')
  const [wso, setWso] = useState(null)
  const [local, setLocal] = useState(false)
  useEffect(() => {
    if (window.location.search) window.history.replaceState(null, '', window.location.pathname + window.location.hash)
    fetch('/login/options').then((r) => r.json()).then((o) => { setWso(!!o.wso); if (why === 'not-allowed') setRefused(o.refused) }).catch(() => setWso(false))
  }, [])
  const [busy, setBusy] = useState(false)
  const submit = async (e) => {
    e.preventDefault()
    const f = new FormData(e.target)
    setBusy(true); setErr('')
    try { await signIn(f.get('username'), f.get('password')); await onDone() } catch (x) { setErr(x.message); api.get('/api/me').catch(() => {}) } finally { setBusy(false) }
  }
  return (
    <div className="login">
      <div className="login-racks" aria-hidden="true">{Array.from({ length: 84 }, (_, i) => <i key={i} style={{ animationDelay: `${(i * 37) % 50 / 10}s` }} className={['', '', 'g', '', 'r', '', 'g', 'y', '', 'g', ''][(i * 7) % 11]} />)}</div>
      <form onSubmit={submit}>
        <h1>RHSA Manager</h1>
        <p>Weekly Qualys file in, patched and proven servers out.</p>
        {wso && <a className="button" href="/oauth2/authorization/wso2">Sign in with WSO2</a>}
        {(wso === false || local) && <>
          <label>User<input name="username" autoComplete="username" autoFocus required /></label>
          <label>Password<input name="password" type="password" autoComplete="current-password" required /></label></>}
        {err && <div className="error-text" role="alert">{refused && <>You are signed in to WSO2 as <b>{refused}</b>. </>}{err}</div>}
        {wso && why === 'not-allowed' && <a className="button secondary" href="/oauth2/authorization/wso2?other=1">Use another WSO2 account</a>}
        {(wso === false || local) ? <button className={wso ? 'secondary' : ''} disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
          : wso && <button type="button" className="link" onClick={() => { setErr(''); setLocal(true) }}>Use the local administrator account</button>}
      </form>
    </div>
  )
}

function Shell({ me }) {
  const [route, setRoute] = useState(parseHash)
  const [dragging, setDragging] = useState(false)
  const [dropped, setDropped] = useState(null)
  const [wrong, setWrong] = useState(0)
  const depth = useRef(0)

  useEffect(() => {
    const onHash = () => { setRoute((old) => { const r = parseHash(); if (r.page !== old.page || r.args[0] !== old.args[0]) window.scrollTo(0, 0); return r }) }
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])
  useEffect(() => {
    const load = () => api.get('/api/alerts/groups').then((g) => setWrong(g.filter((x) => x.level !== 'INFO').reduce((n, x) => n + x.open, 0))).catch(() => {})
    load()
    window.addEventListener('rhsa-alerts-changed', load)
    const t = setInterval(load, 30000)
    return () => { clearInterval(t); window.removeEventListener('rhsa-alerts-changed', load) }
  }, [])

  // Drop a file anywhere: show an overlay, then hand it to the Weekly files page.
  useEffect(() => {
    const has = (e) => [...(e.dataTransfer?.types || [])].includes('Files')
    const on = {
      dragenter: (e) => { if (!has(e)) return; e.preventDefault(); depth.current++; setDragging(true) },
      dragover: (e) => { if (has(e)) e.preventDefault() },
      dragleave: (e) => { if (!has(e)) return; depth.current = Math.max(0, depth.current - 1); if (!depth.current) setDragging(false) },
      drop: (e) => {
        if (!has(e)) return
        depth.current = 0; setDragging(false)
        if (e.defaultPrevented) return
        e.preventDefault()
        if (e.dataTransfer.files.length) { setDropped([...e.dataTransfer.files]); go('files') }
      },
    }
    Object.entries(on).forEach(([k, f]) => window.addEventListener(k, f))
    return () => Object.entries(on).forEach(([k, f]) => window.removeEventListener(k, f))
  }, [])

  const { page, args, params } = route
  const tab = PARENT[page] || page
  const nav = (p) => PAGES.some(([id]) => id === p)
  const pages = me.admin ? PAGES : PAGES.filter(([id]) => id !== 'settings')

  return (
    <div className="app">
      <nav className="rail" aria-label="Main">
        <div className="brand"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 14h4v7H3z" fill="#2fbf8a" /><path d="M10 3h4v18h-4z" fill="#e5533d" /><path d="M17 9h4v12h-4z" fill="#f2c14e" /></svg><span>RHSA<br />Manager</span></div>
        {pages.map(([id, label]) => (
          <a key={id} href={`#${id}`} className={tab === id ? 'active' : ''} aria-current={tab === id ? 'page' : undefined} title={label}>
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d={ICONS[id]} /></svg><span>{label}</span>
            {id === 'alerts' && wrong > 0 && <b className="dot-count" aria-label={`${wrong} open`}>{wrong > 999 ? '999+' : wrong}</b>}
          </a>
        ))}
        <div className="rail-foot">
          {me.demo && <div className="demo" title="All servers, names and results are made up. No real server is contacted.">Demo data</div>}
          <span title={me.user}>{me.user}</span><button className="link" onClick={signOut}>Sign out</button>
        </div>
      </nav>
      <main className={page === 'live' ? 'bleed' : ''}>
        {page === 'live' && <Suspense fallback={<div className="loading full">Loading the 3D view</div>}><Fleet admin={me.admin} /></Suspense>}
        {page === 'dashboard' && <Dashboard admin={me.admin} />}
        {page === 'rematch' && <Rematch key={args.join('/')} file={args[0]} base={args[1]} group={params.group} kind={params.kind} />}
        {page === 'alerts' && <Alerts params={params} />}
        {page === 'files' && <Files kinds={me.fileKinds} incoming={dropped} onConsumed={() => setDropped(null)} />}
        {page === 'file' && <FileView key={args[0]} id={args[0]} />}
        {page === 'vulns' && <Vulns params={params} kinds={me.fileKinds} />}
        {page === 'servers' && <Servers params={params} admin={me.admin} />}
        {page === 'server' && <Server key={args[0]} id={args[0]} admin={me.admin} tab={args[1] || 'history'} />}
        {page === 'manual' && <Manual params={params} />}
        {page === 'jobs' && <Jobs />}
        {page === 'settings' && !me.admin && <div className="empty-card">Only an administrator can open the settings.</div>}
        {page === 'settings' && me.admin && <Settings tab={args[0] || 'vault'} />}
        {!nav(page) && !PARENT[page] && <div className="empty-card">This page does not exist. <a href="#dashboard">Open the dashboard</a></div>}
      </main>
      {dragging && !['files', 'settings'].includes(page) && (
        <div className="drop-overlay"><div className="drop-card"><div className="drop-title">Drop to import</div><div className="drop-sub">One weekly file, or HO, HA and VH together. Red Hat data files too</div></div></div>
      )}
    </div>
  )
}
