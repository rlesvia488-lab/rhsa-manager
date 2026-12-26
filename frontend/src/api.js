import { useCallback, useEffect, useRef, useState } from 'react'

export function csrf() {
  const m = document.cookie.match(/(?:^|; )XSRF-TOKEN=([^;]*)/)
  return m ? decodeURIComponent(m[1]) : ''
}

/** Tells the app that the session is over, so it shows the login form. */
export const signedOut = () => window.dispatchEvent(new Event('rhsa-signed-out'))

async function request(method, url, body) {
  const headers = {}
  if (method !== 'GET') headers['X-XSRF-TOKEN'] = csrf()
  if (body) headers['Content-Type'] = 'application/json'
  let res
  try {
    res = await fetch(url, { method, headers, credentials: 'same-origin', body: body ? JSON.stringify(body) : undefined })
  } catch { throw new Error('The server does not answer') }
  if (res.status === 401) { signedOut(); throw new Error('Signed out') }
  const text = await res.text()
  let data = null
  try { data = text ? JSON.parse(text) : null } catch { data = text }
  if (!res.ok) throw new Error((data && (data.message || data.error)) || `HTTP ${res.status}`)
  return data
}

export const api = {
  get: (u) => request('GET', u),
  post: (u, b) => request('POST', u, b),
  put: (u, b) => request('PUT', u, b),
  del: (u) => request('DELETE', u),
  patch: (u, b) => request('PATCH', u, b),
}

export async function signIn(username, password) {
  let res
  try {
    res = await fetch('/login', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-XSRF-TOKEN': csrf() },
      body: new URLSearchParams({ username, password }),
    })
  } catch { throw new Error('The server does not answer') }
  if (res.status === 401) throw new Error('Wrong user name or password')
  if (!res.ok) throw new Error(res.status === 403 ? 'The page was open too long. Try again.' : `Sign-in failed (HTTP ${res.status})`)
}

export async function signOut() {
  const res = await fetch('/logout', { method: 'POST', credentials: 'same-origin', headers: { 'X-XSRF-TOKEN': csrf() } }).catch(() => null)
  // Signed in with WSO2: end the session there too, it sends the browser back here
  const next = res?.status === 200 && (await res.json().catch(() => null))?.next
  if (next) window.location.assign(next)
  else signedOut()
}

export function qs(params) {
  const p = new URLSearchParams()
  Object.entries(params).forEach(([k, v]) => { if (v !== '' && v !== null && v !== undefined) p.set(k, v) })
  return p.toString()
}

/** Loads a URL and keeps it fresh. Returns [data, error, reload]. An answer that arrives late never replaces a newer one. */
export function useLoad(url, everyMs) {
  const [state, setState] = useState({ data: null, error: null })
  const turn = useRef(0)
  const load = useCallback(() => {
    if (!url) return
    const mine = ++turn.current
    return api.get(url).then((data) => { if (mine === turn.current) setState({ data, error: null }) })
      .catch((e) => { if (mine === turn.current) setState((s) => ({ data: s.data, error: e.message })) })
  }, [url])
  useEffect(() => {
    load()
    if (!everyMs) return undefined
    const t = setInterval(() => { if (!document.hidden) load() }, everyMs)
    return () => clearInterval(t)
  }, [load, everyMs])
  return [state.data, state.error, load]
}

export const fmt = (iso) => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '')
export const fmtDate = (iso) => (iso ? new Date(iso.length === 10 ? iso + 'T12:00' : iso).toLocaleDateString(undefined, { dateStyle: 'medium' }) : '')
/** Dates from the weekly file are whole days, written as midnight UTC. */
export const fmtDay = (iso) => (iso ? new Date(iso).toLocaleDateString(undefined, { dateStyle: 'medium', timeZone: 'UTC' }) : '')
export const ago = (iso) => {
  if (!iso) return 'never'
  const s = Math.max(0, (Date.now() - new Date(iso)) / 1000)
  return s < 60 ? 'just now' : s < 3600 ? `${Math.floor(s / 60)} min ago` : s < 86400 ? `${Math.floor(s / 3600)} h ago` : `${Math.floor(s / 86400)} days ago`
}
export const num = (n) => (n ?? 0).toLocaleString()
export const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : many || one + 's'}`
