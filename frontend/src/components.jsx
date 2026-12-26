import React, { useEffect } from 'react'
import { stateOf } from './status.js'

const WORDS = {
  PATCHED_VERIFIED: 'Fixed', PATCHED_PENDING_REBOOT: 'Needs reboot', PATCH_FAILED: 'Patch failed', NEEDS_REVIEW: 'Needs review', FALSE_POSITIVE: 'False positive',
  NO_KEY_ACCESS: 'No key works', NO_SUDO: 'No sudo', HOST_KEY_MISMATCH: 'New host key', OK: 'OK', UNKNOWN: 'Not checked', AUTO_RESOLVED: 'Solved by itself',
  QUALYS_SCAN: 'Qualys scan', MANUAL_ONLY: 'Manual check', NO_SSH: 'No SSH access', MANUAL_CHECK: 'Manual check',
}
export const words = (v) => WORDS[v] || (v ? String(v).charAt(0) + String(v).slice(1).toLowerCase().replaceAll('_', ' ') : '')

export function Badge({ value }) {
  if (!value) return null
  return <span className={`badge b-${String(value).toLowerCase()}`}><i />{words(value)}</span>
}

export function State({ value }) {
  const s = stateOf(value)
  return <span className="badge"><i style={{ background: s.color }} />{s.label}</span>
}

export function Sev({ value }) {
  const names = { 5: 'Urgent', 4: 'Critical', 3: 'Serious', 2: 'Medium', 1: 'Minimal' }
  if (!value) return null
  return <span className={`sev s${value}`}><b>{value}</b>{names[value] || ''}</span>
}

export const AREAS = { RHEL: 'Red Hat', APACHE: 'Apache httpd', TOMCAT: 'Tomcat', WSO2: 'WSO2', SPRING: 'Spring', JAVA: 'Java library', OTHER: 'Other' }
export const Area = ({ value }) => <span className="area">{AREAS[value] || value}</span>

/** The trigram and the environment a server belongs to */
export function Place({ trigram, env }) {
  return <span className="place"><b>{trigram || '—'}</b>{env && <em className={env === 'PRD' ? 'prd' : ''}>{env}</em>}</span>
}

export function Pager({ page, size, total, onPage }) {
  const pages = Math.max(1, Math.ceil(total / size))
  return (
    <div className="pager">
      <span>{total.toLocaleString()} rows · page {page + 1} of {pages}</span>
      <button className="secondary" disabled={page <= 0} onClick={() => onPage(page - 1)}>Previous</button>
      <button className="secondary" disabled={page + 1 >= pages} onClick={() => onPage(page + 1)}>Next</button>
    </div>
  )
}

/** Server name without its domain; the full name on hover */
export const Name = ({ h }) => <b title={h.hostname || undefined}>{h.hostname ? h.hostname.split('.')[0] : h.ip}</b>

/** HO, HA or VH: the kind of weekly file */
export const Kind = ({ value }) => (value ? <span className="kind-tag">{value}</span> : null)

/** Panel from the right. Escape or a click outside closes it. */
export function Drawer({ title, sub, onClose, children }) {
  useEffect(() => {
    const key = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', key)
    return () => window.removeEventListener('keydown', key)
  }, [onClose])
  return (
    <div className="drawer-bg" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <aside className="drawer" role="dialog" aria-modal="true" aria-label={typeof title === 'string' ? title : undefined}>
        <div className="drawer-head">
          <div><h2>{title}</h2>{sub && <div className="muted">{sub}</div>}</div>
          <button className="icon-btn" onClick={onClose} aria-label="Close">✕</button>
        </div>
        <div className="drawer-body">{children}</div>
      </aside>
    </div>
  )
}

/** Confirmed errors stay until closed; good news leaves by itself. */
export function Notice({ msg, onClose }) {
  useEffect(() => {
    if (!msg || msg.error) return undefined
    const t = setTimeout(onClose, 7000)
    return () => clearTimeout(t)
  }, [msg])
  if (!msg) return null
  return (
    <div className={`toast ${msg.error ? 'error' : ''}`} role={msg.error ? 'alert' : 'status'}>
      <span>{msg.text}</span>
      <button className="icon-btn" onClick={onClose} aria-label="Close">✕</button>
    </div>
  )
}

export function Tabs({ items, value, onPick }) {
  return (
    <div className="tabs" role="tablist">
      {items.map(([key, label, count]) => (
        <button key={key} role="tab" aria-selected={value === key} className={value === key ? 'active' : ''} onClick={() => onPick(key)}>
          {label}{count != null && <span className="count">{count}</span>}
        </button>
      ))}
    </div>
  )
}

export const Facts = ({ items }) => (
  <dl className="facts">{items.filter(Boolean).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v === null || v === undefined || v === '' ? '—' : v}</dd></div>)}</dl>
)

export const Empty = ({ children }) => <div className="empty-card">{children}</div>
export const Loading = ({ error }) => <div className={error ? 'empty-card' : 'loading'}>{error ? `Could not load: ${error}` : 'Loading'}</div>

/** Select boxes for trigram and environment, filled from the fleet */
export function PlaceFilter({ places, trigram, env, onChange }) {
  const t = [...new Set((places || []).map((p) => p.trigram).filter(Boolean))].sort()
  const e = [...new Set((places || []).map((p) => p.env).filter(Boolean))].sort()
  return (
    <>
      <select value={trigram || ''} aria-label="Trigram" onChange={(x) => onChange({ trigram: x.target.value })}><option value="">All trigrams</option>{t.map((x) => <option key={x}>{x}</option>)}</select>
      <select value={env || ''} aria-label="Environment" onChange={(x) => onChange({ env: x.target.value })}><option value="">All environments</option>{e.map((x) => <option key={x}>{x}</option>)}</select>
    </>
  )
}

/** "NO_KEY_ACCESS=1" becomes "1 no key access" */
export const plain = (s) => (s || '').replace(/([A-Z][A-Z_]+)=(\d+)/g, (_, k, n) => `${n} ${words(k).toLowerCase()}`).replace(/\b[A-Z]+(_[A-Z]+)+\b/g, (k) => words(k).toLowerCase())
