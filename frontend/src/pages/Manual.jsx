import React, { useEffect, useState } from 'react'
import { api, fmt, useLoad } from '../api.js'
import { go } from '../route.js'
import { Badge, Drawer, Loading, Name, Notice, Place, PlaceFilter, Sev, words } from '../components.jsx'

const HELP = {
  NO_SSH: 'There is no SSH key for this server.',
  NO_KEY_ACCESS: 'Both SSH keys were rejected. Install one of the public keys for the service user.',
  UNREACHABLE: 'No network connection on the SSH port (host down, firewall, wrong IP).',
  NO_SUDO: 'Logged in, but passwordless sudo is not allowed for the service user.',
  HOST_KEY_MISMATCH: 'The server shows a different SSH host key. That is normal after a rebuild, but it could also be another machine. Confirm the VM was rebuilt, then accept the new key.',
  VERIFY_FAILED: 'The installed packages could not be read, or dnf/yum failed while listing advisories.',
  PATCH_FAILED: 'The patch was refused as too risky, failed, or stopped something on the server. The details say which. Closing this task lets automatic patching go on.',
  ADVISORY_UNKNOWN: 'It is not known which version fixes these. Load the current Red Hat data file in Settings, or export the weekly file with the Results column.',
  UNSUPPORTED_OS: 'Not a supported RHEL release.',
}

export default function Manual({ params }) {
  const f = { view: 'active', reason: '', trigram: '', env: '', q: '', ...params }
  const [q, setQ] = useState(f.q)
  const [sel, setSel] = useState(null)
  const [msg, setMsg] = useState(null)
  const [shown, setShown] = useState(100)
  const [items, error, load] = useLoad('/api/manual?view=' + f.view, 30000)
  const set = (x) => { setShown(100); go('manual', { ...f, ...x }) }
  useEffect(() => { const t = setTimeout(() => { if (q !== f.q) set({ q }) }, 300); return () => clearTimeout(t) }, [q])
  if (!items) return <Loading error={error} />
  const text = f.q.toLowerCase()
  const here = items.filter((t) => (!f.trigram || t.trigram === f.trigram) && (!f.env || t.env === f.env) && (!text || `${t.hostname || ''} ${t.ip} ${t.assignee || ''} ${t.details || ''}`.toLowerCase().includes(text)))
  const counts = here.reduce((m, t) => ({ ...m, [t.reason]: (m[t.reason] || 0) + 1 }), {})
  const rows = here.filter((t) => !f.reason || t.reason === f.reason)
  const saved = (t) => {
    load()
    if (t.keep) { setSel(t); setMsg({ text: t.keep }); return }
    setSel(null)
    setMsg({ text: t.status === 'KEY' ? 'New host key accepted. The server is being checked.' : t.status === 'DONE' ? (t.reason === 'NO_SSH' ? 'Closed. It opens again only if a new weekly file still finds something.' : 'Closed. The server is being checked again.') : 'Saved' })
  }
  return (
    <div>
      <Notice msg={msg} onClose={() => setMsg(null)} />
      <div className="page-head"><h1>Manual checks</h1><span className="muted">Servers a person has to log in to</span><div className="spacer" /><a className="button secondary" href="/api/manual/export">Export CSV</a></div>
      <div className="filters">
        <input type="search" placeholder="Server, IP, RHSA or assignee" aria-label="Search" value={q} onChange={(e) => setQ(e.target.value)} />
        <PlaceFilter places={items} trigram={f.trigram} env={f.env} onChange={set} />
        <select value={f.view} aria-label="Which tasks" onChange={(e) => set({ view: e.target.value })}><option value="active">Open & in progress</option><option value="all">All, including closed</option></select>
      </div>
      <div className="filters">{Object.entries(counts).sort((a, b) => (b[0] === 'NO_SSH') - (a[0] === 'NO_SSH') || b[1] - a[1]).map(([k, v]) => (
        <button key={k} className={`chip ${f.reason === k ? 'on' : ''}`} aria-pressed={f.reason === k} title={HELP[k]} onClick={() => set({ reason: f.reason === k ? '' : k })}><Badge value={k} /> {v}</button>))}</div>
      <div className="table-wrap"><table>
        <thead><tr><th>Server</th><th>Place</th><th>Reason</th><th>Status</th><th>Assignee</th><th>Updated</th><th>Details</th></tr></thead>
        <tbody>
          {rows.slice(0, shown).map((t) => (
            <tr key={t.id} className="click" tabIndex={0} onClick={() => setSel(t)} onKeyDown={(e) => e.key === 'Enter' && setSel(t)}>
              <td><Name h={t} />{t.hostname && <small className="mono">{t.ip}</small>}</td><td><Place trigram={t.trigram} env={t.env} /></td><td><Badge value={t.reason} /></td><td><Badge value={t.status} /></td>
              <td>{t.assignee}</td><td className="nowrap">{fmt(t.updatedAt)}</td><td className="ellipsis">{t.reason === 'NO_SSH' ? (t.details || '').split('\n').slice(1).join(' ') : t.details}</td>
            </tr>
          ))}
          {rows.length === 0 && <tr><td colSpan="7" className="empty">{items.length ? 'Nothing matches' : 'Nothing needs a person right now'}</td></tr>}
        </tbody>
      </table></div>
      {rows.length > shown && <button className="link" onClick={() => setShown(shown + 200)}>Show more ({rows.length - shown} left)</button>}
      {sel && (sel.reason === 'NO_SSH' ? <ByHand key={sel.id} t={sel} onClose={() => setSel(null)} onSaved={saved} /> : <Task t={sel} onClose={() => setSel(null)} onSaved={saved} />)}
    </div>
  )
}

/** A server without SSH access: the person ticks what was fixed after logging in. */
function ByHand({ t, onClose, onSaved }) {
  const [d, error, reload] = useLoad(`/api/hosts/${t.hostId}`)
  const [picked, setPicked] = useState(new Set())
  const [form, setForm] = useState({ status: t.status, assignee: t.assignee || '', notes: t.notes || '' })
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  if (!d) return <Drawer title="Manual check" sub={t.hostname || t.ip} onClose={onClose}><Loading error={error} /></Drawer>
  const open = d.findings.filter((f) => !['PATCHED_VERIFIED', 'FALSE_POSITIVE', 'EXCEPTION'].includes(f.status))
  const all = open.length > 0 && open.every((f) => picked.has(f.id))
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value })
  const toggle = (id) => { const s = new Set(picked); s.has(id) ? s.delete(id) : s.add(id); setPicked(s) }
  const save = async () => {
    setErr(''); setBusy(true)
    try {
      const n = picked.size, r = await api.patch(`/api/manual/${t.id}`, { ...form, fixed: [...picked] })
      const left = open.length - n
      setPicked(new Set())
      if (n && left > 0) { reload(); setForm({ ...form, status: r.status }); onSaved({ ...r, keep: `${n} marked as fixed, ${left} still open` }) } else onSaved(r)
    } catch (e) { setErr(e.message) } finally { setBusy(false) }
  }
  const h = d.host
  return (
    <Drawer title={t.hostname || t.ip} sub={`${t.ip} · ${h.os || ''}`} onClose={onClose}>
      <div className="row wrap"><Place trigram={h.trigram} env={h.env} /><Badge value={t.status} /><button className="link" onClick={() => go(`server/${t.hostId}/history`)}>Open server</button></div>
      <p className="hint-box">{h.byHand ? h.byHand + '.' : HELP.NO_SSH} Log in, check and fix, then tick what is done.</p>
      {open.length > 0 ? <>
        {open.length > 1 && <label className="switch"><input type="checkbox" checked={all} onChange={() => setPicked(all ? new Set() : new Set(open.map((f) => f.id)))} /><i />All {open.length} are fixed</label>}
        <ul className="ticks">{open.map((f) => <li key={f.id}><label><input type="checkbox" checked={picked.has(f.id)} onChange={() => toggle(f.id)} /><span className="mono">{f.rhsaId}</span><Sev value={f.severity} /><small title={f.title}>{f.title}</small></label></li>)}</ul>
      </> : <p className="muted">Nothing is open on this server.</p>}
      <div className="form">
        <label>Status<select value={form.status} onChange={set('status')} disabled={t.status === 'AUTO_RESOLVED'}>{['OPEN', 'IN_PROGRESS', 'DONE'].map((s) => <option key={s} value={s}>{words(s)}</option>)}{t.status === 'AUTO_RESOLVED' && <option value="AUTO_RESOLVED">Solved by itself</option>}</select></label>
        <label>Assignee<input value={form.assignee} onChange={set('assignee')} /></label>
        <label className="full">What was done{picked.size > 0 && ' (needed, it is the proof in the report)'}<textarea rows="3" value={form.notes} onChange={set('notes')} placeholder="For example: yum update on 12 March, rebooted, uname -r checked" /></label>
      </div>
      <p className="muted">The app cannot check this server, so your name, the time and this note are the proof. If Qualys detects it again later, it opens again by itself.</p>
      {err && <div className="error-text" role="alert">{err}</div>}
      <div className="actions"><button onClick={save} disabled={busy}>{picked.size ? `Mark ${picked.size} as fixed` : 'Save'}</button></div>
    </Drawer>
  )
}

function Task({ t, onClose, onSaved }) {
  const [form, setForm] = useState({ status: t.status, assignee: t.assignee || '', notes: t.notes || '' })
  const [err, setErr] = useState('')
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value })
  const save = async () => {
    try { onSaved(await api.patch(`/api/manual/${t.id}`, form)) } catch (e) { setErr(e.message) }
  }
  const acceptKey = async () => {
    try { await api.post(`/api/hosts/${t.hostId}/accept-host-key`); onSaved({ status: 'KEY' }) } catch (e) { setErr(e.message) }
  }
  return (
    <Drawer title={words(t.reason)} sub={`${t.hostname || ''} ${t.ip}`} onClose={onClose}>
      <div className="detail">
        <p className="hint-box">{HELP[t.reason]}</p>
        <p className="muted">Since {fmt(t.createdAt)}, seen {t.occurrences}×, last {fmt(t.updatedAt)}. <button className="link" onClick={() => go(`server/${t.hostId}/access`)}>Open server</button></p>
        <pre className="evidence">{t.details}</pre>
        {t.reason === 'HOST_KEY_MISMATCH' && t.status !== 'DONE' && <div><button onClick={acceptKey}>VM was rebuilt: accept its new host key</button></div>}
        <div className="form">
          <label>Status
            <select value={form.status} onChange={set('status')} disabled={t.status === 'AUTO_RESOLVED'}>
              {['OPEN', 'IN_PROGRESS', 'DONE'].map((s) => <option key={s} value={s}>{words(s)}</option>)}
              {t.status === 'AUTO_RESOLVED' && <option value="AUTO_RESOLVED">Solved by itself</option>}
            </select>
          </label>
          <label>Assignee <input value={form.assignee} onChange={set('assignee')} /></label>
          <label className="full">Notes <textarea rows="4" value={form.notes} onChange={set('notes')} /></label>
        </div>
        <p className="muted">Done checks the server again over SSH, so the result is the real state.</p>
        {err && <div className="error-text">{err}</div>}
        <div className="actions"><button onClick={save}>Save</button></div>
      </div>
    </Drawer>
  )
}
