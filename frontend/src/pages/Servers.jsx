import React, { useEffect, useState } from 'react'
import { ago, api, qs, useLoad } from '../api.js'
import { go } from '../route.js'
import { Badge, Name, Notice, Pager, Place, PlaceFilter, words } from '../components.jsx'

const ACCESS = ['OK', 'UNKNOWN', 'NO_KEY_ACCESS', 'UNREACHABLE', 'NO_SUDO', 'HOST_KEY_MISMATCH', 'MANUAL_ONLY']
const AGENT = { ACTIVE: 'Running', NOT_RUNNING: 'Stopped', MISSING: 'Missing' }

export default function Servers({ params }) {
  const f = { q: '', access: '', trigram: '', env: '', group: '', ...params }
  const [page, setPage] = useState(0)
  const [q, setQ] = useState(f.q)
  const [picked, setPicked] = useState(new Set())
  const [msg, setMsg] = useState(null)
  const [data, error] = useLoad('/api/hosts?' + qs({ ...f, page, size: 50 }), 20000)
  const [places] = useLoad('/api/fleet')
  const set = (x) => { setPage(0); go('servers', { ...f, ...x }) }
  useEffect(() => { const t = setTimeout(() => { if (q !== f.q) set({ q }) }, 300); return () => clearTimeout(t) }, [q])
  const items = data?.items || [], all = items.length > 0 && items.every((h) => picked.has(h.id))
  const toggle = (id) => { const s = new Set(picked); s.has(id) ? s.delete(id) : s.add(id); setPicked(s) }
  const run = async (what, allUpdates) => {
    const n = picked.size
    if (what === 'patch' && !window.confirm(`${allUpdates ? 'Install every available update' : 'Patch the reported vulnerabilities'} on ${n} server${n === 1 ? '' : 's'} now? This ignores maintenance windows. Reboots follow each server's patch group.`)) return
    try { setMsg({ text: (await api.post(`/api/hosts/${what}`, { hostIds: [...picked], all: !!allUpdates })).message + '. Watch it on the Live fleet page.' }); setPicked(new Set()) } catch (e) { setMsg({ error: true, text: e.message }) }
  }
  return (
    <div>
      <Notice msg={msg || (error && { error: true, text: error })} onClose={() => setMsg(null)} />
      <div className="page-head"><h1>Servers</h1></div>
      <div className="filters">
        <input type="search" placeholder="IP, host name or application" aria-label="Search" value={q} onChange={(e) => setQ(e.target.value)} />
        <PlaceFilter places={places} trigram={f.trigram} env={f.env} onChange={set} />
        <select value={f.access} aria-label="Access" onChange={(e) => set({ access: e.target.value })}><option value="">Any access</option>{ACCESS.map((s) => <option key={s} value={s}>{words(s)}</option>)}</select>
      </div>
      {picked.size > 0 && <div className="action-bar"><b>{picked.size} selected</b><button className="secondary" onClick={() => run('verify')}>Check</button><button className="secondary" onClick={() => run('qualys-scan')}>Start Qualys scan</button>
        <button onClick={() => run('patch')}>Patch reported</button><button className="secondary" onClick={() => run('patch', true)}>Install all updates</button></div>}
      <div className="table-wrap"><table>
        <thead><tr><th><input type="checkbox" aria-label="Select all" checked={all} onChange={() => { const s = new Set(picked); items.forEach((h) => (all ? s.delete(h.id) : s.add(h.id))); setPicked(s) }} /></th><th>Server</th><th>Place</th><th>Application</th><th>System</th><th>Access</th><th>Updates</th><th>Qualys agent</th><th>Rebuilt</th><th>Checked</th></tr></thead>
        <tbody>{items.map((h) => (
          <tr key={h.id} className="click" onClick={() => go(`server/${h.id}/history`)}>
            <td onClick={(e) => e.stopPropagation()}><input type="checkbox" aria-label={`Select ${h.hostname || h.ip}`} checked={picked.has(h.id)} onChange={() => toggle(h.id)} /></td>
            <td><a href={`#server/${h.id}/history`}><Name h={h} /></a>{h.hostname && <small className="mono">{h.ip}</small>}</td><td><Place trigram={h.trigram} env={h.env} /></td><td className="ellipsis">{h.application}</td>
            <td className="ellipsis" title={h.osRelease || h.os}>{shortOs(h.osRelease || h.os)}</td><td><Badge value={h.accessStatus} />{h.workingKey && <small>{h.workingKey === 'KEY1' ? 'first key' : 'second key'}</small>}</td>
            <td>{h.updatesTotal == null ? '—' : <>{h.updatesTotal}{h.updatesSecurity > 0 && <small>{h.updatesSecurity} security</small>}{h.kernelUpdate && <small>newer kernel</small>}</>}</td>
            <td className={h.agentState && h.agentState !== 'ACTIVE' ? 'overdue' : ''}>{AGENT[h.agentState] || '—'}</td><td className="nowrap">{h.rebuiltAt ? ago(h.rebuiltAt) : '—'}</td><td className="nowrap">{ago(h.lastCheckAt)}</td></tr>))}
          {items.length === 0 && <tr><td colSpan="10" className="empty">{data ? 'No server matches' : 'Loading'}</td></tr>}</tbody>
      </table></div>
      <Pager page={page} size={50} total={data?.total || 0} onPage={setPage} />
    </div>
  )
}

export const shortOs = (s) => (s || '').replace(/Red Hat Enterprise Linux( Server)?( release)?/i, 'RHEL').replace(/\((?!E).*?\)/g, '').trim()
