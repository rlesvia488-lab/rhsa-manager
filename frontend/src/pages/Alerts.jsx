import React, { useState } from 'react'
import { api, fmt, num, plural, qs, useLoad } from '../api.js'
import { go } from '../route.js'
import { Loading, Notice, Pager, Place, PlaceFilter, Sev } from '../components.jsx'

const LEVEL = { HIGH: 'Look at it now', WARN: 'Look at it this week', INFO: 'Usually solves itself' }

/** Everything where the server, dnf and the weekly file tell different stories. */
export default function Alerts({ params }) {
  const f = { type: '', status: 'OPEN', trigram: '', env: '', q: '', ...params }
  const [page, setPage] = useState(0)
  const [picked, setPicked] = useState(new Set())
  const [note, setNote] = useState('')
  const [msg, setMsg] = useState(null)
  const [groups, error, reloadGroups] = useLoad('/api/alerts/groups', 30000)
  const [data, , reload] = useLoad('/api/alerts?' + qs({ ...f, page, size: 50 }))
  const [places] = useLoad('/api/fleet')
  if (!groups) return <Loading error={error} />
  const set = (x) => { setPage(0); setPicked(new Set()); go('alerts', { ...f, ...x }) }
  const items = data?.items || []
  const all = items.length > 0 && items.every((a) => picked.has(a.id))
  const toggle = (id) => { const s = new Set(picked); s.has(id) ? s.delete(id) : s.add(id); setPicked(s) }
  const save = async (reopen) => {
    try {
      setMsg({ text: (await api.post('/api/alerts/acknowledge', { ids: [...picked], note: reopen ? null : note, reopen })).message })
      setPicked(new Set()); setNote(''); reload(); reloadGroups(); window.dispatchEvent(new Event('rhsa-alerts-changed'))
    } catch (e) { setMsg({ error: true, text: e.message }) }
  }
  const total = groups.reduce((n, g) => n + g.open, 0)
  return (
    <div>
      <Notice msg={msg} onClose={() => setMsg(null)} />
      <div className="page-head"><h1>Doesn't look right</h1><span className="muted">{total ? `${num(total)} results where the server, dnf and the weekly file do not agree` : 'The servers, dnf and the weekly file agree with each other'}</span></div>
      {['HIGH', 'WARN', 'INFO'].map((level) => {
        const l = groups.filter((g) => g.level === level)
        return (
          <section key={level} className="alert-level"><h3>{LEVEL[level]}</h3>
            <div className="alert-types">{l.map((g) => (
              <button key={g.type} className={`alert-type ${level.toLowerCase()} ${g.open ? '' : 'none'} ${f.type === g.type ? 'on' : ''}`} aria-pressed={f.type === g.type} onClick={() => set({ type: f.type === g.type ? '' : g.type })}>
                <b>{num(g.open)}</b><strong>{g.title}</strong><span>{g.explain}</span>{g.acknowledged > 0 && <small>{g.acknowledged} marked as checked</small>}</button>))}</div></section>)
      })}
      <div className="filters">
        <input type="search" placeholder="Server, IP, RHSA or text" aria-label="Search" defaultValue={f.q} onKeyDown={(e) => e.key === 'Enter' && set({ q: e.target.value })} onBlur={(e) => e.target.value !== f.q && set({ q: e.target.value })} />
        <PlaceFilter places={places} trigram={f.trigram} env={f.env} onChange={set} />
        <select value={f.status} aria-label="Status" onChange={(e) => set({ status: e.target.value })}><option value="OPEN">Open</option><option value="ACKNOWLEDGED">Marked as checked</option><option value="RESOLVED">Solved</option></select>
        {f.type && <button className="chip on" onClick={() => set({ type: '' })}>{groups.find((g) => g.type === f.type)?.title} ✕</button>}
      </div>
      {picked.size > 0 && <div className="action-bar"><b>{picked.size} selected</b>
        {f.status === 'OPEN' ? <><input placeholder="Why is this fine? The team will read this." aria-label="Note" value={note} onChange={(e) => setNote(e.target.value)} /><button disabled={!note.trim()} onClick={() => save(false)}>Mark as checked</button></>
          : <button className="secondary" onClick={() => save(true)}>Open again</button>}</div>}
      <div className="table-wrap"><table>
        <thead><tr><th>{f.status !== 'RESOLVED' && <input type="checkbox" aria-label="Select all" checked={all} onChange={() => setPicked(all ? new Set() : new Set(items.map((a) => a.id)))} />}</th><th>Server</th><th>Place</th><th>Advisory</th><th>Severity</th><th>What does not fit</th><th>Since</th></tr></thead>
        <tbody>{items.map((a) => (
          <tr key={a.id}>
            <td>{a.status !== 'RESOLVED' && <input type="checkbox" aria-label={`Select ${a.hostname || a.ip}`} checked={picked.has(a.id)} onChange={() => toggle(a.id)} />}</td>
            <td><a href={`#server/${a.hostId}/history`}>{a.hostname || a.ip}</a>{a.hostname && <small className="mono">{a.ip}</small>}</td><td><Place trigram={a.trigram} env={a.env} /></td>
            <td className="mono">{a.advisory || 'whole server'}</td><td><Sev value={a.severity} /></td>
            <td className="long"><b>{groups.find((g) => g.type === a.type)?.title}</b><br />{a.detail}{a.note && <small>{a.acknowledgedBy}: {a.note}</small>}</td><td className="nowrap">{fmt(a.firstAt)}</td></tr>))}
          {items.length === 0 && <tr><td colSpan="7" className="empty">{!data ? 'Loading' : f.type || f.q || f.trigram || f.env ? 'Nothing matches these filters' : f.status === 'OPEN' ? 'Nothing to look at' : 'Nothing here'}</td></tr>}</tbody>
      </table></div>
      <Pager page={page} size={50} total={data?.total || 0} onPage={setPage} />
    </div>
  )
}
