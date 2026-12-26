import React, { useState } from 'react'
import { fmtDate, num, qs, useLoad } from '../api.js'
import { go } from '../route.js'
import { Loading, Notice, Pager } from '../components.jsx'
import { REMATCH } from '../status.js'
import { RematchBars } from './Dashboard.jsx'
import FindingTable from './FindingTable.jsx'
import FindingDrawer from './FindingDrawer.jsx'

/** One weekly file against another: what is new, what is gone, and what the servers say about it. */
export default function Rematch({ file, base, group = 'NEW', kind = '' }) {
  const [page, setPage] = useState(0)
  const [q, setQ] = useState('')
  const [sel, setSel] = useState(null)
  const [msg, setMsg] = useState(null)
  const pair = { file, base, kind }
  const [r, error] = useLoad('/api/rematch?' + qs(pair))
  const [files] = useLoad('/api/imports/rounds')
  const [list, , reload] = useLoad(`/api/rematch/${group}?` + qs({ ...pair, q, page, size: 50 }))
  if (!r) return <Loading error={error} />
  if (!r.file) return <div className="empty-card">No weekly file yet. <a href="#files">Import one</a></div>
  const path = (f, b) => go(`rematch/${f}${b ? '/' + b : ''}`, { group, kind })
  const pick = (g) => { setPage(0); go(`rematch${file ? '/' + file : ''}${base ? '/' + base : ''}`, { group: g, kind }) }
  const pickKind = (k) => { setPage(0); go(`rematch${file ? '/' + file : ''}${base ? '/' + base : ''}`, { group, kind: k }) }
  const options = (files || []).filter((w) => w.total.tracked).map((w) => <option key={w.id} value={w.id}>{fmtDate(w.importedAt)} · {w.files.length > 1 ? w.files.map((f) => f.file.kind).join(' + ') : w.name}</option>)
  return (
    <div>
      <Notice msg={msg} onClose={() => setMsg(null)} />
      <div className="page-head"><h1>Weekly comparison</h1><div className="spacer" />
        <select aria-label="New file" value={r.file.roundId} onChange={(e) => path(e.target.value)}>{options}</select><span className="muted">against</span>
        <select aria-label="Older file" value={r.previous?.roundId || ''} onChange={(e) => path(r.file.roundId, e.target.value)}>{!r.previous && <option value="">no older file</option>}{options}</select></div>
      {(r.files.length > 1 || r.missing.length > 0) && <div className="filters">{['', ...r.files.map((f) => f.kind)].map((k) => <button key={k} className={`chip ${kind === k ? 'on' : ''}`} aria-pressed={kind === k} onClick={() => pickKind(k)}>{k || 'All files'}</button>)}
        {r.missing.length > 0 && <span className="muted">{r.missing.join(' and ')} not here yet for this week, so {r.missing.length > 1 ? 'they are' : 'it is'} left out.</span>}</div>}
      <section className="block"><RematchBars r={r} active={group} onPick={pick} /></section>
      <div className="page-head sub"><h2>{REMATCH[group][0]} <span className="muted">{num(list?.total)}</span></h2><span className="muted">{REMATCH[group][1]}</span><div className="spacer" />
        <input type="search" placeholder="Search in this list" aria-label="Search in this list" value={q} onChange={(e) => { setPage(0); setQ(e.target.value) }} /></div>
      <FindingTable items={list?.items || []} onPick={setSel} empty={list ? 'Nothing in this group' : 'Loading'} />
      <Pager page={page} size={50} total={list?.total || 0} onPage={setPage} />
      {sel && <FindingDrawer f={sel} onClose={() => setSel(null)} onSaved={(x) => { setSel(x); reload(); setMsg({ text: 'Plan saved' }) }} />}
    </div>
  )
}
