import React, { useState } from 'react'
import { fmt, fmtDay, num, plural, qs, useLoad } from '../api.js'
import { go } from '../route.js'
import { Kind, Loading, Notice, Pager } from '../components.jsx'
import { SegmentBar } from '../Progress.jsx'
import { GROUPS, pct } from '../status.js'
import FindingTable from './FindingTable.jsx'
import FindingDrawer from './FindingDrawer.jsx'

/** One weekly file: what happened to everything it listed. */
export default function FileView({ id }) {
  const [group, setGroup] = useState('')
  const [q, setQ] = useState('')
  const [severity, setSeverity] = useState('')
  const [page, setPage] = useState(0)
  const [sel, setSel] = useState(null)
  const [msg, setMsg] = useState(null)
  const [d, error, reload] = useLoad(`/api/imports/${id}`, 30000)
  const [rows, , reloadRows] = useLoad(`/api/imports/${id}/findings?` + qs({ group, q, severity, page, size: 50 }))
  if (!d) return <Loading error={error} />
  const p = d.progress, f = p.file
  const pick = (g) => { setPage(0); setGroup(g) }
  return (
    <div>
      <Notice msg={msg} onClose={() => setMsg(null)} />
      <a className="back" href="#files">Weekly files</a>
      <div className="page-head"><Kind value={f.kind} /><h1>{f.fileName}</h1><div className="spacer" />
        <button className="secondary" onClick={() => go(`rematch/${f.id}`)}>Compare with the week before</button>
        <a className="button secondary" href={`/api/imports/${f.id}/report?format=html`}>Printable page</a><a className="button secondary" href={`/api/imports/${f.id}/report?format=xlsx`}>Excel</a>
        <a className="button" href={`/api/imports/${f.id}/report?format=zip`}>Report with proof (ZIP)</a></div>
      <p className="muted">Imported {fmt(f.importedAt)} by {f.importedBy} · {plural(f.hosts, 'server')} · {num(f.totalRows)} rows read{f.skippedRows ? `, ${num(f.skippedRows)} that need no work left out` : ''}{f.newestDetection && ` · scanned until ${fmtDay(f.newestDetection)}`}</p>
      {f.warnings && <div className="banner warn"><span>{f.warnings}</span></div>}
      {!p.tracked ? <div className="empty-card">This file was imported before files were tracked. Import it again to follow it up.</div> : <>
        <section className="block">
          <div className="file-sum"><div className="big"><b>{pct(p.fixed, p.inFile)}%</b><span>of {num(p.inFile)} vulnerabilities in this file are fixed today</span></div>
            <div className="mini"><b>{num(f.newFindings)}</b>new in this file</div><div className="mini"><b>{num(d.goneSincePrevious)}</b>{f.kind ? `gone since the ${f.kind} file before` : 'gone since the file before'}</div>
            <div className="mini"><b>{num(d.reportedButFixed)}</b>already fixed when it arrived</div>{f.alerts > 0 && <button className="mini warn" onClick={() => go('alerts')}><b>{num(f.alerts)}</b>do not look right</button>}</div>
          <SegmentBar p={p} tall onPick={pick} active={group} />
        </section>
        <div className="page-head sub"><h2>{group ? GROUPS.find((g) => g.key === group).label : 'Everything in this file'} <span className="muted">{num(rows?.total)}</span></h2><div className="spacer" />
          <input type="search" placeholder="Server, IP or RHSA" aria-label="Search" value={q} onChange={(e) => { setPage(0); setQ(e.target.value) }} />
          <select value={severity} aria-label="Severity" onChange={(e) => { setPage(0); setSeverity(e.target.value) }}><option value="">All severities</option>{['5', '4', '3', '2', '1'].map((s) => <option key={s} value={s}>Severity {s}</option>)}</select></div>
        <FindingTable items={rows?.items || []} onPick={setSel} empty={rows ? 'Nothing matches' : 'Loading'} />
        <Pager page={page} size={50} total={rows?.total || 0} onPage={setPage} />
      </>}
      {sel && <FindingDrawer f={sel} onClose={() => setSel(null)} onSaved={(x) => { setSel(x); reload(); reloadRows(); setMsg({ text: 'Plan saved' }) }} />}
    </div>
  )
}
