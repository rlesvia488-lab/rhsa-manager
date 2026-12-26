import React, { useState } from 'react'
import { fmt, fmtDate, fmtDay, num, plural, useLoad } from '../api.js'
import { go } from '../route.js'
import DropZone from '../DropZone.jsx'
import { Kind, Loading } from '../components.jsx'
import { SegmentBar } from '../Progress.jsx'
import { pct } from '../status.js'

export default function Files({ kinds, incoming, onConsumed }) {
  const [weeks, error, reload] = useLoad('/api/imports/rounds', 15000)
  return (
    <div>
      <div className="page-head"><h1>Weekly files</h1><span className="muted">Each week is matched with every server and every earlier week</span></div>
      <DropZone kinds={kinds} incoming={incoming} onConsumed={onConsumed} onImported={() => { reload(); window.dispatchEvent(new Event('rhsa-alerts-changed')) }} onOpenFile={(id) => go(`file/${id}`)} />
      {!weeks ? <Loading error={error} /> : weeks.length === 0 ? <div className="empty-card">No file yet. Drop the first weekly Excel file above.</div> : (
        <div className="file-list">{weeks.map((w, i) => (w.files.length === 1 && !w.missing.length ? <FileRow key={w.id} f={w.files[0]} newest={i === 0} /> : <Week key={w.id} w={w} newest={i === 0} />))}</div>)}
    </div>
  )
}

/** A week that came as several files: one line for all of them, then each file */
function Week({ w, newest }) {
  const t = w.total
  return (
    <section className="week">
      <div className="week-head"><div><h3>Week of {fmtDate(w.importedAt)}{newest && <span className="tag">Newest</span>}</h3>
        <div>{w.files.map((f) => <Kind key={f.file.id} value={f.file.kind} />)}{w.missing.map((k) => <span key={k} className="kind-tag miss" title="This file has not arrived for this week. Its findings from the week before stay as they are.">{k} not here yet</span>)}</div></div>
        <div className="grow"><SegmentBar p={t} /><div><b>{pct(t.fixed, t.inFile)}%</b> fixed <span className="muted">· {num(t.fixed)} of {num(t.inFile)}{t.open ? `, ${num(t.open)} open` : ''}. A vulnerability in two files counts once</span></div></div>
        <div className="row"><button className="secondary" onClick={() => go(`rematch/${w.files[0].file.id}`)}>Compare</button><a className="button secondary" href={`/api/imports/rounds/${w.id}/report?format=xlsx`}>Excel report</a>
          <a className="button secondary" href={`/api/imports/rounds/${w.id}/report?format=zip`}>With proof (ZIP)</a></div></div>
      {w.files.map((f) => <FileRow key={f.file.id} f={f} inWeek />)}
    </section>
  )
}

function FileRow({ f, newest, inWeek }) {
  return (
    <article className="file-row">
      <div className="file-main"><button className="file-name" disabled={!f.tracked} onClick={() => go(`file/${f.file.id}`)}>{f.file.fileName}</button>{newest && <span className="tag">Newest</span>}
        <div className="muted">{fmt(f.file.importedAt)} by {f.file.importedBy} · {plural(f.file.hosts, 'server')} · {num(f.file.newFindings)} new{f.file.newestDetection && ` · scanned until ${fmtDay(f.file.newestDetection)}`}{f.file.byHand > 0 && ` · ${num(f.file.byHand)} for a manual check`}</div>
        {f.file.warnings && <div className="file-warn">{f.file.warnings}</div>}</div>
      {f.tracked ? <>
        <div className="file-progress"><SegmentBar p={f} /><div><b>{pct(f.fixed, f.inFile)}%</b> fixed <span className="muted">· {num(f.fixed)} of {num(f.inFile)}{f.open ? `, ${num(f.open)} open` : ''}</span></div></div>
        <div className="row">{!inWeek && <button className="secondary" onClick={() => go(`rematch/${f.file.id}`)}>Compare</button>}<a className="button secondary" href={`/api/imports/${f.file.id}/report?format=xlsx`}>Excel report</a></div>
      </> : <div className="muted">Imported before files were tracked. Import it again to follow it up.</div>}
    </article>
  )
}
