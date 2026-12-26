import React, { useEffect, useState } from 'react'
import { api, fmt } from '../api.js'
import { Badge, Notice, plain, words } from '../components.jsx'

export default function Jobs() {
  const [runs, setRuns] = useState([])
  const [files, setFiles] = useState([])
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState(null)
  const load = () => {
    api.get('/api/runs').then(setRuns).catch(() => {})
    api.get('/api/reports').then(setFiles).catch(() => {})
  }
  useEffect(() => { load(); const t = setInterval(load, 10000); return () => clearInterval(t) }, [])

  const report = async () => {
    setBusy(true)
    try { const r = await api.post('/api/jobs/report'); setMsg({ text: r.summary?.split('\n')[0] || 'Report is ready', error: r.status === 'FAILED' }); load() }
    catch (e) { setMsg({ error: true, text: e.message }) } finally { setBusy(false) }
  }

  return (
    <div>
      <Notice msg={msg} onClose={() => setMsg(null)} />
      <div className="page-head">
        <h1>Jobs & reports</h1>
        <div className="spacer" />
        <button disabled={busy} onClick={report}>{busy ? 'Making the report…' : 'Make a report now'}</button>
      </div>
      <div className="split">
        <section className="block grow">
          <div className="block-head"><h2>Job runs</h2></div>
          <div className="table-wrap"><table>
            <thead><tr><th>Type</th><th>Started</th><th>Finished</th><th>By</th><th>Status</th><th>Summary</th></tr></thead>
            <tbody>{runs.map((r) => (
              <tr key={r.id}><td>{words(r.type)}</td><td>{fmt(r.startedAt)}</td><td>{fmt(r.finishedAt)}</td><td>{r.triggeredBy}</td>
                <td><Badge value={r.status} /></td><td className="long pre">{plain(r.summary)}</td></tr>
            ))}</tbody>
          </table></div>
        </section>
        <section className="block">
          <div className="block-head"><h2>Report files</h2></div>
          {files.length === 0 ? <p className="muted">No report yet. One is made after every patch run, or press “Make a report now”.</p> : <div className="table-wrap"><table>
            <thead><tr><th>File</th><th>Size</th><th>Created</th></tr></thead>
            <tbody>{files.map((f) => (
              <tr key={f.name}><td><a href={`/api/reports/${encodeURIComponent(f.name)}`}>{f.name}</a></td>
                <td className="num">{Math.ceil(f.size / 1024)} KB</td><td>{fmt(f.modified)}</td></tr>
            ))}</tbody>
          </table></div>}
        </section>
      </div>
    </div>
  )
}
