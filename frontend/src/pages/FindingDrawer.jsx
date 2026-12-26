import React, { useEffect, useState } from 'react'
import { api, fmt, fmtDate, fmtDay, plural } from '../api.js'
import { go } from '../route.js'
import { Area, Badge, Drawer, Facts, Kind, Place, Sev } from '../components.jsx'

const KIND = { CHECK: 'Checked', PATCH: 'Patched', DECISION: 'Decision' }
const REPO = { OFFERED: 'dnf offers the update', NOT_OFFERED: 'dnf does not offer a new enough version', INSTALLED: 'dnf says it is installed', CONFLICT: 'dnf still offers an update for it' }

/** Every recorded check, patch and decision, newest first. */
function Proof({ id, stamp }) {
  const [p, setP] = useState(null)
  useEffect(() => { api.get(`/api/findings/${id}/proof`).then(setP).catch(() => {}) }, [id, stamp])
  if (!p || p.records.length === 0) return null
  return (
    <>
      <h3>Proof history ({p.records.length})</h3>
      <p className={p.intact ? 'muted' : 'error-text'}>{p.intact ? 'Complete: no record was changed or removed.' : 'Warning: a record in this history was changed or removed.'}</p>
      <ol className="proof">
        {[...p.records].reverse().map((r) => (
          <li key={r.id}><details><summary><time>{fmt(r.at)}</time><b>{KIND[r.kind]}</b><Badge value={r.verdict} /></summary>
            <div className="muted">{r.server}{r.buildId && ` · build ${r.buildId}`} · {r.method}</div><pre className="evidence short">{r.content}</pre><div className="muted mono wrap">SHA-256 {r.hash}</div></details></li>
        ))}
      </ol>
    </>
  )
}

export default function FindingDrawer({ f, onClose, onSaved }) {
  const [form, setForm] = useState({ status: f.status, owner: f.owner || '', actionPlan: f.actionPlan || '', targetDate: f.targetDate || '', statusNote: '' })
  const [err, setErr] = useState('')
  const editable = ['OPEN', 'EXCEPTION', 'FALSE_POSITIVE']
  const save = async () => {
    setErr('')
    const body = { owner: form.owner, actionPlan: form.actionPlan, targetDate: form.targetDate || null, statusNote: form.statusNote }
    if (form.status !== f.status) body.status = form.status
    try { onSaved(await api.patch(`/api/findings/${f.id}`, body)) } catch (e) { setErr(e.message) }
  }
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value })
  const names = { OPEN: 'Open', EXCEPTION: 'Exception', FALSE_POSITIVE: 'False positive' }
  return (
    <Drawer title={<span className="mono">{f.rhsaId}</span>} sub={f.title} onClose={onClose}>
      <div className="row wrap"><Badge value={f.status} /><Sev value={f.severity} /><Area value={f.category} /><Kind value={f.fileKind} /><Place trigram={f.trigram} env={f.env} />
        <button className="link" onClick={() => go(`server/${f.hostId}/history`)}>{f.hostname || f.ip}</button></div>
      {f.nextStep && <p className="hint-box"><b>Next step</b> {f.nextStep}</p>}
      {f.statusNote && <p className="muted">{f.statusNote}</p>}
      <Facts items={[
        ['First detected', fmtDay(f.firstDetected) || fmtDate(f.firstSeen)], ['Last detected by Qualys', fmtDay(f.lastDetected)], ['Fixed on the server', fmt(f.lastFixedAt || f.patchedAt)],
        ['Last checked', fmt(f.lastCheckedAt)], ['Due', <span className={f.overdue ? 'overdue' : ''}>{fmtDate(f.dueDate)}</span>], ['In the newest file', f.inLatestScan ? 'Yes' : 'No'],
        ['Repository', REPO[f.repoState]], ['Came back', f.timesReturned ? plural(f.timesReturned, 'time') : 'Never'], ['QID', f.qid], f.qds != null && ['Qualys score (QDS)', f.qds],
        f.qualysFixedAt && ['Qualys closed it', fmtDay(f.qualysFixedAt)], f.qualysReopenedAt && ['Qualys reopened it', fmt(f.qualysReopenedAt)], f.ticket && ['Ticket', f.ticket]]} />
      {f.threats && <p className="muted">{f.threats}</p>}
      {f.cves && <p className="muted mono wrap">{f.cves}</p>}
      <h3>Evidence from the server</h3>
      <pre className="evidence">{f.evidence || 'Not checked yet'}</pre>
      {f.scanResult && <details><summary>What Qualys reported</summary><pre className="evidence short">{f.scanResult}</pre></details>}
      <Proof id={f.id} stamp={f.lastCheckedAt + f.status} />
      <h3>Plan of action</h3>
      <div className="form">
        <label>Status<select value={form.status} onChange={set('status')}>{[...new Set([f.status, ...editable])].map((s) => <option key={s} value={s} disabled={!editable.includes(s) && s !== f.status}>{names[s] || 'Leave as it is'}</option>)}</select></label>
        <label>Owner<input value={form.owner} onChange={set('owner')} /></label>
        <label>Target date<input type="date" value={form.targetDate} onChange={set('targetDate')} /></label>
        <label className="full">Action plan<textarea rows="3" value={form.actionPlan} onChange={set('actionPlan')} /></label>
        {form.status !== f.status && <label className="full">Reason for the change<input value={form.statusNote} onChange={set('statusNote')} /></label>}
      </div>
      {err && <div className="error-text" role="alert">{err}</div>}
      <div className="actions"><button onClick={save}>Save plan</button></div>
    </Drawer>
  )
}
