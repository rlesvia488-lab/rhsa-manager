import React, { useEffect, useState } from 'react'
import { api, fmt } from '../../api.js'
import { Area, Drawer, Notice, Sev } from '../../components.jsx'
import DropZone from '../../DropZone.jsx'

const EMPTY = { by: 'qid', qid: '', cve: '', component: '', fixedVersions: '', note: '' }

/** Replaces internet access: Red Hat's fixed versions, and the versions that fix application findings. */
export default function RedHat() {
  const [cat, setCat] = useState(null)
  const [rules, setRules] = useState([])
  const [missing, setMissing] = useState([])
  const [edit, setEdit] = useState(null)
  const [msg, setMsg] = useState(null)
  const fail = (e) => setMsg({ error: true, text: e.message })
  const load = () => {
    api.get('/api/catalog').then(setCat).catch(fail)
    api.get('/api/rules').then(setRules).catch(fail)
    api.get('/api/rules/missing').then(setMissing).catch(fail)
  }
  useEffect(() => { load() }, [])
  const remove = async (r) => {
    if (!window.confirm(`Delete the rule for ${r.qid ? 'QID ' + r.qid : r.cve}?`)) return
    try { await api.del(`/api/rules/${r.id}`); load() } catch (e) { fail(e) }
  }
  const releases = Object.entries(cat?.advisoriesByRelease || {})
  return (
    <div>
      <Notice msg={msg} onClose={() => setMsg(null)} />
      <p className="muted">dnf and yum on each server are asked first. Red Hat data is a second, independent source that works without internet; for applications you add a fix version once and it applies to every server.</p>

      <h2>Red Hat fix versions</h2>
      <DropZone kind="catalog" onImported={load} />
      <div className="tiles">
        {releases.map(([v, n]) => <div className="tile" key={v}><b>{n.toLocaleString()}</b><span>advisories for RHEL {v}</span></div>)}
      </div>
      {cat && releases.length === 0 && <div className="empty-card">
        No Red Hat data yet. On a machine with internet download <span className="mono">rhel-9.oval.xml.bz2</span> (also 7 and 8) from
        {' '}<span className="mono">security.access.redhat.com/data/oval/v2/</span>, carry it over and drop it here. Repeat every week.</div>}
      {cat?.imports.length > 0 && <div className="table-wrap"><table>
        <thead><tr><th>File</th><th>Loaded</th><th>By</th><th>Advisories</th><th>Newest advisory</th><th>SHA-256</th></tr></thead>
        <tbody>{cat.imports.map((i) => <tr key={i.id}><td>{i.fileName}</td><td>{fmt(i.importedAt)}</td><td>{i.importedBy}</td>
          <td className="num">{i.advisories.toLocaleString()}</td><td className="mono">{i.newest}</td><td className="mono small" title={i.sha256}>{i.sha256.slice(0, 16)}…</td></tr>)}</tbody>
      </table></div>}

      <div className="page-head sub"><h2>Applications without a fix version <span className="muted">{missing.length}</span></h2></div>
      <div className="table-wrap"><table>
        <thead><tr><th>QID</th><th>Area</th><th>Severity</th><th>Servers</th><th>Title</th><th /></tr></thead>
        <tbody>
          {missing.map((m) => <tr key={m.qid}><td className="mono">{m.qid}</td><td><Area value={m.category} /></td><td><Sev value={m.severity} /></td>
            <td className="num">{m.servers}</td><td>{m.title}</td>
            <td><button onClick={() => setEdit({ ...EMPTY, qid: m.qid, from: m })}>Add rule</button></td></tr>)}
          {missing.length === 0 && <tr><td colSpan="6" className="empty">None so far. They show up here after their servers have been checked</td></tr>}
        </tbody>
      </table></div>

      <div className="page-head sub"><h2>Fix rules <span className="muted">{rules.length}</span></h2><div className="spacer" /><button className="secondary" onClick={() => setEdit({ ...EMPTY })}>New rule</button></div>
      <div className="table-wrap"><table>
        <thead><tr><th>QID or CVE</th><th>Component</th><th>Fixed from version</th><th>Note</th><th>By</th><th /></tr></thead>
        <tbody>{rules.map((r) => <tr key={r.id}><td className="mono">{r.qid ? 'QID ' + r.qid : r.cve}</td><td className="mono">{r.component}</td><td className="mono">{r.fixedVersions}</td>
          <td>{r.note}</td><td>{r.createdBy}</td><td><div className="row"><button className="link" onClick={() => setEdit({ ...EMPTY, ...r, by: r.qid ? 'qid' : 'cve' })}>Edit</button>
            <button className="link" onClick={() => remove(r)}>Delete</button></div></td></tr>)}</tbody>
      </table></div>
      {edit && <RuleModal r={edit} onClose={() => setEdit(null)} onSaved={(text) => { setEdit(null); setMsg({ text }); load() }} />}
    </div>
  )
}

function RuleModal({ r, onClose, onSaved }) {
  const [f, setF] = useState(r)
  const [err, setErr] = useState('')
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value })
  const save = async () => {
    const body = { qid: f.by === 'qid' ? f.qid : null, cve: f.by === 'cve' ? f.cve : null, component: f.component, fixedVersions: f.fixedVersions, note: f.note }
    try { onSaved((await (f.id ? api.put(`/api/rules/${f.id}`, body) : api.post('/api/rules', body))).message) } catch (e) { setErr(e.message) }
  }
  return (
    <Drawer title={f.id ? 'Edit fix rule' : 'New fix rule'} onClose={onClose}>
      {r.from && <>
        <p><b>{r.from.title}</b><br /><span className="muted">{r.from.cves}</span></p>
        <h3>What Qualys reported</h3><pre className="evidence short">{r.from.sampleResult || 'The file had no Results column'}</pre>
        <h3>What is on the server</h3><pre className="evidence short">{r.from.sampleEvidence}</pre>
      </>}
      <div className="form">
        <label>Applies to<select value={f.by} onChange={set('by')}><option value="qid">One Qualys QID</option><option value="cve">One CVE</option></select></label>
        {f.by === 'qid' ? <label>QID <input value={f.qid || ''} onChange={set('qid')} /></label>
          : <label>CVE <input value={f.cve || ''} onChange={set('cve')} placeholder="CVE-2024-38816" /></label>}
        <label>Component <input value={f.component} onChange={set('component')} placeholder="apache-httpd, tomcat, wso2am, spring-webmvc" /></label>
        <label className="full">First fixed version of each branch <input value={f.fixedVersions} onChange={set('fixedVersions')} placeholder="5.3.40, 6.0.24, 6.1.13" /></label>
        <label className="full">Note, for example the advisory it comes from <input value={f.note || ''} onChange={set('note')} /></label>
      </div>
      <p className="muted">Take the versions from the vendor's advisory. For WSO2 the update level is the fourth number: API Manager 4.0.0 at level 190 is 4.0.0.190. A server on a branch you do not list counts as open.</p>
      {err && <div className="error-text">{err}</div>}
      <div className="actions"><button onClick={save}>Save and check servers</button></div>
    </Drawer>
  )
}
