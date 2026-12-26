import React, { useEffect, useState } from 'react'
import { api } from '../../api.js'
import { Loading, Notice, words } from '../../components.jsx'

const NAMES = { ip: 'IP address', os: 'Operating system', qid: 'QID', cve: 'CVE', rhsa: 'RHSA', ifa: 'Internet facing', env: 'Environment', decom: 'Decommissioning', assetid: 'Asset ID', daysleft: 'Days left', filedate: 'Date of the extraction', firstdetected: 'First detected', lastdetected: 'Last detected', qualysfixed: 'Last fixed (Qualys)', qualysreopened: 'Last reopened (Qualys)', plan: 'Action plan (PA)', qds: 'Qualys score (QDS)', rti: 'Threat indicators (RTI)', uniqueid: 'Unique ID', vulntype: 'Type of vulnerability (HO, HA, VH)', hostname: 'Server name' }

/** Names of the columns in the weekly file. Needed only when somebody renames one. */
export default function Columns() {
  const [list, setList] = useState(null)
  const [msg, setMsg] = useState(null)
  const fail = (e) => setMsg({ error: true, text: e.message })
  const take = (l) => setList(l.map((f) => ({ ...f, text: f.own.join(', ') })))
  useEffect(() => { api.get('/api/settings/columns').then(take).catch(fail) }, [])
  if (!list) return <Loading error={msg?.text} />
  const save = () => api.put('/api/settings/columns', Object.fromEntries(list.map((f) => [f.field, f.text.split(',').map((x) => x.trim()).filter(Boolean)]).filter(([, l]) => l.length)))
    .then((l) => { take(l); setMsg({ text: 'Saved. Used from the next file on.' }) }).catch(fail)
  return (
    <div className="settings"><Notice msg={msg} onClose={() => setMsg(null)} />
      <section className="block"><h2>Columns of the weekly file</h2><p className="muted">Your current Excel file is understood as it is. If a column gets another name one day, write the new name here.</p>
        <div className="table-wrap"><table><thead><tr><th>What the app needs</th><th>Column names it knows</th><th>Your extra names</th></tr></thead>
          <tbody>{list.map((f, i) => <tr key={f.field}><td><b>{NAMES[f.field] || words(f.field)}</b></td><td className="muted long">{f.builtIn.join(', ')}</td><td><input aria-label={`Extra names for ${f.field}`} value={f.text} onChange={(e) => setList(list.map((x, k) => (k === i ? { ...x, text: e.target.value } : x)))} /></td></tr>)}</tbody></table></div>
        <div className="actions left"><button onClick={save}>Save column names</button></div></section></div>
  )
}
