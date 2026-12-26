import React, { useEffect, useState } from 'react'
import { api, num, plural } from '../../api.js'
import { Loading, Notice } from '../../components.jsx'

const lines = (t) => t.split(/[\n,;]+/).map((x) => x.trim()).filter(Boolean)

/** Which servers the app checks over SSH and which ones a person has to log in to. */
export default function Access() {
  const [r, setR] = useState(null)
  const [p, setP] = useState(null)
  const [msg, setMsg] = useState(null)
  const fail = (e) => setMsg({ error: true, text: e.message })
  useEffect(() => { api.get('/api/settings/access').then((x) => setR({ named: x.named, byHand: x.byHand.join('\n'), ssh: x.ssh.join('\n') })).catch(fail) }, [])
  const body = r && { named: r.named, byHand: lines(r.byHand), ssh: lines(r.ssh) }
  useEffect(() => {
    if (!r) return undefined
    const t = setTimeout(() => api.post('/api/settings/access/preview', body).then((x) => { setP(x); setMsg(null) }).catch(fail), 350)
    return () => clearTimeout(t)
  }, [r])
  if (!r) return <Loading error={msg?.text} />
  const save = () => api.put('/api/settings/access', body).then((x) => { setP(x); setMsg({ text: `Saved. ${plural(x.byHand, 'server')} in the manual checks, ${num(x.ssh)} over SSH.` }) }).catch(fail)
  return (
    <div className="settings"><Notice msg={msg} onClose={() => setMsg(null)} />
      <section className="block"><h2>Servers without an SSH key</h2>
        <p className="muted">The app never connects to these. They go to Manual checks, where a person logs in, fixes them and ticks what was done.</p>
        <label className="switch"><input type="checkbox" checked={r.named} onChange={(e) => setR({ ...r, named: e.target.checked })} /><i />Servers with letters in their name are checked by a person</label>
        <p className="muted">A name that only repeats the address, such as <span className="mono">ip-10-1-2-3</span>, does not count as letters.</p>
        <div className="form"><label>Always by a person<textarea rows="5" spellCheck="false" className="mono" value={r.byHand} onChange={(e) => setR({ ...r, byHand: e.target.value })} placeholder="one name or IP per line, * stands for anything" /></label>
          <label>Always over SSH<textarea rows="5" spellCheck="false" className="mono" value={r.ssh} onChange={(e) => setR({ ...r, ssh: e.target.value })} placeholder="wins over everything else, for example web*" /></label></div>
        <div className="actions left"><button onClick={save}>Save and apply</button>{p && <span>{plural(p.byHand, 'server')} by a person, {num(p.ssh)} over SSH</span>}</div></section>
      {p?.examples.length > 0 && <section className="block"><h2>With this rule</h2><div className="table-wrap"><table><thead><tr><th>Server</th><th>IP</th><th>Checked</th><th>Why</th></tr></thead>
        <tbody>{p.examples.map((x) => <tr key={x.ip}><td><b>{x.name}</b></td><td className="mono">{x.ip}</td><td>{x.why ? 'By a person' : 'Over SSH'}</td><td className="muted">{x.why}</td></tr>)}</tbody></table></div></section>}</div>
  )
}
