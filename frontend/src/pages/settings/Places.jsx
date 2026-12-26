import React, { useEffect, useState } from 'react'
import { api } from '../../api.js'
import { Loading, Notice, Place } from '../../components.jsx'

/** Where the trigram and environment come from when the weekly file does not say. */
export default function Places() {
  const [text, setText] = useState(null)
  const [defaults, setDefaults] = useState([])
  const [preview, setPreview] = useState(null)
  const [msg, setMsg] = useState(null)
  const fail = (e) => setMsg({ error: true, text: e.message })
  useEffect(() => { api.get('/api/settings/placement').then((r) => { setText(r.rules.join('\n')); setDefaults(r.defaults) }).catch(fail) }, [])
  if (text === null) return <Loading error={msg?.text} />
  const body = { rules: text.split('\n') }
  const look = () => api.post('/api/settings/placement/preview', body).then(setPreview).catch(fail)
  const save = () => api.put('/api/settings/placement', body).then((m) => { setMsg({ text: m.message }); look() }).catch(fail)
  return (
    <div className="settings"><Notice msg={msg} onClose={() => setMsg(null)} />
      <section className="block"><h2>Trigram and environment</h2>
        <p className="muted">The TRI and ENV columns of the weekly file always win. When they are empty, the Qualys tags are read, then the host name with these rules, from top to bottom. You can also set them by hand on the page of a server.</p>
        <label className="stack">Host name rules, one regular expression per line, with the groups <code>{'(?<trigram>…)'}</code> and <code>{'(?<env>…)'}</code>
          <textarea className="mono" rows={12} spellCheck="false" value={text} onChange={(e) => setText(e.target.value)} /></label>
        <div className="actions left"><button onClick={save}>Save rules</button><button className="secondary" onClick={look}>Try on the current servers</button><button className="link" onClick={() => setText(defaults.join('\n'))}>Back to the built-in rules</button></div>
        {preview && <><h3>{preview.matched} of {preview.total} host names match</h3><table><tbody>{preview.examples.map((x, i) => <tr key={i}><td className="mono">{x.hostname}</td><td>{x.trigram || x.env ? <Place trigram={x.trigram} env={x.env} /> : <span className="muted">no rule matches</span>}</td></tr>)}</tbody></table></>}
      </section></div>
  )
}
