import React, { useEffect, useState } from 'react'
import { api, ago } from '../../api.js'
import { Loading, Notice } from '../../components.jsx'

const LISTS = ['admins', 'adminGroups', 'allowedGroups']

/** Sign-in with WSO2 Identity Server, and who is an administrator. */
export default function SignIn() {
  const [v, setV] = useState(null)
  const [c, setC] = useState(null)
  const [steps, setSteps] = useState(null)
  const [busy, setBusy] = useState('')
  const [msg, setMsg] = useState(null)
  const [copied, setCopied] = useState(false)
  const take = (x) => { setV(x); setC({ ...x.config, ...Object.fromEntries(LISTS.map((k) => [k, x.config[k].join('\n')])) }) }
  useEffect(() => { api.get('/api/settings/login').then(take).catch((e) => setMsg({ error: true, text: e.message })) }, [])
  if (!c) return <Loading error={msg?.text} />
  const body = () => ({ ...c, ...Object.fromEntries(LISTS.map((k) => [k, c[k].split('\n')])) })
  const text = (k, label, more = {}) => (
    <label>{label}<input value={c[k] ?? ''} spellCheck="false" autoComplete="off" placeholder={more.ph} type={more.type || 'text'} onChange={(e) => setC({ ...c, [k]: e.target.value })} />{more.hint && <small>{more.hint}</small>}</label>)
  const list = (k, label, hint) => <label>{label}<textarea rows="3" className="mono" spellCheck="false" value={c[k]} onChange={(e) => setC({ ...c, [k]: e.target.value })} /><small>{hint}</small></label>
  const run = async (what, f) => { setBusy(what); setMsg(null); try { await f() } catch (e) { setMsg({ error: true, text: e.message }) } finally { setBusy('') } }
  const test = () => run('test', async () => { setSteps(null); setSteps(await api.post('/api/settings/login/test', body())) })
  const save = () => run('save', async () => { const x = await api.put('/api/settings/login', body()); take(x); setMsg(x.config.enabled ? { text: 'Saved. It applies from now on, no restart needed.' } : { error: true, text: 'Saved, but sign-in with WSO2 is still switched off. Turn on the switch at the top of this page and save again.' }) })
  const copy = () => navigator.clipboard?.writeText(v.callback).then(() => { setCopied(true); setTimeout(() => setCopied(false), 2000) }).catch(() => {})
  return (
    <div className="settings">
      <Notice msg={msg} onClose={() => setMsg(null)} />
      {v.locked.length > 0 && <div className="banner"><span>Set in the env file on the server, which wins over this page: {v.locked.join(', ')}</span></div>}
      <section className="block"><div className="block-head"><h2>WSO2 Identity Server</h2><div className="spacer" />
        <label className="switch"><input type="checkbox" checked={!!c.enabled} onChange={(e) => setC({ ...c, enabled: e.target.checked })} /><i />{c.enabled ? 'On' : 'Off'}</label></div>
        {v.config.enabled && <p className={v.lastError ? 'error-text' : 'muted'}>{v.lastError ? `Last problem: ${v.lastError}` : v.lastOk ? `Last WSO2 sign-in ${ago(v.lastOk)}: ${v.lastPerson}.` : 'Nobody has signed in with WSO2 since the last start.'}</p>}
        {v.onlyId && <div className="banner"><span>WSO2 sent only an internal ID, not the user name. In the WSO2 console open this application, <b>User Attributes</b>, and tick <b>Username</b> and <b>Groups</b>. Then sign in again.</span></div>}
        <p className="muted">In the WSO2 console, create a Traditional Web Application with OpenID Connect and enter this as its authorized redirect URL:</p>
        <div className="row wrap copy-line"><code>{v.callback}</code><button className="secondary" onClick={copy}>{copied ? 'Copied' : 'Copy'}</button></div>
        <div className="form two">
          {text('address', 'WSO2 address', { ph: 'https://wso2.example.local:9443', hint: 'As browsers open it' })}
          {text('appUrl', 'Address of this app', { ph: 'as the browser sends it', hint: 'Only needed when the redirect URL above is not right' })}
          {text('clientId', 'Client ID')}
          {text('clientSecret', 'Client secret', { type: 'password', ph: v.hasSecret ? 'Saved. Leave empty to keep it' : '' })}
        </div>
        <details><summary>More connection options</summary><div className="form two">
          {text('tenant', 'Tenant (organization)', { ph: 'main tenant' })}
          {text('scopes', 'Scopes')}
          {text('nameClaim', 'Claim with the user name', { ph: 'username, else sub' })}
          {text('groupClaim', 'Claim with the groups', { ph: 'groups and roles' })}
          <label className="full">Company CA certificate (PEM)<textarea rows="4" className="mono" value={c.caCert} onChange={(e) => setC({ ...c, caCert: e.target.value })} placeholder="Only when the WSO2 certificate is signed by an internal CA" /></label></div></details>
      </section>
      <section className="block"><div className="block-head"><h2>Administrators</h2></div>
        <p className="muted">Administrators open the settings, patch servers and choose their patch group. Everybody else can import files, check servers, do the manual checks and make reports. The local account from the server’s env file is always an administrator, so you cannot lock yourself out.</p>
        <div className="form two">
          {list('admins', 'WSO2 user names', 'One per line. Your own user name goes here.')}
          {list('adminGroups', 'WSO2 groups or roles', 'One per line. Every member is an administrator.')}
        </div>
      </section>
      <section className="block"><div className="block-head"><h2>Who may sign in</h2></div>
        <div className="form two">{list('allowedGroups', 'WSO2 groups or roles', 'One per line. Empty: every user WSO2 lets into this application. Administrators can always sign in.')}</div>
      </section>
      {steps && <ol className="steps" aria-label="Test result">{steps.map((s, i) => <li key={i} className={s.ok ? 'ok' : 'bad'}><i>{s.ok ? '✓' : '✕'}</i><div><b>{s.name}</b><span>{s.text}</span></div></li>)}</ol>}
      <div className="actions left"><button onClick={save} disabled={!!busy}>{busy === 'save' ? 'Saving…' : 'Save'}</button><button className="secondary" onClick={test} disabled={!!busy}>{busy === 'test' ? 'Asking WSO2…' : 'Test without saving'}</button></div>
    </div>
  )
}
