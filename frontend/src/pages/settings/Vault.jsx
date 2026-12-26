import React, { useCallback, useEffect, useState } from 'react'
import { api, ago } from '../../api.js'
import { Loading, Notice } from '../../components.jsx'
import VaultGuide from './VaultGuide.jsx'

/** Vault login with address, namespace, role ID and secret ID; then where the SSH keys and the database login are. */
export default function Vault() {
  const [v, setV] = useState(null)
  const [c, setC] = useState(null)
  const [steps, setSteps] = useState(null)
  const [busy, setBusy] = useState('')
  const [msg, setMsg] = useState(null)
  const [guide, setGuide] = useState(false)
  const take = (x) => { setV(x); setC(x.config) }
  useEffect(() => { api.get('/api/settings/vault').then(take).catch((e) => setMsg({ error: true, text: e.message })) }, [])
  const closeGuide = useCallback(() => setGuide(false), [])
  if (!c) return <Loading error={msg?.text} />
  const text = (k, label, more = {}) => (
    <label className={more.full ? 'full' : ''}>{label}<input value={c[k] ?? ''} spellCheck="false" autoComplete="off" placeholder={more.ph} type={more.type || 'text'} onChange={(e) => setC({ ...c, [k]: more.type === 'number' ? Number(e.target.value) : e.target.value })} />{more.hint && <small>{more.hint}</small>}</label>)
  const secret = (k, label, has, hint) => text(k, label, { type: 'password', ph: has ? 'Saved. Leave empty to keep it' : '', hint })
  const pick = (k, label, opts) => <label>{label}<select value={c[k]} onChange={(e) => setC({ ...c, [k]: e.target.value })}>{opts.map(([a, b]) => <option key={a} value={a}>{b}</option>)}</select></label>
  const toggle = (k, label) => <label className="switch"><input type="checkbox" checked={!!c[k]} onChange={(e) => setC({ ...c, [k]: e.target.checked })} /><i />{label}</label>
  const test = async () => { setBusy('test'); setSteps(null); try { setSteps(await api.post('/api/settings/vault/test', c)) } catch (e) { setMsg({ error: true, text: e.message }) } finally { setBusy('') } }
  const save = async () => { setBusy('save'); try { const x = await api.put('/api/settings/vault', c); take(x); setMsg({ text: x.restartNeeded ? 'Saved. Restart the app to use the database from Vault.' : 'Saved' }) } catch (e) { setMsg({ error: true, text: e.message }) } finally { setBusy('') } }
  return (
    <div className="settings">
      <Notice msg={msg} onClose={() => setMsg(null)} />
      {guide && <VaultGuide c={c} onClose={closeGuide} />}
      <section className="block"><div className="block-head"><h2>Vault connection</h2><div className="spacer" /><button className="secondary small" onClick={() => setGuide(true)}>How to set up Vault</button>{toggle('enabled', c.enabled ? 'On' : 'Off')}</div>
        {v.config.enabled && <p className={v.lastError ? 'error-text' : 'muted'}>{v.lastError || (v.lastOk ? `Vault answered ${ago(v.lastOk)}.` : 'Not used yet.')}</p>}
        <div className="form two">
          {text('address', 'Address (URL)', { ph: 'https://vault.example.local', hint: 'The full login address works too' })}
          {text('namespace', 'Namespace', { ph: 'my-namespace' })}
          {c.auth === 'APPROLE' ? <>{text('roleId', 'Role ID')}{secret('secretId', 'Secret ID', v.hasSecretId)}</> : secret('token', 'Token', v.hasToken)}
        </div>
        <details><summary>More connection options</summary><div className="form two">
          {pick('auth', 'Sign-in method', [['APPROLE', 'Role ID and secret ID (AppRole)'], ['TOKEN', 'Token']])}
          {c.auth === 'APPROLE' && text('approleMount', 'AppRole path', { hint: 'Used as /v1/auth/…/login' })}
          {secret('gatewayToken', 'Bearer token for a gateway', v.hasGatewayToken, 'Only if a gateway in front of Vault asks for an Authorization header. Vault itself does not need it.')}
          {pick('kvVersion', 'KV version', [['AUTO', 'Find out by itself'], ['1', 'Version 1'], ['2', 'Version 2']])}
          <label className="full">Company CA certificate (PEM)<textarea rows="4" className="mono" value={c.caCert} onChange={(e) => setC({ ...c, caCert: e.target.value })} placeholder="Only when the Vault certificate is signed by an internal CA" /></label></div></details>
      </section>
      <section className="block"><div className="block-head"><h2>SSH keys</h2><div className="spacer" />{toggle('ssh', c.ssh ? 'Read from Vault' : 'Read from files on this server')}</div>
        {c.ssh && <><p className="muted">The second key is tried when the first one does not work. Keys stay in memory and are never written to disk.</p>
          <div className="form">{text('key1Path', 'First key: secret path', { ph: 'secret/rhsa/ssh-key-1' })}{text('key1Field', 'Field with the private key')}{text('key1PassField', 'Field with its passphrase', { ph: 'none' })}
            {text('key2Path', 'Second key: secret path', { ph: 'secret/rhsa/ssh-key-2' })}{text('key2Field', 'Field with the private key')}{text('key2PassField', 'Field with its passphrase', { ph: 'none' })}
            {text('sshUserField', 'Field with the SSH user name', { ph: 'use the configured user', hint: 'Read from the first key’s secret' })}</div></>}
      </section>
      <section className="block"><div className="block-head"><h2>Database login</h2><div className="spacer" />{toggle('db', c.db ? 'Read from Vault' : 'Not from Vault')}</div>
        {c.db ? <><div className="form">{text('dbPath', 'Secret path', { ph: 'secret/rhsa/db' })}{text('dbUserField', 'Field with the user name')}{text('dbPasswordField', 'Field with the password')}
          {text('dbHost', 'PostgreSQL server', { ph: 'db.example.local' })}{text('dbPort', 'Port', { type: 'number' })}{text('dbName', 'Database')}
          {pick('dbSslMode', 'Encryption', [['disable', 'Off'], ['prefer', 'If the server offers it'], ['require', 'Required'], ['verify-ca', 'Required, check the CA'], ['verify-full', 'Required, check CA and name']])}</div>
          <p className="muted">Used from the next start of the app. {v.builtInDatabase && 'The data in the built-in database is not copied over; see HANDOVER.md.'}</p></>
          : <p className="muted">{v.builtInDatabase ? 'The app uses its built-in database file.' : 'The app uses the database login from its configuration.'}</p>}
      </section>
      {v.restartNeeded && <div className="banner"><span>Restart the app to use the database from Vault.</span></div>}
      {steps && <ol className="steps" aria-label="Test result">{steps.map((s, i) => <li key={i} className={s.ok ? 'ok' : 'bad'}><i>{s.ok ? '✓' : '✕'}</i><div><b>{s.name}</b><span>{s.text}</span></div></li>)}</ol>}
      <div className="actions left"><button onClick={save} disabled={!!busy}>{busy === 'save' ? 'Saving…' : 'Save'}</button><button className="secondary" onClick={test} disabled={!!busy}>{busy === 'test' ? 'Asking Vault…' : 'Test without saving'}</button></div>
    </div>
  )
}
