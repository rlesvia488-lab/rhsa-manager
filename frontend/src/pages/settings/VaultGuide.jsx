import React, { useState } from 'react'
import { Drawer } from '../../components.jsx'

const clean = (p) => (p || '').trim().replace(/^\/+|\/+$/g, '')

/** The path a policy needs: version 2 of the KV engine puts data/ after the engine name. */
export const policyPath = (path, version) => {
  const [mount, ...rest] = clean(path).split('/')
  const r = rest.join('/').replace(/^data\//, '')
  return version === '1' ? `${mount}/${rest.join('/')}` : `${mount}/data/${r}`
}

/** One entry per secret path: which variables it holds. Names typed on the page win over the suggested ones. */
export function plan(c) {
  const p1 = clean(c.key1Path) || 'secret/rhsa/ssh-key-1', p2 = clean(c.key2Path) || 'secret/rhsa/ssh-key-2', db = clean(c.dbPath) || 'secret/rhsa/db'
  const key = 'The whole private key, with its BEGIN and END lines'
  const rows = [
    [p1, c.key1Field || 'private_key', key, 'First key: Field with the private key'],
    [p1, c.key1PassField || 'passphrase', 'Passphrase of this key', 'First key: Field with its passphrase', 'only if it has one'],
    [p1, c.sshUserField || 'username', 'SSH user on the servers', 'Field with the SSH user name', 'or use RHSA_SSH_USER'],
    [p2, c.key2Field || 'private_key', key, 'Second key: Field with the private key'],
    [p2, c.key2PassField || 'passphrase', 'Passphrase of this key', 'Second key: Field with its passphrase', 'only if it has one'],
    [db, c.dbUserField || 'username', 'PostgreSQL user', 'Database login: Field with the user name'],
    [db, c.dbPasswordField || 'password', 'PostgreSQL password', 'Database login: Field with the password'],
  ]
  const out = new Map()
  for (const [path, name, value, where, optional] of rows) out.set(path, [...(out.get(path) || []), { name, value, where, optional }])
  return [...out]
}

function Copy({ text }) {
  const [done, setDone] = useState(false)
  const copy = () => navigator.clipboard?.writeText(text).then(() => { setDone(true); setTimeout(() => setDone(false), 2000) }).catch(() => {})
  return <div className="guide-code"><pre className="evidence">{text}</pre><button className="secondary small" onClick={copy}>{done ? 'Copied' : 'Copy'}</button></div>
}

const LOGIN = [
  ['Address (URL)', 'RHSA_VAULT_ADDR', 'https://vault.example.local'],
  ['Namespace', 'RHSA_VAULT_NAMESPACE', 'my-namespace, or empty'],
  ['Role ID', 'RHSA_VAULT_ROLE_ID', 'Vault gives it, step 2'],
  ['Secret ID', 'RHSA_VAULT_SECRET_ID', 'Vault gives it, step 2'],
  ['Token', 'RHSA_VAULT_TOKEN', 'Instead of role ID and secret ID'],
  ['Bearer token for a gateway', 'RHSA_VAULT_GATEWAY_TOKEN', 'Only if a gateway asks for it'],
]

export default function VaultGuide({ c, onClose }) {
  const secrets = plan(c)
  const policy = secrets.map(([path]) => `path "${policyPath(path, c.kvVersion)}" {\n  capabilities = ["read"]\n}`).join('\n')
  const mount = clean(c.approleMount) || 'approle'
  const role = `vault auth enable ${mount === 'approle' ? '' : `-path=${mount} `}approle    # once, if it is not on yet
vault write auth/${mount}/role/rhsa-manager \\
  token_policies=rhsa-manager token_ttl=1h token_num_uses=0 \\
  secret_id_num_uses=0 secret_id_ttl=2160h
vault read auth/${mount}/role/rhsa-manager/role-id
vault write -f auth/${mount}/role/rhsa-manager/secret-id`
  return (
    <Drawer title="How to set up Vault" sub="What to create in Vault, and where it goes on this page" onClose={onClose}>
      <div className="guide">
        <h3>1. Create the secrets</h3>
        <p>In the key/value (KV) engine. Paths and names you already entered on this page are used here. You may choose others, but both sides must match exactly, capitals included.</p>
        {secrets.map(([path, vars]) => (
          <table key={path}>
            <caption><code>{path}</code></caption>
            <thead><tr><th>Variable</th><th>Value</th><th>Field on this page</th></tr></thead>
            <tbody>{vars.map((v) => <tr key={v.where}><td><code>{v.name}</code>{v.optional && <small>{v.optional}</small>}</td><td>{v.value}</td><td>{v.where}</td></tr>)}</tbody>
          </table>))}
        <ul>
          <li>Leave out a variable you do not need, and leave its field on this page empty. An empty variable gives an error.</li>
          <li>Do not write <code>data/</code> in a path on this page. The app adds it for KV version 2.</li>
          <li>The server, port, name and encryption of the database are entered on this page. They are not read from Vault.</li>
        </ul>

        <h3>2. Let the app read them</h3>
        <p>Policy <code>rhsa-manager</code>{c.kvVersion === 'AUTO' && <>, for KV version 2. With version 1, leave out <code>data/</code></>}:</p>
        <Copy text={policy} />
        <p>AppRole with that policy. The app signs in many times, so the secret ID must not be limited to a number of uses. Here it lasts 90 days; after that, enter a new one.</p>
        <Copy text={role} />
        <p className="muted">With a namespace, do all of this inside that namespace.</p>

        <h3>3. Enter the login</h3>
        <p>On this page, or as a variable in <code>/etc/rhsa-manager/rhsa-manager.env</code>. The variable wins over the page and needs a restart.</p>
        <table><thead><tr><th>Field on this page</th><th>Variable</th><th>Value</th></tr></thead>
          <tbody>{LOGIN.map(([a, b, d]) => <tr key={b}><td>{a}</td><td><code>{b}</code></td><td>{d}</td></tr>)}</tbody></table>
        <p>The three switches, the secret paths and the field names are set on this page only.</p>

        <h3>4. Switch it on</h3>
        <ol>
          <li>Turn on the switches for the connection, the SSH keys and the database.</li>
          <li>Press <b>Test without saving</b>. It signs in, reads each secret and opens the database.</li>
          <li>Press <b>Save</b>. SSH keys are used at once. The database login needs a restart of the app.</li>
        </ol>

        <h3>Not read from Vault</h3>
        <p>These stay in the env file: <code>RHSA_ADMIN_PASSWORD</code>, <code>RHSA_SMTP_PASSWORD</code>, and <code>RHSA_WSO_CLIENT_SECRET</code>, which can also be entered under Settings, Sign-in.</p>
      </div>
    </Drawer>
  )
}
