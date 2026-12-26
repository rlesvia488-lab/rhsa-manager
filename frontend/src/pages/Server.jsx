import React, { useState } from 'react'
import { ago, api, fmt, fmtDate, fmtDay, plural, useLoad } from '../api.js'
import { go } from '../route.js'
import { Badge, Empty, Facts, Loading, Notice, Place, plain, Sev, Tabs, words } from '../components.jsx'
import { COLOR } from '../status.js'
import FindingTable from './FindingTable.jsx'
import FindingDrawer from './FindingDrawer.jsx'
import { shortOs } from './Servers.jsx'

const FIXED = ['PATCHED_VERIFIED', 'FALSE_POSITIVE']
const tone = (s) => (FIXED.includes(s) ? 'fixed' : s === 'PATCHED_PENDING_REBOOT' ? 'reboot' : s === 'NEEDS_REVIEW' ? 'review' : s === 'EXCEPTION' ? 'exception' : 'open')
const EVENT = {
  REPORTED: ['Reported in the file', 'open'], BACK_IN_FILE: ['Back in the file', 'open'], GONE_FROM_FILE: ['Gone from the file', 'exception'], FIXED: ['Fixed', 'fixed'], PENDING_REBOOT: ['Installed, needs a reboot', 'reboot'],
  PATCHED: ['Patched', 'fixed'], PATCH_FAILED: ['Patch failed', 'open'], CAME_BACK: ['Came back', 'open'], DECISION: ['Decision', 'review'], REBUILT: ['VM rebuilt', 'live'], CHECKED_BY_HAND: ['Fixed by hand', 'fixed'], ACCESS_LOST: ['Access lost', 'open'], ACCESS_OK: ['Access works again', 'fixed'],
  UPDATED_ALL: ['Security fixes installed', 'fixed'],
}

export default function Server({ id, tab, admin }) {
  const [msg, setMsg] = useState(null)
  const [sel, setSel] = useState(null)
  const [d, error, reload] = useLoad(`/api/hosts/${id}`, 10000)
  const [hist, , reloadHist] = useLoad(`/api/hosts/${id}/history`, 20000)
  const [updates] = useLoad(`/api/hosts/${id}/updates`, 30000)
  const [alerts] = useLoad(`/api/hosts/${id}/alerts`, 20000)
  if (!d) return <Loading error={error} />
  const h = d.host, wrong = (alerts || []).filter((a) => a.status === 'OPEN')
  const act = async (f, text) => { try { const r = await f(); setMsg({ text: text || r?.message }); reload() } catch (e) { setMsg({ error: true, text: e.message }) } }
  const run = (what, all, test) => {
    if (what === 'patch' && !test && !window.confirm(`${all ? 'Install all security fixes the repository has' : 'Patch the reported vulnerabilities'} on ${h.hostname || h.ip} now? Only security fixes are installed, after a dry run. If it would remove or downgrade anything, nothing is installed. This ignores the maintenance window. The VM reboots only if it needs to and its patch group allows it.`)) return
    act(() => api.post(`/api/hosts/${what}`, { hostIds: [h.id], all: !!all, test: !!test }))
  }
  const pick = (fid) => setSel(d.findings.find((f) => f.id === fid) || null)
  const open = d.findings.filter((f) => ['OPEN', 'PATCH_FAILED'].includes(f.status)).length
  return (
    <div>
      <Notice msg={msg} onClose={() => setMsg(null)} />
      <a className="back" href="#servers">Servers</a>
      <div className="page-head"><h1>{h.hostname || h.ip}</h1><Place trigram={h.trigram} env={h.env} /><Badge value={h.accessStatus} /><div className="spacer" />
        {h.byHand ? <button onClick={() => go('manual', { q: h.ip })}>Open the manual check</button> : <><button className="secondary" onClick={() => run('verify')}>Check now</button>{admin && <><button className="secondary" title="Shows what patching would change. Nothing is installed." onClick={() => run('patch', false, true)}>Dry run</button><button onClick={() => run('patch')}>Patch reported</button><button className="secondary" title="Every security fix the repository has. No other updates." onClick={() => run('patch', true)}>All security fixes</button></>}</>}</div>
      {h.byHand && <p className="hint-box">{h.byHand}. The app never connects to it: a person logs in and closes the check.</p>}
      <Facts items={[['IP', <span className="mono">{h.ip}</span>], ['Application', h.application], ['System', shortOs(h.osRelease || h.os)], ['Kernel', <span className="mono">{h.kernel}</span>], ['Last checked', ago(h.lastCheckAt)],
        ['Reboot needed', h.rebootRequired == null ? 'Unknown' : h.rebootRequired ? 'Yes' : 'No'], ['Rebuilt', h.rebuiltAt ? fmt(h.rebuiltAt) : 'Not seen'], h.decom && ['Decommissioning', h.decom], h.internetFacing != null && ['Internet facing', h.internetFacing ? 'Yes' : 'No']]} />
      {/^(TEST|NOT DONE|PROBLEM)/.test(h.lastPatchResult || '') && <p className={h.lastPatchResult.startsWith('PROBLEM') ? 'hint-box error-text' : 'hint-box'}>{h.lastPatchResult}</p>}
      {h.lastError && <pre className="evidence short">{h.lastError}</pre>}
      {wrong.length > 0 && <section className="block wrongs"><div className="block-head"><h2>Doesn't look right</h2></div>{wrong.slice(0, 6).map((a) => <p key={a.id}><button className="link mono" disabled={!a.findingId} onClick={() => pick(a.findingId)}>{a.advisory || 'Whole server'}</button> {a.detail}</p>)}{wrong.length > 6 && <a href={`#alerts?q=${encodeURIComponent(h.ip)}`}>All {wrong.length}</a>}</section>}
      <Tabs value={tab} onPick={(t) => go(`server/${id}/${t}`)} items={[['history', 'History'], ['vulns', 'Vulnerabilities', open], ['updates', 'dnf updates', updates?.length], ['apps', 'Applications', d.components.length || null], ['access', 'Connection']]} />
      {tab === 'history' && (hist ? <History h={hist} builds={d.builds} onPick={pick} /> : <Loading />)}
      {tab === 'vulns' && <FindingTable items={d.findings} onPick={setSel} empty="No vulnerability was ever reported for this server" />}
      {tab === 'updates' && <Updates h={h} list={updates || []} />}
      {tab === 'apps' && <Apps h={h} list={d.components} />}
      {tab === 'access' && <Access h={h} d={d} act={act} run={run} admin={admin} />}
      {sel && <FindingDrawer f={sel} onClose={() => setSel(null)} onSaved={(x) => { setSel(x); reload(); reloadHist(); setMsg({ text: 'Plan saved' }) }} />}
    </div>
  )
}

/** Left half of a cell: state when the file arrived. Right half: state when the next one arrived (for the newest file: now). */
function History({ h, builds, onPick }) {
  const [closed, setClosed] = useState(true)
  if (!h.files.length || !h.rows.length) return <Empty>No history yet. It starts with the first weekly file that names this server.</Empty>
  const rows = closed ? h.rows : h.rows.filter((r) => tone(r.status) !== 'fixed')
  return (
    <div className="history">
      <section className="block"><div className="block-head"><h2>Week by week</h2><label className="switch"><input type="checkbox" checked={closed} onChange={(e) => setClosed(e.target.checked)} /><i />Show fixed ones</label><div className="spacer" />
        <div className="hist-key"><span><i className="cell"><u style={{ background: COLOR.open }} /><u style={{ background: COLOR.fixed }} /></i>left: when the file arrived, right: at the end of that week</span><span><i className="cell gone" />not in the file</span></div></div>
        <div className="table-wrap"><table className="weeks"><thead><tr><th>Advisory</th><th>Severity</th>{h.files.map((f) => <th key={f.id} title={f.fileName}><a href={`#file/${f.id}`}>{new Date(f.importedAt).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })}</a></th>)}<th>Now</th><th>Fixed</th></tr></thead>
          <tbody>{rows.map((r) => <tr key={r.findingId} className="click" onClick={() => onPick(r.findingId)}><td className="mono" title={r.title}>{r.advisory}</td><td><Sev value={r.severity} /></td>
            {r.cells.map((c, i) => <td key={h.files[i].id}>{c ? <i className="cell" title={`${words(c.atImport) || 'Not checked'} → ${words(c.atEnd) || 'Not checked'}${c.lastDetected ? `. Last detected ${fmtDay(c.lastDetected)}` : ''}${c.firstTime ? '. First time in a file' : ''}`}>
              <u style={{ background: COLOR[tone(c.atImport || 'OPEN')] }} /><u style={{ background: COLOR[tone(c.atEnd || c.atImport || 'OPEN')] }} /></i> : <i className="cell gone" title="Not in this file" />}</td>)}
            <td><Badge value={r.status} />{r.timesReturned > 0 && <small>came back {r.timesReturned}×</small>}</td><td className="nowrap">{fmtDate(r.fixedAt)}</td></tr>)}</tbody></table></div>
      </section>
      <div className="split"><section className="block grow"><div className="block-head"><h2>Everything that happened</h2></div><Timeline events={h.events} onPick={onPick} /></section>
        <section className="block"><div className="block-head"><h2>Builds of this VM</h2></div>
          {builds.length ? <table><thead><tr><th>First seen</th><th>Kernel</th><th className="num">Fixed</th><th className="num">Open</th></tr></thead><tbody>{builds.map((b) => <tr key={b.buildId}><td className="nowrap">{fmt(b.firstSeen)}</td><td className="mono long">{b.kernel}</td><td className="num">{b.fixedAtStart}</td><td className="num">{b.openAtStart}</td></tr>)}</tbody></table> : <p className="muted">Not logged in yet.</p>}</section></div>
    </div>
  )
}

function Timeline({ events, onPick }) {
  const [n, setN] = useState(10)
  // One line per moment and kind of event
  const groups = []
  for (const e of events) {
    const g = groups[groups.length - 1]
    if (g && g.type === e.type && Math.abs(new Date(g.at) - new Date(e.at)) < 120000) g.list.push(e)
    else groups.push({ type: e.type, at: e.at, list: [e] })
  }
  if (!groups.length) return <p className="muted">Nothing recorded yet.</p>
  return (
    <><ol className="timeline">{groups.slice(0, n).map((g, i) => {
      const [label, color] = EVENT[g.type] || [words(g.type), 'exception']
      const one = g.list.length === 1 && g.list[0]
      return <li key={i}><i style={{ background: COLOR[color] }} /><time>{fmt(g.at)}</time><div><b>{label}</b>{' '}
        {g.list.filter((e) => e.advisory).slice(0, 12).map((e, k) => <button key={k} className="link mono" title={e.detail} onClick={() => onPick(e.findingId)}>{e.advisory}</button>)}{g.list.length > 12 && ` and ${g.list.length - 12} more`}
        {one && one.detail && <p>{plain(one.detail)}</p>}</div></li>
    })}</ol>{groups.length > n && <button className="link" onClick={() => setN(n + 30)}>Show older</button>}</>)
}

function Updates({ h, list }) {
  const kinds = { KERNEL: 'Kernel', SECURITY: 'Security', OTHER: 'Other' }
  return (
    <div>
      <p className="muted">{h.updatesCheckedAt ? `Asked dnf/yum on the server ${ago(h.updatesCheckedAt)}: ${plural(list.length, 'update')}.` : 'dnf/yum was not asked yet.'} {h.updatesNote}</p>
      <div className="table-wrap"><table><thead><tr><th>Kind</th><th>Package</th><th>Installed</th><th>Available</th><th>Advisories</th><th>Repository</th></tr></thead>
        <tbody>{list.map((u) => <tr key={u.name + u.arch}><td><span className={`kind k-${u.kind.toLowerCase()}`}>{kinds[u.kind]}</span></td><td className="mono">{u.name}</td><td className="mono">{u.installed}</td><td className="mono">{u.available}</td><td className="mono long">{u.advisories}</td><td>{u.repo}</td></tr>)}
          {!list.length && <tr><td colSpan="6" className="empty">No update waiting</td></tr>}</tbody></table></div>
    </div>
  )
}

function Apps({ h, list }) {
  return (
    <div>
      <p className="muted">Apache, Tomcat, WSO2, Spring and Java libraries found on the disk. {h.appScanComplete == null ? 'The search has not run yet.' : h.appScanComplete ? 'The search was complete.' : 'The search was cut short.'}</p>
      {h.appScanNote && <pre className="evidence short">{h.appScanNote}</pre>}
      <div className="table-wrap"><table><thead><tr><th>Name</th><th>Version</th><th>Running</th><th>Where</th></tr></thead><tbody>
        {list.map((c, i) => <tr key={i}><td className="mono">{c.name}</td><td className="mono">{c.version || 'unknown'}</td><td>{c.running ? 'Yes' : ''}</td><td className="mono long">{c.path}{c.rpmOwner && ` (${c.rpmOwner})`}</td></tr>)}
        {!list.length && <tr><td colSpan="4" className="empty">None found</td></tr>}</tbody></table></div>
    </div>
  )
}

function Access({ h, d, act, run, admin }) {
  const [group, setGroup] = useState(h.groupOverride ? h.groupName : '')
  const [place, setPlace] = useState({ trigram: h.trigram || '', env: h.env || '' })
  const from = { MANUAL: 'set by hand', EXCEL: 'from the weekly file', HOSTNAME: 'from the host name' }[h.placementSource]
  return (
    <div>
      <section className="block"><Facts items={[['Working key', h.workingKey === 'KEY1' ? 'First key' : h.workingKey === 'KEY2' ? 'Second key' : null], ['Last login', fmt(h.lastAccessAt)], ['Last patch', fmt(h.lastPatchAttemptAt)], ['Patch result', h.lastPatchResult],
        ['Qualys agent', h.agentState && `${words(h.agentState)} ${h.agentVersion || ''}`], ['Agent active', fmt(h.agentLogAt)], ['Build', <span className="mono">{h.buildId}</span>]]} />
        <div className="row wrap">{h.accessStatus === 'HOST_KEY_MISMATCH' && <button onClick={() => act(() => api.post(`/api/hosts/${h.id}/accept-host-key`))}>VM was rebuilt: accept its new host key</button>}
          {!h.byHand && <button className="secondary" onClick={() => run('qualys-scan')}>Start Qualys scan</button>}</div>
        {admin && <div className="form"><label>How this server is checked<select value={h.sshMode || ''} onChange={(e) => act(() => api.patch(`/api/hosts/${h.id}`, { sshMode: e.target.value }), 'Saved')}><option value="">By the rule in Settings</option><option value="SSH">Always over SSH</option><option value="MANUAL">Always by a person</option></select></label></div>}</section>
      <section className="block"><div className="block-head"><h2>Where this server belongs</h2><span className="muted">{from}</span></div>
        <div className="form"><label>Trigram<input value={place.trigram} onChange={(e) => setPlace({ ...place, trigram: e.target.value })} /></label><label>Environment<input value={place.env} onChange={(e) => setPlace({ ...place, env: e.target.value })} /></label>
          <div className="form-btn"><button className="secondary" onClick={() => act(() => api.patch(`/api/hosts/${h.id}`, place), 'Place saved')}>Save place</button></div>
          {admin && <><label>Patch group <input value={group} onChange={(e) => setGroup(e.target.value)} placeholder={`by rule: ${h.groupName || 'none'}`} /></label><div className="form-btn"><button className="secondary" onClick={() => act(() => api.patch(`/api/hosts/${h.id}`, { groupName: group }), 'Patch group saved')}>Save group</button></div></>}</div>
        <p className="muted">Empty both fields to go back to the weekly file and the rules in Settings.</p></section>
      <section className="block"><div className="block-head"><h2>SSH attempts</h2></div><table><thead><tr><th>When</th><th>Key</th><th>Result</th><th>Message</th></tr></thead><tbody>{d.attempts.slice(0, 20).map((a, i) => <tr key={i}><td className="nowrap">{fmt(a.at)}</td><td>{a.keyName}</td><td>{words(a.outcome)}</td><td className="long">{a.message}</td></tr>)}
        {!d.attempts.length && <tr><td colSpan="4" className="empty">None yet</td></tr>}</tbody></table></section>
      {d.manual.length > 0 && <section className="block"><div className="block-head"><h2>Manual tasks</h2></div><table><tbody>{d.manual.map((m) => <tr key={m.id}><td>{words(m.reason)}</td><td><Badge value={m.status} /></td><td>{fmt(m.createdAt)}</td><td>{m.assignee}</td></tr>)}</tbody></table></section>}
    </div>
  )
}
