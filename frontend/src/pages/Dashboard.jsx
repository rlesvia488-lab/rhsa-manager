import React, { useState } from 'react'
import { api, fmt, num, plural, useLoad } from '../api.js'
import { go } from '../route.js'
import { AREAS, Badge, Empty, Loading, Notice, plain, words } from '../components.jsx'
import TrendChart from '../TrendChart.jsx'
import { SegmentBar } from '../Progress.jsx'
import { REMATCH, pct } from '../status.js'

const IN = ['NEW', 'BACK', 'STILL_OPEN', 'FIXED_SINCE', 'STILL_REPORTED'], GONE = ['CONFIRMED', 'GONE_NOT_FIXED', 'GONE_UNCHECKED']

export function RematchBars({ r, onPick, active }) {
  const max = Math.max(1, ...Object.values(r.counts))
  const row = (g) => {
    const [label, hint, color] = REMATCH[g]
    return (
      <button key={g} className={`match ${active === g ? 'on' : ''}`} onClick={() => onPick(g)} aria-pressed={active === g}>
        <span className="match-label">{label}<small>{hint}</small></span><b>{num(r.counts[g])}</b>
        <span className="match-bar"><i style={{ width: `${(r.counts[g] / max) * 100}%`, background: color }} /></span>
      </button>)
  }
  return (
    <div className="matches"><div><h3>In the new file</h3>{IN.map(row)}</div>
      <div><h3>No longer in it</h3>{r.previous ? GONE.map(row) : <p className="muted">This is the first file, so there is nothing to compare it with yet.</p>}</div></div>)
}

export default function Dashboard({ admin }) {
  const [msg, setMsg] = useState(null)
  const [d, error, reload] = useLoad('/api/dashboard', 15000)
  const [r] = useLoad('/api/rematch', 30000)
  const [trend] = useLoad('/api/imports/trend', 60000)
  const [groups] = useLoad('/api/alerts/groups', 30000)
  const [updates] = useLoad('/api/updates/top', 60000)
  if (!d) return <Loading error={error} />
  const s = d.summary
  const run = async () => { try { setMsg({ text: (await api.post('/api/jobs/verify-all')).message }); reload() } catch (e) { setMsg({ error: true, text: e.message }) } }
  const open = (s['Findings OPEN'] || 0) + (s['Findings PATCH_FAILED'] || 0)
  const tiles = [
    [open, 'open vulnerabilities', () => go('vulns', { status: 'OPEN' }), open ? 'bad' : 'good'],
    [s['Findings PATCHED_VERIFIED'], 'fixed and proven', () => go('vulns', { status: 'PATCHED_VERIFIED' }), 'good'],
    [s['Findings PATCHED_PENDING_REBOOT'], 'waiting for a reboot', () => go('vulns', { status: 'PATCHED_PENDING_REBOOT' }), 'wait'],
    [s['Findings NEEDS_REVIEW'], 'need a review', () => go('vulns', { status: 'NEEDS_REVIEW' }), 'review'],
    [s['Overdue (SLA)'], 'past their due date', () => go('vulns', { status: 'OPEN' })],
    [s['Servers in the manual checks'], 'servers need a manual check', () => go('manual')],
    [s['Servers with a newer kernel available'], 'servers with a newer kernel', () => go('servers')],
    [s['Servers without a running Qualys agent'], 'without a Qualys agent', () => go('servers')],
  ]
  const wrong = (groups || []).filter((g) => g.open > 0)
  return (
    <div>
      <Notice msg={msg} onClose={() => setMsg(null)} />
      <div className="page-head"><h1>Dashboard</h1><span className="muted">{num(s.Hosts)} servers{d.lastImport && ` · newest file ${d.lastImport.fileName}, ${fmt(d.lastImport.importedAt)}`}</span>
        <div className="spacer" /><button onClick={run} disabled={d.jobRunning}>{d.jobRunning ? 'A job is running' : 'Check all servers'}</button></div>
      {admin && Object.keys(d.catalog).length === 0 && <div className="banner"><span>No Red Hat data loaded. Servers are still checked with dnf/yum and the versions in the Excel file; loading it adds a third, independent check.</span><a href="#settings/redhat">Load it</a></div>}
      {admin && d.rulesMissing > 0 && <div className="banner"><span>{plural(d.rulesMissing, 'application vulnerability', 'application vulnerabilities')} need a fix version before they can be checked.</span><a href="#settings/redhat">Add rules</a></div>}
      <div className="tiles">{tiles.map(([v, label, on, tone]) => <button key={label} className={`tile ${tone || ''}`} onClick={on}><b>{num(v)}</b><span>{label}</span></button>)}</div>

      <section className="block">
        <div className="block-head"><h2>This week against last week</h2>{r?.file && <span className="muted">{r.file.fileName}{r.previous && ` against ${r.previous.fileName}`}{r.missing.length > 0 && `. ${r.missing.join(' and ')} not here yet`}</span>}
          <div className="spacer" />{r?.file && <button className="link" onClick={() => go('rematch')}>Open the list</button>}</div>
        {r?.file ? <RematchBars r={r} onPick={(g) => go('rematch', { group: g })} /> : <Empty>The comparison appears after the first weekly file. <a href="#files">Import one</a></Empty>}
      </section>

      <div className="split">
        <section className="block">
          <div className="block-head"><h2>Doesn't look right</h2><div className="spacer" /><button className="link" onClick={() => go('alerts')}>See all</button></div>
          {wrong.length === 0 ? <p className="muted">Nothing strange. Fixes, scans and files agree with each other.</p> : wrong.map((g) => (
            <button key={g.type} className={`wrong ${g.level.toLowerCase()}`} onClick={() => go('alerts', { type: g.type })}><b>{num(g.open)}</b><span>{g.title}<small>{plural(g.servers, 'server')}</small></span></button>))}
        </section>
        <section className="block grow">
          <div className="block-head"><h2>Every week, as it stands today</h2></div>
          <TrendChart points={trend || []} onOpen={(id) => go(`file/${id}`)} />
        </section>
      </div>

      {r?.places?.length > 0 && <Matrix places={r.places} />}

      <div className="split">
        <section className="block"><div className="block-head"><h2>By area</h2></div>
          <table><thead><tr><th>Area</th><th>Progress</th><th className="num">Fixed</th><th className="num">Open</th><th className="num">Other</th></tr></thead>
            <tbody>{d.areas.map((a) => (
              <tr key={a.category} className="click" onClick={() => go('vulns', { category: a.category })}><td>{AREAS[a.category] || a.category}</td>
                <td className="barcell"><SegmentBar p={{ inFile: a.fixed + a.open + a.other, fixed: a.fixed, open: a.open, needsReview: a.other, pendingReboot: 0, exception: 0 }} /></td>
                <td className="num">{num(a.fixed)}</td><td className="num">{num(a.open)}</td><td className="num" title="Waiting for a reboot, needs review or accepted exception">{num(a.other)}</td></tr>))}</tbody></table>
        </section>
        <section className="block grow"><div className="block-head"><h2>Updates dnf and yum offer</h2><span className="muted">also what no file mentions</span></div>
          <table><thead><tr><th>Package</th><th>Version</th><th>Kind</th><th className="num">Servers</th></tr></thead>
            <tbody>{(updates || []).slice(0, 9).map((u) => <tr key={u.name + u.available}><td className="mono">{u.name}</td><td className="mono">{u.available}</td><td>{words(u.kind)}</td><td className="num">{num(u.servers)}</td></tr>)}
              {!updates?.length && <tr><td colSpan="4" className="empty">No update waiting, or no server checked yet</td></tr>}</tbody></table>
        </section>
      </div>

      <section className="block"><div className="block-head"><h2>Latest jobs</h2><div className="spacer" /><button className="link" onClick={() => go('jobs')}>All jobs</button></div>
        <table><tbody>{d.recentRuns.slice(0, 5).map((x) => <tr key={x.id}><td>{words(x.type)}</td><td className="nowrap">{fmt(x.startedAt)}</td><td>{x.triggeredBy}</td><td><Badge value={x.status} /></td><td className="ellipsis">{plain(x.summary)}</td></tr>)}</tbody></table></section>
    </div>
  )
}

/** Trigram by environment. One hue, darker = more open per server. The number is always written. */
function Matrix({ places }) {
  const order = ['PRD', 'PPR', 'HML', 'REC', 'QUA', 'INT', 'TST', 'DEV']
  const envs = [...new Set(places.map((p) => p.env || '—'))].sort((a, b) => (order.indexOf(a) + 99) % 99 - (order.indexOf(b) + 99) % 99 || a.localeCompare(b))
  const rows = [...new Set(places.map((p) => p.trigram || '—'))].map((t) => ({ t, cells: envs.map((e) => places.find((p) => (p.trigram || '—') === t && (p.env || '—') === e)) }))
    .map((x) => ({ ...x, open: x.cells.reduce((n, c) => n + (c?.open || 0), 0) })).sort((a, b) => b.open - a.open)
  const max = Math.max(1, ...places.map((p) => p.open / p.servers))
  const [all, setAll] = useState(false)
  return (
    <section className="block"><div className="block-head"><h2>Open vulnerabilities by trigram and environment</h2><span className="muted">stronger red = more per server</span></div>
      <div className="table-wrap"><table className="matrix"><thead><tr><th>Trigram</th>{envs.map((e) => <th key={e}>{e}</th>)}<th className="num">Open</th></tr></thead>
        <tbody>{rows.slice(0, all ? undefined : 14).map((r) => <tr key={r.t}><th>{r.t}</th>{r.cells.map((c, i) => <td key={envs[i]}>{c ? (
          <button style={{ background: c.open ? `rgba(229,83,61,${0.14 + 0.62 * (c.open / c.servers / max)})` : 'rgba(47,191,138,.14)' }} onClick={() => go('vulns', { trigram: c.trigram, env: c.env, status: 'OPEN' })}>
            <b>{num(c.open)}</b><span>{plural(c.servers, 'server')} · {pct(c.fixed, c.fixed + c.open)}% fixed</span></button>) : null}</td>)}<td className="num">{num(r.open)}</td></tr>)}</tbody></table></div>
      {rows.length > 14 && <button className="link" onClick={() => setAll(!all)}>{all ? 'Show fewer' : `Show all ${rows.length} trigrams`}</button>}
    </section>
  )
}
