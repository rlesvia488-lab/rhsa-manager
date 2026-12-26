import React, { useEffect, useMemo, useRef, useState } from 'react'
import { api, ago, num, plural } from '../api.js'
import { go } from '../route.js'
import { Notice, Place, PlaceFilter, plain, Sev, State } from '../components.jsx'
import { STATES, stateOf } from '../status.js'
import { FleetScene, layout } from './scene.js'

const JOB = { VERIFY: 'Checking', PATCH: 'Patching', QUALYS_SCAN: 'Starting Qualys scans' }

/** The whole fleet as it is right now, and every server the app is connected to at this moment. */
/** The name without its domain; an address stays whole */
const short = (n) => (/^[\d.]+$/.test(n || '') ? n : (n || '').split('.')[0])

export default function Fleet({ admin }) {
  const [vms, setVms] = useState(null)
  const [live, setLive] = useState({ job: null, active: [], seq: 0 })
  const [lines, setLines] = useState([])
  const [error, setError] = useState(null)
  const [msg, setMsg] = useState(null)
  const [view, setView] = useState(() => localStorage.getItem('rhsa-view') || '3d')
  const [follow, setFollow] = useState(true)
  const [filter, setFilter] = useState({ q: '', trigram: '', env: '', state: '' })
  const [picked, setPicked] = useState(null)
  const [hover, setHover] = useState(null)
  const [where, setWhere] = useState('')
  const stage = useRef(null), tags = useRef(null), scene = useRef(null), side = useRef(null), top = useRef(null), foot = useRef(null)

  const load = () => api.get('/api/fleet').then((l) => { setVms(l); setError(null) }).catch((e) => setError(e.message))
  useEffect(() => { load(); const t = setInterval(() => !document.hidden && load(), 15000); return () => clearInterval(t) }, [])

  // What is happening right now, once a second
  useEffect(() => {
    let seq = 0, first = true, stop = false, soon = null, timer
    const tick = async () => {
      if (!document.hidden) try {
        const s = await api.get(`/api/live?since=${seq}`)
        if (stop) return
        if (s.seq < seq) seq = 0 // the app was restarted
        setLive(s)
        if (s.lines.length) {
          seq = s.seq
          setLines((l) => [...s.lines.slice().reverse(), ...l].slice(0, 80))
          const ended = s.lines.filter((x) => x.kind !== 'step')
          if (!first) ended.forEach((x) => scene.current?.flash(x.hostId, x.kind === 'ok'))
          if (ended.length && !first && !soon) soon = setTimeout(() => { soon = null; load() }, 2500)
        }
        first = false
      } catch { /* the next second tries again */ }
      if (!stop) timer = setTimeout(tick, 1000)
    }
    tick()
    return () => { stop = true; clearTimeout(timer); clearTimeout(soon) }
  }, [])

  const matches = useMemo(() => {
    const q = filter.q.trim().toLowerCase()
    if (!q && !filter.trigram && !filter.env && !filter.state) return null
    return (v) => (!q || v.name.toLowerCase().includes(q) || v.ip.includes(q) || (v.app || '').toLowerCase().includes(q)) && (!filter.trigram || v.trigram === filter.trigram)
      && (!filter.env || v.env === filter.env) && (!filter.state || v.state === filter.state)
  }, [filter])

  useEffect(() => {
    if (view !== '3d' || !vms?.length) return undefined
    if (!scene.current) {
      try {
        scene.current = new FleetScene(stage.current, tags.current, { onHover: (vm, x, y) => setHover((h) => (vm ? { vm, x, y } : h && null)), onPick: (vm) => setPicked(vm ? vm.id : null), onWhere: setWhere })
        scene.current.onFollowBroken = () => setFollow(false)
      } catch { setView('grid'); setMsg({ text: 'This browser has no 3D graphics, so the fleet is shown as a flat map.' }); return undefined }
    }
    const over = () => side.current && getComputedStyle(side.current).position === 'absolute' // on a phone the panels are above and below, not on top
    const inset = () => scene.current?.setInset(!over() ? { left: 0, right: 0, top: 0, bottom: 0 } : { left: 0, right: side.current && side.current.offsetWidth < stage.current.clientWidth * 0.6 ? side.current.offsetWidth + 16 : 0, top: (top.current?.offsetHeight || 0) + 12, bottom: (foot.current?.offsetHeight || 0) + 12 })
    inset()
    scene.current.setFleet(vms)
    return undefined
  }, [vms, view])
  useEffect(() => { if (view !== '3d' && scene.current) { scene.current.dispose(); scene.current = null } }, [view])
  useEffect(() => () => { scene.current?.dispose(); scene.current = null }, [])
  useEffect(() => { scene.current?.setActive(live.active) }, [live, vms === null])
  useEffect(() => { scene.current?.setMatch(matches) }, [matches, view, vms === null])
  useEffect(() => { scene.current?.setFollow(follow) }, [follow, view])
  useEffect(() => { scene.current?.select(picked) }, [picked, view])
  useEffect(() => {
    if (view !== '3d') return undefined
    const key = (e) => {
      const way = { ArrowLeft: 'left', ArrowRight: 'right', ArrowUp: 'up', ArrowDown: 'down' }[e.key]
      if (!way || !scene.current || e.ctrlKey || e.metaKey || e.altKey || e.target.closest?.('input, select, textarea, .feed')) return
      e.preventDefault(); scene.current.step(way)
    }
    window.addEventListener('keydown', key)
    return () => window.removeEventListener('keydown', key)
  }, [view])

  const choose = (v) => { setView(v); localStorage.setItem('rhsa-view', v) }
  const set = (x) => { const f = { ...filter, ...x }; setFilter(f); if ('trigram' in x) { if (x.trigram) { setFollow(false); scene.current?.focus(x.trigram) } else scene.current?.frameAll(true) } }
  const run = async (what, ids, all) => {
    if (what === 'patch' && !window.confirm(`${all ? 'Install all security fixes the repository has' : 'Patch the reported vulnerabilities'} on this server now? Only security fixes are installed, after a dry run. If it would remove or downgrade anything, nothing is installed. This ignores the maintenance window. The VM reboots only if it needs to and its patch group allows it.`)) return
    try { setMsg({ text: (await api.post(`/api/hosts/${what}`, { hostIds: ids, all: !!all })).message }) } catch (e) { setMsg({ error: true, text: e.message }) }
  }
  const checkAll = async () => { try { setMsg({ text: (await api.post('/api/jobs/verify-all')).message }) } catch (e) { setMsg({ error: true, text: e.message }) } }

  if (!vms) return <div className={error ? 'empty-card' : 'loading full'}>{error || 'Loading the fleet'}</div>
  if (!vms.length) return <div className="empty-card first">No servers yet. <a href="#files">Import the first weekly file</a>, or drop it anywhere on this page.</div>
  const counts = Object.fromEntries(STATES.map((s) => [s.key, vms.filter((v) => v.state === s.key).length]))
  const vm = picked && vms.find((v) => v.id === picked)
  const names = [...new Set(vms.map((v) => v.trigram || '—'))].sort((a, b) => a.localeCompare(b)), trigrams = names.filter((n) => n !== '—').length
  const activeIds = new Set(live.active.map((a) => a.hostId))

  return (
    <div className="fleet">
      <Notice msg={msg} onClose={() => setMsg(null)} />
      {view === '3d' ? <><div className="stage" ref={stage} role="img" aria-label="3D view of all servers by trigram and environment. The flat map shows the same with buttons." /><div className="vm-tags" ref={tags} aria-hidden="true" /></>
        : <Flat vms={vms} matches={matches} active={activeIds} picked={picked} onPick={setPicked} />}

      <header className="fleet-top" ref={top}>
        <div className="fleet-title"><h1>Live fleet</h1><span>{plural(vms.length, 'server')} in {plural(trigrams, 'trigram')}</span></div>
        <div className="legend-chips">
          {STATES.filter((s) => counts[s.key]).map((s) => (
            <button key={s.key} className={`chip ${filter.state === s.key ? 'on' : ''}`} title={s.hint} aria-pressed={filter.state === s.key} onClick={() => set({ state: filter.state === s.key ? '' : s.key })}>
              <i style={{ background: s.color }} />{s.label}<b>{num(counts[s.key])}</b></button>
          ))}
        </div>
      </header>

      <section className="fleet-side" ref={side}>
        <div className="fleet-tools">
          <input type="search" placeholder="Find a server or application" aria-label="Find a server or application" value={filter.q} onChange={(e) => set({ q: e.target.value })} />
          <PlaceFilter places={vms} trigram={filter.trigram} env={filter.env} onChange={set} />
        </div>
        {vm ? (
          <div className="panel vm-card">
            <div className="vm-head"><div><h2>{short(vm.name)}</h2><span className="mono">{vm.ip}</span></div><button className="icon-btn" aria-label="Close" onClick={() => setPicked(null)}>✕</button></div>
            <div className="vm-line"><Place trigram={vm.trigram} env={vm.env} /><State value={vm.state} />{vm.worst && <Sev value={vm.worst} />}</div>
            <div className="vm-nums"><div><b>{vm.open}</b>open</div><div><b>{vm.fixed}</b>fixed</div><div><b>{vm.updates ?? '—'}</b>updates in dnf</div><div className={vm.alerts ? 'warn' : ''}><b>{vm.alerts}</b>look wrong</div></div>
            <p className="muted">{vm.app && <>{vm.app}<br /></>}{activeIds.has(vm.id) ? 'Connected right now' : vm.byHand ? 'No SSH access: a person checks this server' : `Last checked ${ago(vm.checkedAt)}`}{vm.kernelUpdate && ' · newer kernel available'}</p>
            <div className="row"><button onClick={() => go(`server/${vm.id}/history`)}>Open server</button>{vm.byHand ? <button className="secondary" onClick={() => go('manual', { q: vm.ip })}>Manual check</button> : <><button className="secondary" onClick={() => run('verify', [vm.id])}>Check now</button>{admin && <button className="secondary" onClick={() => run('patch', [vm.id])}>Patch</button>}</>}</div>
          </div>
        ) : null}
        <div className="panel now">
          <div className="now-head"><h2>Connected now</h2><b className={live.active.length ? 'livecount on' : 'livecount'}>{live.active.length}</b></div>
          {live.active.length === 0 ? <p className="muted">No connection open. <button className="link" onClick={checkAll}>Check all servers</button></p> : (
            <ul className="conns">{live.active.slice(0, 8).map((a) => (
              <li key={a.hostId}><button onClick={() => setPicked(a.hostId)}><span className="conn-name">{short(a.hostname || a.ip)}</span><Place trigram={a.trigram} env={a.env} /><span className="conn-step">{a.step}</span></button></li>
            ))}{live.active.length > 8 && <li className="muted">and {live.active.length - 8} more</li>}</ul>
          )}
          <h3>Activity</h3>
          <ol className="feed">{lines.slice(0, 40).map((l) => <li key={l.seq} className={l.kind}><time>{new Date(l.at).toLocaleTimeString()}</time><span><button className="link" onClick={() => setPicked(l.hostId)}>{short(l.name)}</button> {plain(l.text)}</span></li>)}
            {!lines.length && <li className="muted">Nothing yet since the app started</li>}</ol>
        </div>
      </section>

      <footer className="fleet-foot" ref={foot}>
        <div className="seg" role="group" aria-label="View">{[['3d', '3D'], ['grid', 'Flat map']].map(([k, l]) => <button key={k} className={view === k ? 'on' : ''} aria-pressed={view === k} onClick={() => choose(k)}>{l}</button>)}</div>
        {view === '3d' && <><div className="stepper" role="group" aria-label="Move to a trigram">
          <button className="secondary" aria-label="Previous trigram" title="Previous trigram (left arrow key)" onClick={() => scene.current?.step('left')}>‹</button>
          <select aria-label="Go to trigram" value={where} onChange={(e) => { setFollow(false); if (e.target.value) scene.current?.focus(e.target.value, 700); else scene.current?.frameAll(true) }}><option value="">Go to trigram</option>{names.map((n) => <option key={n}>{n}</option>)}</select>
          <button className="secondary" aria-label="Next trigram" title="Next trigram (right arrow key)" onClick={() => scene.current?.step('right')}>›</button></div>
          <label className="switch"><input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} /><i />Follow connections</label>
          <button className="secondary" onClick={() => { setFollow(false); set({ trigram: '' }) }}>Show all</button></>}
        {live.job ? <JobBar j={live.job} /> : <span className="muted idle">No job running</span>}
        {view === '3d' && <p className="map-help">Drag to slide. Scroll to zoom. Shift and drag to turn. Arrow keys go to the next trigram.</p>}
      </footer>
      {hover && !document.hidden && view === '3d' && <div className="tip" style={{ left: hover.x + 16, top: hover.y + 12 }}><b>{hover.vm.name}</b><span className="mono">{hover.vm.ip}</span>
        <span>{hover.vm.trigram || '—'} {hover.vm.env} · <i style={{ background: stateOf(hover.vm.state).color }} /> {stateOf(hover.vm.state).label}</span><span>{hover.vm.open} open · {hover.vm.fixed} fixed{hover.vm.alerts ? ` · ${hover.vm.alerts} look wrong` : ''}</span></div>}
    </div>
  )
}

function JobBar({ j }) {
  const p = j.total ? Math.round((j.done / j.total) * 100) : 0
  return (
    <div className="jobbar">
      <span><b>{JOB[j.type] || j.type}</b> {num(j.done)} of {num(j.total)}{j.problems > 0 && <em> · {j.problems} with problems</em>}</span>
      <div className="bar" role="progressbar" aria-valuenow={p} aria-valuemin={0} aria-valuemax={100}><i style={{ width: p + '%' }} /></div>
    </div>
  )
}

/** The same fleet without 3D: for browsers without WebGL, keyboards and screen readers. */
function Flat({ vms, matches, active, picked, onPick }) {
  const plates = useMemo(() => layout(vms).plates.slice().sort((a, b) => a.trigram.localeCompare(b.trigram)), [vms])
  return (
    <div className="flat">{plates.map((p) => (
      <section key={p.trigram} className="plate"><h2>{p.trigram} <span>{plural(p.count, 'server')}</span></h2>
        {p.rows.map((r) => <div key={r.env} className="flat-row"><span>{r.env}</span><div>{r.list.map((v) => (
          <button key={v.id} style={{ background: stateOf(v.state).color }} className={`${matches && !matches(v) ? 'out' : ''} ${active.has(v.id) ? 'live' : ''} ${picked === v.id ? 'picked' : ''}`}
            title={`${v.name} · ${stateOf(v.state).label} · ${v.open} open`} aria-label={`${v.name}, ${stateOf(v.state).label}, ${v.open} open`} onClick={() => onPick(v.id)}>{v.open || ''}</button>))}</div></div>)}
      </section>))}</div>
  )
}
