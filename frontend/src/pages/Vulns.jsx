import React, { useEffect, useState } from 'react'
import { qs, useLoad } from '../api.js'
import { go } from '../route.js'
import { AREAS, Notice, Pager, PlaceFilter, words } from '../components.jsx'
import FindingTable from './FindingTable.jsx'
import FindingDrawer from './FindingDrawer.jsx'

const STATUSES = ['OPEN', 'PATCH_FAILED', 'NEEDS_REVIEW', 'PATCHED_PENDING_REBOOT', 'PATCHED_VERIFIED', 'EXCEPTION', 'FALSE_POSITIVE']

export default function Vulns({ params, kinds }) {
  const [page, setPage] = useState(0)
  const [sel, setSel] = useState(null)
  const [msg, setMsg] = useState(null)
  const [q, setQ] = useState(params.q || '')
  const f = { status: '', severity: '', category: '', kind: '', trigram: '', env: '', q: '', ...params }
  const [data, error, reload] = useLoad('/api/findings?' + qs({ ...f, page, size: 50 }))
  const [places] = useLoad('/api/fleet')
  const set = (x) => { setPage(0); go('vulns', { ...f, ...x }) }
  useEffect(() => { const t = setTimeout(() => { if (q !== f.q) set({ q }) }, 300); return () => clearTimeout(t) }, [q])
  return (
    <div>
      <Notice msg={msg || (error && { error: true, text: error })} onClose={() => setMsg(null)} />
      <div className="page-head"><h1>Vulnerabilities</h1></div>
      <div className="filters">
        <input type="search" placeholder="Server, IP, RHSA, title or application" aria-label="Search" value={q} onChange={(e) => setQ(e.target.value)} />
        <PlaceFilter places={places} trigram={f.trigram} env={f.env} onChange={set} />
        <select value={f.status} aria-label="Status" onChange={(e) => set({ status: e.target.value })}><option value="">All statuses</option>{STATUSES.map((s) => <option key={s} value={s}>{words(s)}</option>)}</select>
        <select value={f.severity} aria-label="Severity" onChange={(e) => set({ severity: e.target.value })}><option value="">All severities</option>{['5', '4', '3', '2', '1'].map((s) => <option key={s} value={s}>Severity {s}</option>)}</select>
        <select value={f.category} aria-label="Area" onChange={(e) => set({ category: e.target.value })}><option value="">All areas</option>{Object.entries(AREAS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
        {kinds?.length > 0 && <select value={f.kind} aria-label="File type" onChange={(e) => set({ kind: e.target.value })}><option value="">All file types</option>{kinds.map((k) => <option key={k}>{k}</option>)}</select>}
      </div>
      <FindingTable items={data?.items || []} onPick={setSel} empty={data ? 'No vulnerability matches these filters' : 'Loading'} />
      <Pager page={page} size={50} total={data?.total || 0} onPage={setPage} />
      {sel && <FindingDrawer f={sel} onClose={() => setSel(null)} onSaved={(x) => { setSel(x); reload(); setMsg({ text: 'Plan saved' }) }} />}
    </div>
  )
}
