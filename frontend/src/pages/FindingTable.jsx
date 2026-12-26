import React from 'react'
import { fmtDate, fmtDay } from '../api.js'
import { Badge, Kind, Name, Place, Sev } from '../components.jsx'

/** One look for every list of vulnerabilities. */
export default function FindingTable({ items, onPick, empty = 'Nothing here' }) {
  const typed = items.some((f) => f.fileKind)
  return (
    <div className="table-wrap"><table>
      <thead><tr><th>Server</th><th>Place</th><th>Advisory</th><th>Severity</th>{typed && <th>File</th>}<th>Status on the server</th><th>Last detected</th><th>Fixed</th><th>Due</th><th>Title</th></tr></thead>
      <tbody>
        {items.map((f) => (
          <tr key={f.id} className="click" tabIndex={0} onClick={() => onPick(f)} onKeyDown={(e) => e.key === 'Enter' && onPick(f)}>
            <td><Name h={f} />{f.hostname && <small className="mono">{f.ip}</small>}</td><td><Place trigram={f.trigram} env={f.env} /></td><td className="mono">{f.rhsaId}</td><td><Sev value={f.severity} /></td>{typed && <td><Kind value={f.fileKind} /></td>}
            <td><Badge value={f.status} />{f.timesReturned > 0 && <small>came back {f.timesReturned}×</small>}{f.repoState === 'NOT_OFFERED' && !f.lastFixedAt && <small>no update in dnf</small>}</td>
            <td className="nowrap">{fmtDay(f.lastDetected)}</td><td className="nowrap">{fmtDate(f.lastFixedAt || f.patchedAt)}</td><td className={`nowrap ${f.overdue ? 'overdue' : ''}`}>{fmtDate(f.dueDate)}</td><td className="ellipsis" title={f.title}>{f.title}</td>
          </tr>))}
        {items.length === 0 && <tr><td colSpan="10" className="empty">{empty}</td></tr>}
      </tbody>
    </table></div>
  )
}
