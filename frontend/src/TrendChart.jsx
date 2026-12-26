import React, { useState } from 'react'
import { GROUPS, pct } from './status.js'

// Stack order, bottom to top: fixed at the baseline, open on top where it is easiest to watch.
const STACK = ['fixed', 'reboot', 'exception', 'review', 'open'].map((k) => GROUPS.find((g) => g.key === k))
const W = 720, H = 250, PAD = { l: 44, r: 12, t: 12, b: 34 }

function niceMax(v) {
  if (v <= 0) return 10
  const p = 10 ** Math.floor(Math.log10(v))
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p
  return 10 * p
}

/** Findings in each weekly file, split by where they stand today. */
export default function TrendChart({ points, onOpen }) {
  const [hover, setHover] = useState(null)
  const [asTable, setAsTable] = useState(false)
  const data = points.filter((p) => p.tracked)
  if (data.length === 0) return <div className="empty-card">The chart appears after the first weekly file is imported.</div>

  const max = niceMax(Math.max(...data.map((p) => p.inFile)))
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((t) => Math.round(max * t))
  const plotW = W - PAD.l - PAD.r, plotH = H - PAD.t - PAD.b
  const slot = plotW / data.length
  const colW = Math.min(44, slot * 0.6)
  const y = (v) => PAD.t + plotH - (v / max) * plotH

  return (
    <div className="chart">
      <div className="chart-top">
        <div className="legend">
          {STACK.slice().reverse().map((g) => (
            <span key={g.key} className="legend-item static"><i style={{ background: g.color }} /><span className="legend-label">{g.label}</span></span>
          ))}
        </div>
        <button className="link" onClick={() => setAsTable(!asTable)}>{asTable ? 'Show chart' : 'Show as table'}</button>
      </div>

      {asTable ? (
        <table className="grid">
          <thead><tr><th>File</th><th>Imported</th><th className="num">Findings</th>{STACK.map((g) => <th key={g.key} className="num">{g.label}</th>)}<th className="num">Fixed %</th></tr></thead>
          <tbody>{data.slice().reverse().map((p) => (
            <tr key={p.file.id} className="click" onClick={() => onOpen(p.file.id)}>
              <td>{p.file.fileName}</td><td>{new Date(p.file.importedAt).toLocaleDateString()}</td><td className="num">{p.inFile}</td>
              {STACK.map((g) => <td key={g.key} className="num">{p[g.field]}</td>)}<td className="num">{pct(p.fixed, p.inFile)}%</td>
            </tr>
          ))}</tbody>
        </table>
      ) : (
        <div className="chart-area">
          <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Findings in each weekly file by status today">
            {ticks.map((t) => (
              <g key={t}>
                <line x1={PAD.l} x2={W - PAD.r} y1={y(t)} y2={y(t)} className={t === 0 ? 'axis' : 'grid'} />
                <text x={PAD.l - 8} y={y(t) + 4} className="tick" textAnchor="end">{t.toLocaleString()}</text>
              </g>
            ))}
            {data.map((p, i) => {
              const cx = PAD.l + slot * i + slot / 2
              const x0 = cx - colW / 2
              let acc = 0
              const top = y(p.inFile)
              const r = Math.min(4, colW / 2)
              const clip = `col-${p.file.id}`
              return (
                <g key={p.file.id} className={hover !== null && hover !== i ? 'faded' : ''}>
                  <clipPath id={clip}>
                    <path d={`M${x0},${y(0)} V${top + r} Q${x0},${top} ${x0 + r},${top} H${x0 + colW - r} Q${x0 + colW},${top} ${x0 + colW},${top + r} V${y(0)} Z`} />
                  </clipPath>
                  <g clipPath={`url(#${clip})`}>
                    {STACK.map((g) => {
                      const v = p[g.field]
                      if (!v) return null
                      const yTop = y(acc + v), yBottom = y(acc)
                      acc += v
                      // 2px surface gap between stacked segments
                      const h = Math.max(0, yBottom - yTop - (acc < p.inFile ? 2 : 0))
                      return <rect key={g.key} x={x0} y={yTop + (acc < p.inFile ? 2 : 0)} width={colW} height={h} fill={g.color} />
                    })}
                  </g>
                  <text x={cx} y={top - 6} className="cap" textAnchor="middle">{pct(p.fixed, p.inFile)}%</text>
                  <text x={cx} y={H - 12} className="tick" textAnchor="middle">
                    {new Date(p.file.importedAt).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })}
                  </text>
                  {/* Hit target: the whole slot, taller than the column */}
                  <rect x={PAD.l + slot * i} y={PAD.t} width={slot} height={plotH + PAD.b} fill="transparent"
                    onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)}
                    onClick={() => onOpen(p.file.id)} style={{ cursor: 'pointer' }} />
                </g>
              )
            })}
          </svg>
          {hover !== null && <Tooltip p={data[hover]} left={((PAD.l + slot * hover + slot / 2) / W) * 100} />}
        </div>
      )}
      <div className="chart-note">Percent above each column = share of that file's findings fixed today. Click a column to open the file.</div>
    </div>
  )
}

function Tooltip({ p, left }) {
  return (
    <div className="tooltip" style={{ left: `${left}%` }}>
      <div className="tt-title">{p.file.fileName}</div>
      <div className="tt-sub">{new Date(p.file.importedAt).toLocaleString()} · {p.inFile} findings</div>
      {STACK.slice().reverse().map((g) => (
        <div key={g.key} className="tt-row"><i style={{ background: g.color }} /><span>{g.label}</span><b>{p[g.field]}</b></div>
      ))}
    </div>
  )
}
