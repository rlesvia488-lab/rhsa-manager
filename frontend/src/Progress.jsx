import React from 'react'
import { GROUPS, pct } from './status.js'

/** Segmented bar: one file's findings split by status today. tall = 28px with legend. */
export function SegmentBar({ p, tall, onPick, active }) {
  const total = p.inFile || 0
  if (!total) return <div className={`segbar empty ${tall ? 'tall' : ''}`} />
  return (
    <div>
      <div className={`segbar ${tall ? 'tall' : ''}`} role="img"
        aria-label={GROUPS.map((g) => `${g.label} ${p[g.field]}`).join(', ')}>
        {GROUPS.filter((g) => p[g.field] > 0).map((g) => (
          <span key={g.key} style={{ flexGrow: p[g.field], background: g.color }}
            title={`${g.label}: ${p[g.field]} (${pct(p[g.field], total)}%)`}
            className={active && active !== g.key ? 'dim' : ''}
            onClick={onPick ? () => onPick(g.key) : undefined} />
        ))}
      </div>
      {tall && (
        <div className="legend">
          {GROUPS.map((g) => (
            <button key={g.key} className={`legend-item ${active === g.key ? 'active' : ''}`}
              onClick={onPick ? () => onPick(active === g.key ? '' : g.key) : undefined} title={g.hint}>
              <i style={{ background: g.color }} />
              <span className="legend-label">{g.label}</span>
              <b>{p[g.field]}</b>
              <span className="muted">{pct(p[g.field], total)}%</span>
            </button>
          ))}
        </div>
      )}
    </div>
  )
}
