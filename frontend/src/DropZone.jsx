import React, { useEffect, useRef, useState } from 'react'
import { checkFile, uploadFile, fmtSize, isCatalog } from './upload.js'
import { Kind } from './components.jsx'
import { num } from './api.js'

let nextId = 1

/**
 * Drag-and-drop (or browse) import of the weekly files. Several files can be dropped at once; they are
 * imported one after another so every file gets its own result.
 * `incoming` = files dropped elsewhere in the app (the global overlay), handed over to this queue.
 */
export default function DropZone({ kind = 'csv', kinds, incoming, onConsumed, onImported, onOpenFile }) {
  const [over, setOver] = useState(false)
  const [queue, setQueue] = useState([])
  const input = useRef(null)
  const depth = useRef(0)
  const running = useRef(false)

  const add = (files) => {
    const items = [...files].map((file) => {
      const error = checkFile(file)
      return { id: nextId++, file, state: error ? 'error' : 'waiting', progress: 0, error, result: null }
    })
    setQueue((q) => [...items, ...q])
  }

  useEffect(() => {
    if (incoming && incoming.length) { add(incoming); onConsumed && onConsumed() }
  }, [incoming])

  // Work through the queue one file at a time
  useEffect(() => {
    if (running.current) return
    const next = [...queue].reverse().find((i) => i.state === 'waiting')
    if (!next) return
    running.current = true
    const update = (patch) => setQueue((q) => q.map((i) => (i.id === next.id ? { ...i, ...patch } : i)))
    update({ state: 'uploading' })
    uploadFile(next.file, (p) => update({ progress: p, state: p >= 1 ? 'importing' : 'uploading' }))
      .then((result) => { update({ state: 'done', result }); onImported && onImported(result) })
      .catch((e) => update({ state: 'error', error: e.message }))
      .finally(() => { running.current = false; setQueue((q) => [...q]) })
  }, [queue])

  const onDragEnter = (e) => { e.preventDefault(); depth.current++; setOver(true) }
  const onDragLeave = (e) => { e.preventDefault(); depth.current = Math.max(0, depth.current - 1); if (!depth.current) setOver(false) }
  const onDrop = (e) => {
    e.preventDefault(); e.stopPropagation()
    depth.current = 0; setOver(false)
    if (e.dataTransfer.files.length) add(e.dataTransfer.files)
  }
  const retry = (item) => setQueue((q) => q.map((i) => (i.id === item.id ? { ...i, state: 'waiting', error: null, progress: 0 } : i)))
  const dismiss = (item) => setQueue((q) => q.filter((i) => i.id !== item.id))
  const busy = queue.some((i) => ['waiting', 'uploading', 'importing'].includes(i.state))

  return (
    <div className="dz-wrap">
      <div
        className={`dropzone ${over ? 'over' : ''} ${busy ? 'busy' : ''}`}
        onDragEnter={onDragEnter} onDragOver={(e) => e.preventDefault()} onDragLeave={onDragLeave} onDrop={onDrop}
        onClick={() => input.current.click()}
        onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && input.current.click()}
        role="button" tabIndex={0} aria-label="Import: drop files here or press Enter to browse"
      >
        <svg className="dz-icon" viewBox="0 0 48 48" aria-hidden="true">
          <path d="M12 4h17l11 11v27a2 2 0 0 1-2 2H12a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinejoin="round" />
          <path d="M29 4v11h11" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinejoin="round" />
          <path d="M25 37V23m-6 6 6-6 6 6" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
        <div className="dz-title">{over ? 'Release to import' : kind === 'catalog' ? 'Drop Red Hat data files here' : "Drop this week's Excel file here"}</div>
        <div className="dz-sub">or <span className="dz-browse">browse your files</span> · {kind === 'catalog' ? 'rhel-7, 8 or 9 .oval.xml.bz2, or CSAF .json / .zip' : `.xlsx, .xls or .csv up to 200 MB${kinds?.length ? `. ${kinds.join(', ')} files can be dropped together` : ''}`}</div>
        <input ref={input} type="file" accept=".xlsx,.xls,.csv,.tsv,.txt,.xml,.bz2,.json,.zip" multiple hidden
          onChange={(e) => { add(e.target.files); e.target.value = '' }} />
      </div>

      {queue.length > 0 && (
        <ul className="dz-queue">
          {queue.map((i) => (
            <li key={i.id} className={`dz-item ${i.state}`}>
              <div className="dz-file">
                <StateIcon state={i.state} />
                <div className="dz-meta">
                  <div className="dz-name"><Kind value={i.result?.kind} />{i.file.name}</div>
                  <div className="dz-detail">
                    {fmtSize(i.file.size)} · {
                      i.state === 'waiting' ? 'Waiting…'
                        : i.state === 'uploading' ? `Uploading ${Math.round(i.progress * 100)}%`
                          : i.state === 'importing' ? (isCatalog(i.file.name) ? 'Reading advisories…' : 'Reading rows and matching them with every server…')
                            : i.state === 'done' ? <ResultLine r={i.result} />
                              : <span className="dz-err">{i.error}</span>
                    }
                  </div>
                </div>
                <div className="dz-actions">
                  {i.state === 'done' && !isCatalog(i.file.name) && onOpenFile && <button onClick={() => onOpenFile(i.result.id)}>Open file</button>}
                  {i.state === 'error' && !checkFile(i.file) && <button className="secondary" onClick={() => retry(i)}>Retry</button>}
                  {(i.state === 'done' || i.state === 'error') && <button className="link" onClick={() => dismiss(i)} aria-label="Dismiss">✕</button>}
                </div>
              </div>
              {(i.state === 'uploading' || i.state === 'importing') && (
                <div className={`dz-bar ${i.state === 'importing' ? 'indeterminate' : ''}`}>
                  <span style={{ width: `${Math.round(i.progress * 100)}%` }} />
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

function ResultLine({ r }) {
  if (r.advisories !== undefined) return <span className="dz-ok">Loaded · {r.advisories.toLocaleString()} advisories · newest {r.newest}</span>
  return (
    <span className="dz-ok">
      Imported · {r.hosts} servers · {r.findingsInFile ?? r.rhsaRows} findings · {r.newFindings} new
      {r.byHand > 0 && ` · ${r.byHand} for a manual check`}
      {r.alerts > 0 && <b> · {num(r.alerts)} of them do not look right</b>}
      {r.skippedRows > 0 && <span className="muted"> · {r.skippedRows} rows that need no work left out</span>}
      <span className="muted"> · the servers are checked next</span>
    </span>
  )
}

function StateIcon({ state }) {
  if (state === 'done') return <span className="dz-state ok" aria-label="Imported">✓</span>
  if (state === 'error') return <span className="dz-state err" aria-label="Failed">!</span>
  if (state === 'waiting') return <span className="dz-state wait" aria-label="Waiting">…</span>
  return <span className="dz-state spin" aria-label="Working" />
}
