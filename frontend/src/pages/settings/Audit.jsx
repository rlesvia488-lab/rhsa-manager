import React, { useEffect, useState } from 'react'
import { api, fmt } from '../../api.js'
import { words } from '../../components.jsx'

export default function Audit() {
  const [items, setItems] = useState([])
  useEffect(() => { api.get('/api/audit').then(setItems).catch(() => {}) }, [])
  return (
    <div>
            <div className="table-wrap"><table>
        <thead><tr><th>When</th><th>User</th><th>Action</th><th>Target</th><th>Details</th></tr></thead>
        <tbody>{items.map((a, i) => (
          <tr key={i}><td>{fmt(a.at)}</td><td>{a.username}</td><td>{words(a.action)}</td><td>{a.target}</td><td className="long">{a.details}</td></tr>
        ))}</tbody>
      </table></div>
    </div>
  )
}
