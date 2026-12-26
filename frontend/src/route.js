export function parseHash() {
  const [path, query] = window.location.hash.replace(/^#\/?/, '').split('?')
  const parts = path.split('/').filter(Boolean).map(decodeURIComponent)
  return { page: parts[0] || 'live', args: parts.slice(1), params: Object.fromEntries(new URLSearchParams(query || '')), key: window.location.hash }
}

/** go('vulns', { status: 'OPEN' }) */
export function go(path, params) {
  const q = params ? new URLSearchParams(Object.entries(params).filter(([, v]) => v !== '' && v != null)).toString() : ''
  window.location.hash = path + (q ? '?' + q : '')
}
