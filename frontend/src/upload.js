import { csrf, signedOut } from './api.js'

export const MAX_BYTES = 200 * 1024 * 1024

export const isCatalog = (name) => /(\.oval\.xml(\.bz2)?|\.json|\.zip)$/i.test(name)

/** Checks a file before sending it. Returns an error message or null. */
export function checkFile(file) {
  if (!/\.(xlsx|xls|csv|tsv|txt)$/i.test(file.name) && !isCatalog(file.name)) return 'Use the weekly Excel or CSV file, or a Red Hat data file (rhel-9.oval.xml.bz2, CSAF .json or .zip).'
  if (file.size === 0) return 'The file is empty.'
  if (file.size > MAX_BYTES) return 'The file is larger than 200 MB.'
  return null
}

/** Uploads one weekly file or Red Hat data file; onProgress(0..1) while bytes are sent. Resolves with the import result. */
export function uploadFile(file, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('POST', isCatalog(file.name) ? '/api/catalog' : '/api/imports')
    xhr.setRequestHeader('X-XSRF-TOKEN', csrf())
    xhr.upload.onprogress = (e) => { if (e.lengthComputable) onProgress(e.loaded / e.total) }
    xhr.upload.onload = () => onProgress(1)
    xhr.onload = () => {
      let data = null
      try { data = JSON.parse(xhr.responseText) } catch { /* not JSON */ }
      if (xhr.status === 401) { signedOut(); return reject(new Error('Signed out')) }
      if (xhr.status >= 200 && xhr.status < 300) resolve(data)
      else reject(new Error((data && (data.message || data.error)) || `Import failed (HTTP ${xhr.status})`))
    }
    xhr.onerror = () => reject(new Error('Network error while uploading'))
    const form = new FormData()
    form.append('file', file)
    xhr.send(form)
  })
}

export const fmtSize = (n) => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`
