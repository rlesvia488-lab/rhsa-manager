// The status palette. Checked for contrast on the dark surface and for colour blindness in the order used in stacks.
// Every use also shows the label, so colour never carries the meaning alone.
export const COLOR = { fixed: '#2fbf8a', reboot: '#f2c14e', exception: '#5d6f80', review: '#b49af0', open: '#e5533d', noaccess: '#93a7b8', unknown: '#445462', manual: '#3f7fe0', live: '#74d4ff' }

export const GROUPS = [
  { key: 'fixed', label: 'Fixed', field: 'fixed', color: COLOR.fixed, hint: 'Verified on the server (or marked false positive)' },
  { key: 'reboot', label: 'Pending reboot', field: 'pendingReboot', color: COLOR.reboot, hint: 'Update installed, reboot needed' },
  { key: 'open', label: 'Open', field: 'open', color: COLOR.open, hint: 'Vulnerable version still installed, or the patch failed' },
  { key: 'review', label: 'Needs review', field: 'needsReview', color: COLOR.review, hint: 'Could not be decided from the server' },
  { key: 'exception', label: 'Exception', field: 'exception', color: COLOR.exception, hint: 'Accepted with a plan of action' },
]

/** State of one server, worst first */
export const STATES = [
  { key: 'MANUAL', label: 'Manual check', color: COLOR.manual, hint: 'No SSH key on this server: a person logs in and checks it' },
  { key: 'NOACCESS', label: 'No access', color: COLOR.noaccess, hint: 'Neither SSH key works, or the server does not answer' },
  { key: 'OPEN', label: 'Vulnerable', color: COLOR.open, hint: 'At least one vulnerable version is installed' },
  { key: 'REBOOT', label: 'Needs reboot', color: COLOR.reboot, hint: 'Updates are installed and wait for a reboot' },
  { key: 'REVIEW', label: 'Needs review', color: COLOR.review, hint: 'Something could not be decided' },
  { key: 'OK', label: 'Clean', color: COLOR.fixed, hint: 'Nothing open' },
  { key: 'UNKNOWN', label: 'Not checked', color: COLOR.unknown, hint: 'Not checked yet' },
]
export const stateOf = (k) => STATES.find((s) => s.key === k) || STATES[STATES.length - 1]

export const REMATCH = {
  NEW: ['New', 'Never seen in any earlier file', COLOR.open],
  BACK: ['Back again', 'Not in the last file, but in an older one', COLOR.open],
  STILL_OPEN: ['Still open', 'In both files and not fixed yet', COLOR.open],
  FIXED_SINCE: ['Fixed this week', 'Fixed after this file arrived', COLOR.fixed],
  STILL_REPORTED: ['Fixed, but still reported', 'The server already had the fix when this file arrived', COLOR.reboot],
  CONFIRMED: ['Fixed and gone', 'The server has the fix and Qualys agrees', COLOR.fixed],
  GONE_NOT_FIXED: ['Gone, but not fixed', 'Not in the new file, but the server still has the old version', COLOR.open],
  GONE_UNCHECKED: ['Gone, not known', 'Not in the new file, and the server could not tell', COLOR.review],
}

export const pct = (part, whole) => (whole ? Math.round((part * 1000) / whole) / 10 : 0)
