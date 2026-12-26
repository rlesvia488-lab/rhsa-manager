import * as THREE from 'three'
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js'
import { COLOR, stateOf } from '../status.js'

const GAP = 1.36, LEFT = 2.7, FRONT = 2.7, MAX_LINKS = 64, MAX_TAGS = 6
const ENV_ORDER = ['PRD', 'PPR', 'HML', 'REC', 'UAT', 'QUA', 'INT', 'TST', 'DEV', 'STG', 'SBX', 'DRP']
const rank = (e) => { const i = ENV_ORDER.indexOf(e); return i < 0 ? 50 : i }
const ease = (t) => 1 - (1 - t) ** 3
export const heightOf = (vm) => 0.7 + Math.min(vm.open, 14) * 0.42

/** One platform per trigram, one block of rows per environment, one box per VM. */
export function layout(vms, shape = 1) {
  const groups = new Map()
  for (const v of vms) {
    const t = v.trigram || '—'
    if (!groups.has(t)) groups.set(t, new Map())
    const envs = groups.get(t), e = v.env || '—'
    if (!envs.has(e)) envs.set(e, [])
    envs.get(e).push(v)
  }
  const plates = [...groups].map(([trigram, envs]) => {
    const count = [...envs.values()].reduce((n, l) => n + l.length, 0)
    const cols = Math.min(18, Math.max(5, Math.ceil(Math.sqrt(count * 2.2))))
    const list = [...envs].sort((a, b) => rank(a[0]) - rank(b[0]) || a[0].localeCompare(b[0]))
    let z = 1
    const rows = list.map(([env, l]) => {
      const r = { env, z, list: l, lines: Math.ceil(l.length / cols) }
      z += r.lines * GAP + 0.75
      return r
    })
    return { trigram, count, cols, rows, w: LEFT + cols * GAP + 0.6, d: z - 0.75 + FRONT }
  }).sort((a, b) => b.d - a.d || b.w - a.w || a.trigram.localeCompare(b.trigram))
  const aim = Math.max(...plates.map((p) => p.w), Math.sqrt(plates.reduce((n, p) => n + (p.w + 2.5) * (p.d + 2.5), 0) * shape))
  const shelves = []
  for (const p of plates) {
    let s = shelves[shelves.length - 1]
    if (!s || s.w + p.w > aim) { s = { w: 0, d: 0, list: [] }; shelves.push(s) }
    s.list.push(p); s.w += p.w + 2.5; s.d = Math.max(s.d, p.d)
  }
  const depth = shelves.reduce((n, s) => n + s.d + 2.5, 0) - 2.5
  let z = -depth / 2
  for (const s of shelves) {
    let x = -(s.w - 2.5) / 2
    for (const p of s.list) { p.x = x; p.z = z + (s.d - p.d); x += p.w + 2.5 }
    z += s.d + 2.5
  }
  const spots = new Map()
  for (const p of plates) for (const r of p.rows) r.list.forEach((v, i) => spots.set(v.id, { x: p.x + LEFT + (i % p.cols) * GAP + 0.5, z: p.z + r.z + Math.floor(i / p.cols) * GAP + 0.5, plate: p }))
  return { plates, spots, width: Math.max(1, ...shelves.map((s) => s.w - 2.5)), depth: Math.max(1, depth) }
}

function textTexture(w, h, draw) {
  const c = document.createElement('canvas')
  c.width = w; c.height = h
  draw(c.getContext('2d'))
  const t = new THREE.CanvasTexture(c)
  t.colorSpace = THREE.SRGBColorSpace
  t.anisotropy = 8
  return t
}

export class FleetScene {
  constructor(box, tagBox, { onHover, onPick, onWhere }) {
    this.box = box; this.tagBox = tagBox; this.onHover = onHover; this.onPick = onPick; this.onWhere = onWhere
    this.vms = []; this.byId = new Map(); this.active = new Map(); this.flashes = new Map(); this.heights = new Map()
    this.match = null; this.follow = true; this.hovered = null; this.selected = null; this.lastDraw = 0; this.wake = 0
    this.calm = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    const r = this.renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: 'high-performance' }) // throws without WebGL
    this.ratio = Math.min(2, window.devicePixelRatio || 1)
    r.setPixelRatio(this.ratio)
    box.appendChild(r.domElement)
    this.scene = new THREE.Scene()
    this.scene.background = new THREE.Color('#0a1015')
    this.camera = new THREE.PerspectiveCamera(34, 1, 0.5, 2000)
    const c = this.controls = new OrbitControls(this.camera, r.domElement)
    Object.assign(c, { enableDamping: true, dampingFactor: 0.09, maxPolarAngle: 1.36, minPolarAngle: 0.15, minAzimuthAngle: -1.2, maxAzimuthAngle: 1.2, minDistance: 9, screenSpacePanning: false, zoomToCursor: true })
    // Like a map: drag slides, the right button (or Shift) turns, the wheel zooms to the pointer
    c.mouseButtons = { LEFT: THREE.MOUSE.PAN, MIDDLE: THREE.MOUSE.PAN, RIGHT: THREE.MOUSE.ROTATE }
    c.touches = { ONE: THREE.TOUCH.PAN, TWO: THREE.TOUCH.DOLLY_ROTATE }
    r.domElement.style.cursor = 'grab'
    c.addEventListener('start', () => this.byHand())
    c.addEventListener('change', () => this.poke(300))
    this.scene.add(new THREE.HemisphereLight('#d9ecf8', '#16222b', 2.2))
    const sun = new THREE.DirectionalLight('#ffffff', 2.1); sun.position.set(-30, 60, 40); this.scene.add(sun)
    const rim = new THREE.DirectionalLight('#74d4ff', 0.9); rim.position.set(40, 20, -50); this.scene.add(rim)
    this.fixed = new THREE.Group(); this.scene.add(this.fixed)
    this.buildLinks()
    this.ray = new THREE.Raycaster(); this.mouse = new THREE.Vector2()
    this.tags = Array.from({ length: MAX_TAGS }, () => { const d = document.createElement('div'); d.className = 'vm-tag'; d.hidden = true; tagBox.appendChild(d); return d })
    this.events()
    this.resize()
    this.watch = new ResizeObserver(() => this.resize()); this.watch.observe(box)
    this.frame = this.frame.bind(this)
    this.raf = requestAnimationFrame(this.frame)
  }

  poke(ms = 100) { this.wake = Math.max(this.wake, performance.now() + ms) }

  /** The user moves the view: stop the running flight, and do not put the view back later. */
  byHand() {
    this.tween = null; this.fitted = null
    if (this.where) { this.where = null; this.onWhere?.('') }
    if (this.follow) this.onFollowBroken?.()
  }

  /** Slides over the floor by this many pixels, to the right and towards the viewer. */
  slide(px, py = 0) {
    this.byHand()
    const cam = this.camera, to = this.controls.target, size = (2 * cam.position.distanceTo(to) * Math.tan((cam.fov * Math.PI) / 360)) / this.H
    const side = new THREE.Vector3().setFromMatrixColumn(cam.matrix, 0).setY(0).normalize(), near = new THREE.Vector3().crossVectors(side, cam.up).normalize()
    const by = side.multiplyScalar(px * size).addScaledVector(near, -py * size)
    to.add(by); cam.position.add(by); this.poke(300)
  }

  /** The middle of the view stays over the fleet, so nobody gets lost. */
  keepOver() {
    if (this.tween || this.fitted || !this.plan) return
    const to = this.controls.target, w = this.plan.width / 2 + 4, d = this.plan.depth / 2 + 10
    const x = Math.max(-w, Math.min(w, to.x)) - to.x, z = Math.max(-d, Math.min(d, to.z)) - to.z
    if (x || z) { to.x += x; to.z += z; this.camera.position.x += x; this.camera.position.z += z }
  }

  /** The trigram whose name is under the pointer */
  nameAt(x, y) {
    if (!this.plan) return null
    this.mouse.set(x, y); this.ray.setFromCamera(this.mouse, this.camera)
    const g = this.ray.ray.intersectPlane(this.floor ||= new THREE.Plane(new THREE.Vector3(0, 1, 0), 0), new THREE.Vector3())
    return g ? this.plan.plates.find((p) => g.x > p.x && g.x < p.x + p.w && g.z > p.z + p.d - FRONT && g.z < p.z + p.d) || null : null
  }

  /** To the trigram beside this one: right and left go through all of them row by row, up and down change the row. */
  step(way) {
    if (!this.plan?.plates.length) return
    const row = (p) => Math.round((p.z + p.d) * 10), list = [...this.plan.plates].sort((a, b) => row(a) - row(b) || a.x - b.x), mid = (p) => p.x + p.w / 2, at = this.controls.target
    const here = this.where && this.where !== 'all' ? this.where : this.where === 'all' ? null
      : list.reduce((a, b) => (Math.hypot(mid(b) - at.x, b.z + b.d / 2 - at.z) < Math.hypot(mid(a) - at.x, a.z + a.d / 2 - at.z) ? b : a))
    let next
    if (!here) next = way === 'left' ? list[list.length - 1] : list[0]
    else if (way === 'left' || way === 'right') next = list[(list.indexOf(here) + (way === 'right' ? 1 : -1) + list.length) % list.length]
    else {
      const rows = [...new Set(list.map(row))], z = rows[rows.indexOf(row(here)) + (way === 'down' ? 1 : -1)]
      if (z === undefined) return
      next = list.filter((p) => row(p) === z).reduce((a, b) => (Math.abs(mid(b) - mid(here)) < Math.abs(mid(a) - mid(here)) ? b : a))
    }
    if (this.follow) this.onFollowBroken?.()
    this.focus(next.trigram, 700)
  }

  events() {
    const el = this.renderer.domElement
    let down = null
    this.on = {
      pointermove: (e) => { const b = el.getBoundingClientRect(); this.pointer = [((e.clientX - b.left) / b.width) * 2 - 1, -((e.clientY - b.top) / b.height) * 2 + 1, e.clientX - b.left, e.clientY - b.top]; this.pointed = !down; if (down && this.hovered) this.setHover(null); this.poke() },
      pointerleave: () => { this.pointer = null; this.setHover(null); this.repaint = true; this.poke() },
      pointerdown: (e) => { down = [e.clientX, e.clientY]; el.style.cursor = 'grabbing' },
      pointercancel: () => { down = null; el.style.cursor = 'grab' },
      pointerup: (e) => {
        const from = down
        down = null; el.style.cursor = 'grab'
        if (!from || e.button !== 0 || Math.hypot(e.clientX - from[0], e.clientY - from[1]) > 5) return
        const b = el.getBoundingClientRect(), x = ((e.clientX - b.left) / b.width) * 2 - 1, y = -((e.clientY - b.top) / b.height) * 2 + 1
        const vm = this.at(x, y), name = !vm && this.nameAt(x, y)
        this.onPick(vm)
        if (name) { if (this.follow) this.onFollowBroken?.(); this.focus(name.trigram, 700) }
      },
    }
    Object.entries(this.on).forEach(([k, f]) => el.addEventListener(k, f))
    // Two fingers sideways on a trackpad, a tilting wheel, or Shift and the wheel. Up and down stays zoom.
    this.wheel = (e) => {
      const x = e.deltaX || (e.shiftKey ? e.deltaY : 0)
      if (e.ctrlKey || Math.abs(x) <= Math.abs(e.shiftKey ? 0 : e.deltaY)) return
      e.preventDefault(); e.stopPropagation()
      this.slide(x * (e.deltaMode === 1 ? 20 : 1))
    }
    this.box.addEventListener('wheel', this.wheel, { capture: true, passive: false })
  }

  at(x, y) {
    if (!this.bodies) return null
    this.mouse.set(x, y)
    this.ray.setFromCamera(this.mouse, this.camera)
    const hit = this.ray.intersectObject(this.bodies)[0]
    return hit ? this.vms[hit.instanceId] : null
  }

  setHover(vm, x, y) {
    this.hovered = vm
    this.renderer.domElement.style.cursor = vm ? 'pointer' : 'grab'
    this.onHover(vm, x, y)
  }

  /** The hub in the middle of the fleet, and the links from it to every server we are connected to. */
  buildLinks() {
    this.hub = new THREE.Group()
    const ring = (r, t, o) => new THREE.Mesh(new THREE.TorusGeometry(r, t, 8, 72), new THREE.MeshBasicMaterial({ color: COLOR.live, transparent: true, opacity: o }))
    this.rings = [ring(1.7, 0.05, 0.95), ring(2.25, 0.03, 0.5), ring(1.1, 0.03, 0.6)]
    this.rings.forEach((m) => { m.rotation.x = Math.PI / 2; this.hub.add(m) })
    const heart = new THREE.Mesh(new THREE.CylinderGeometry(0.62, 0.62, 0.9, 6), new THREE.MeshStandardMaterial({ color: '#24343f', emissive: COLOR.live, emissiveIntensity: 0.35, roughness: 0.4, metalness: 0.5 }))
    this.hub.add(heart); this.scene.add(this.hub)
    const inst = (geo, opacity) => {
      const m = new THREE.InstancedMesh(geo, new THREE.MeshBasicMaterial({ color: '#ffffff', transparent: true, opacity, blending: THREE.AdditiveBlending, depthWrite: false }), MAX_LINKS * 3)
      m.count = 0; m.frustumCulled = false; this.scene.add(m); return m
    }
    this.beams = inst(new THREE.CylinderGeometry(1, 1, 1, 6, 1, true).translate(0, 0.5, 0), 0.5)
    this.packets = inst(new THREE.SphereGeometry(0.17, 10, 8), 1)
    this.halos = inst(new THREE.RingGeometry(0.72, 0.86, 40).rotateX(-Math.PI / 2), 0.9)
  }

  async setFleet(vms) {
    const key = vms.map((v) => `${v.id}:${v.trigram}:${v.env}`).join()
    this.vms = vms; this.byId = new Map(vms.map((v) => [v.id, v]))
    if (key !== this.key) {
      this.key = key
      await Promise.all(['600 64px "Chakra Petch"', '500 40px "IBM Plex Sans"'].map((f) => document.fonts.load(f).catch(() => {})))
      if (this.dead) return
      this.rebuild()
    }
    this.labels(); this.paint(); this.poke(1500)
  }

  clear(group) {
    group.traverse((o) => { o.geometry?.dispose(); [].concat(o.material || []).forEach((m) => { m.map?.dispose(); m.dispose() }) })
    group.clear()
  }

  rebuild() {
    this.clear(this.fixed); this.labelled = new Map()
    const f = this.free(), l = this.plan = layout(this.vms, Math.min(2.6, Math.max(0.5, (f.fw / f.fh) * 1.35))), n = this.vms.length
    const plateGeo = new THREE.BoxGeometry(1, 0.35, 1), edgeGeo = new THREE.EdgesGeometry(plateGeo)
    for (const p of l.plates) {
      const m = new THREE.Mesh(plateGeo, new THREE.MeshStandardMaterial({ color: '#121c24', roughness: 0.75, metalness: 0.25 }))
      m.scale.set(p.w, 1, p.d); m.position.set(p.x + p.w / 2, -0.175, p.z + p.d / 2)
      p.edge = new THREE.LineSegments(edgeGeo, new THREE.LineBasicMaterial({ color: '#2f4452' }))
      p.edge.scale.copy(m.scale); p.edge.position.copy(m.position)
      this.fixed.add(m, p.edge)
      for (const r of p.rows) {
        const t = textTexture(192, 96, (g) => { g.font = '600 58px "Chakra Petch"'; g.fillStyle = r.env === 'PRD' ? '#e8eef2' : '#8aa0b0'; g.textBaseline = 'middle'; g.fillText(r.env, 6, 52, 180) })
        this.flat(t, 1.96, 0.98, p.x + 1.36, p.z + r.z + 0.52)
        const lane = new THREE.Mesh(new THREE.PlaneGeometry(p.cols * GAP + 0.1, r.lines * GAP + 0.1).rotateX(-Math.PI / 2), new THREE.MeshBasicMaterial({ color: '#1b2a35' }))
        lane.position.set(p.x + LEFT + (p.cols * GAP) / 2 - 0.18, 0.006, p.z + r.z + (r.lines * GAP) / 2 - 0.18)
        this.fixed.add(lane)
      }
    }
    const front = textTexture(64, 128, (g) => {
      g.fillStyle = '#f4f8fa'; g.fillRect(0, 0, 64, 128)
      for (let y = 6; y < 128; y += 14) { g.fillStyle = '#9fb0bb'; g.fillRect(5, y, 54, 9); g.fillStyle = '#5c6f7c'; g.fillRect(9, y + 3, 30, 3) }
    })
    const mk = (geo, mat) => { const m = new THREE.InstancedMesh(geo, mat, Math.max(1, n)); m.count = n; m.frustumCulled = false; this.fixed.add(m); return m }
    this.bodies = mk(new THREE.BoxGeometry(1, 1, 1).translate(0, 0.5, 0), new THREE.MeshStandardMaterial({ map: front, roughness: 0.55, metalness: 0.35 }))
    this.caps = mk(new THREE.BoxGeometry(1.02, 0.1, 1.02), new THREE.MeshBasicMaterial())
    this.strips = mk(new THREE.BoxGeometry(0.1, 1, 0.03).translate(0, 0.5, 0), new THREE.MeshBasicMaterial())
    this.heights.clear()
    this.hub.position.set(0, Math.max(8, Math.min(24, l.width * 0.2)), -l.depth * 0.5 - 1)
    this.controls.maxDistance = Math.max(l.width, l.depth) * 3.2 + 40
    this.scene.fog = new THREE.Fog('#0a1015', Math.max(l.width, l.depth) * 2.2 + 30, Math.max(l.width, l.depth) * 5 + 90)
    this.frameAll(this.placed)
    this.placed = true
  }

  flat(texture, w, d, x, z) {
    const m = new THREE.Mesh(new THREE.PlaneGeometry(w, d).rotateX(-Math.PI / 2), new THREE.MeshBasicMaterial({ map: texture, transparent: true, depthWrite: false }))
    m.position.set(x, 0.02, z); this.fixed.add(m)
    return m
  }

  /** Trigram names with their totals. Drawn again only when a number changed. */
  labels() {
    for (const p of this.plan.plates) {
      let open = 0, wrong = 0
      for (const r of p.rows) for (const old of r.list) { const v = this.byId.get(old.id); if (v) { open += v.open; wrong += v.alerts } }
      const key = `${open}/${wrong}`, had = this.labelled.get(p)
      if (had?.key === key) continue
      if (had) { this.fixed.remove(had.mesh); had.mesh.material.map.dispose(); had.mesh.material.dispose(); had.mesh.geometry.dispose() }
      const w = p.w - 0.8, W = Math.round(w * 96)
      const t = textTexture(W, 192, (g) => {
        g.textBaseline = 'alphabetic'
        g.font = '600 150px "Chakra Petch"'; g.fillStyle = '#f1f6f9'; g.fillText(p.trigram, 0, 150)
        const x = g.measureText(p.trigram).width + 34
        g.font = '500 58px "IBM Plex Sans"'; g.fillStyle = '#9db2c0'; g.fillText(`${p.count} ${p.count === 1 ? 'server' : 'servers'}`, x, 76)
        g.fillStyle = open ? '#ff8a76' : '#5fdcae'; g.fillText(open ? `${open} open` : 'nothing open', x, 150)
      })
      this.labelled.set(p, { key, mesh: this.flat(t, w, 2, p.x + 0.4 + w / 2, p.z + p.d - 1.3) })
    }
  }

  /** Sizes and colours of every box; called on data changes and while something moves. */
  paint(now = performance.now()) {
    if (!this.bodies) return false
    const o = this.dummy ||= new THREE.Object3D(), c = this.c ||= new THREE.Color(), grey = this.grey ||= new THREE.Color('#2a3a46'), live = new THREE.Color(COLOR.live)
    let moving = false
    this.vms.forEach((v, i) => {
      const s = this.plan.spots.get(v.id)
      const active = this.active.has(v.id), flash = this.flashes.get(v.id), out = this.match && !this.match(v)
      const want = heightOf(v)
      let h = this.heights.get(v.id) ?? (this.calm ? want : 0.02)
      if (Math.abs(want - h) > 0.004) { h += (want - h) * (this.calm ? 1 : 0.14); moving = true } else h = want
      this.heights.set(v.id, h)
      s.h = h
      const wide = v === this.hovered || v.id === this.selected ? 1.1 : 1
      o.position.set(s.x, 0, s.z); o.rotation.set(0, 0, 0); o.scale.set(0.94 * wide, h, 0.94 * wide); o.updateMatrix(); this.bodies.setMatrixAt(i, o.matrix)
      o.position.set(s.x, h + 0.05, s.z); o.scale.set(0.94 * wide, active ? 1.8 : 1, 0.94 * wide); o.updateMatrix(); this.caps.setMatrixAt(i, o.matrix)
      o.position.set(s.x + 0.3, 0.08, s.z + 0.48 * wide); o.scale.set(1, Math.max(0.02, h - 0.16), 1); o.updateMatrix(); this.strips.setMatrixAt(i, o.matrix)
      c.set(stateOf(v.state).color)
      if (active) c.copy(live)
      if (flash) { const t = (now - flash.at) / 1600; if (t >= 1) this.flashes.delete(v.id); else { c.lerp(new THREE.Color(flash.ok ? '#eafff6' : '#ffe1db'), 1 - t); moving = true } }
      if (out) c.lerp(grey, 0.86)
      this.caps.setColorAt(i, c); this.strips.setColorAt(i, c)
      this.bodies.setColorAt(i, c.set(out ? '#1f2c36' : active ? '#a9d8ee' : v === this.hovered || v.id === this.selected ? '#c3d3dd' : '#8298a6'))
    })
    for (const m of [this.bodies, this.caps, this.strips]) { m.instanceMatrix.needsUpdate = true; if (m.instanceColor) m.instanceColor.needsUpdate = true }
    this.bodies.boundingSphere = null
    return moving
  }

  /** list: what /api/live says we are connected to right now */
  setActive(list) {
    const now = performance.now(), next = new Map()
    for (const a of list.slice(0, MAX_LINKS)) next.set(a.hostId, { ...a, born: this.active.get(a.hostId)?.born ?? now })
    const changed = next.size !== this.active.size || [...next.keys()].some((k) => !this.active.has(k))
    this.active = next
    if (changed && this.plan) {
      const on = new Set([...next.keys()].map((id) => this.plan.spots.get(id)?.plate))
      for (const p of this.plan.plates) p.edge.material.color.set(on.has(p) ? COLOR.live : '#2f4452')
      this.repaint = true
      if (this.follow) this.goActive()
    }
    this.poke()
  }

  flash(id, ok) { this.flashes.set(id, { at: performance.now(), ok }); this.repaint = true; this.poke(1700) }
  setMatch(f) { this.match = f; this.repaint = true; this.poke() }
  select(id) { this.selected = id; this.repaint = true; this.poke() }
  setFollow(on) { this.follow = on; if (on) this.goActive(); }

  /** Moves to the trigram that has the most connections, but not more than once every few seconds. */
  goActive() {
    const now = performance.now()
    if (!this.plan || !this.active.size || now - (this.moved || -1e9) < 6000) return
    const n = new Map()
    for (const id of this.active.keys()) { const p = this.plan.spots.get(id)?.plate; if (p) n.set(p, (n.get(p) || 0) + 1) }
    if (!n.size) return
    if (n.size > 2) { if (this.where !== 'all') this.frameAll(true); return }
    const best = [...n].sort((a, b) => b[1] - a[1])[0][0]
    if (best !== this.where) this.focus(best.trigram)
  }

  frameAll(smooth) { this.where = 'all'; this.onWhere?.(''); this.fit(0, 0, this.plan.width, this.plan.depth, smooth, this.hub.position.y + 1.5) }
  focus(trigram, ms) {
    const p = this.plan?.plates.find((x) => x.trigram === trigram)
    if (!p) return
    this.where = p; this.onWhere?.(p.trigram)
    this.fit(p.x + p.w / 2, p.z + p.d / 2, p.w + 4, p.d + 4, true, 5, ms)
  }

  /** Finds the distance at which the area fills the free part of the picture. */
  fit(x, z, w, d, smooth, up, ms = 1500) {
    this.fitted = [x, z, w, d, up]
    const angle = 0.62, cam = this.probe ||= new THREE.PerspectiveCamera(), v = new THREE.Vector3(), { fw, fh } = this.free()
    cam.fov = (2 * Math.atan(Math.tan((this.camera.fov * Math.PI) / 360) * (fh / this.H)) * 180) / Math.PI
    cam.aspect = fw / fh; cam.updateProjectionMatrix()
    // The corners of what must be visible: every platform, or the one that is looked at, and what stands tall at the back
    const plates = this.where === 'all' && this.plan ? this.plan.plates : [{ x: x - w / 2, z: z - d / 2, w, d }]
    const points = [[x, up, z - d / 2], ...plates.flatMap((p) => [[p.x, 0, p.z], [p.x + p.w, 0, p.z], [p.x, 0, p.z + p.d], [p.x + p.w, 0, p.z + p.d]])]
    const to = new THREE.Vector3(x, 0, z), box = () => {
      let a = 9, b = -9, c = 9, e = -9
      for (const [px, py, pz] of points) { v.set(px, py, pz).project(cam); a = Math.min(a, v.x); b = Math.max(b, v.x); c = Math.min(c, v.y); e = Math.max(e, v.y) }
      return [a, b, c, e]
    }
    const fits = (dist) => {
      to.z = z
      let b
      for (let i = 0; i < 7; i++) { // centre it from top to bottom, then look at the size
        cam.position.set(to.x, dist * Math.sin(angle), to.z + dist * Math.cos(angle)); cam.lookAt(to); cam.updateMatrixWorld()
        b = box()
        to.z -= ((((b[2] + b[3]) / 2) * dist * Math.tan((cam.fov * Math.PI) / 360)) / Math.sin(angle)) * 0.8
      }
      return cam.position.z > z + d / 2 + 1 && b[1] - b[0] < 1.95 && b[3] - b[2] < 1.92
    }
    let near = 6, far = 1500
    for (let i = 0; i < 22; i++) { const dist = (near + far) / 2; if (fits(dist)) far = dist; else near = dist }
    fits(far)
    const eye = new THREE.Vector3(to.x, far * Math.sin(angle), to.z + far * Math.cos(angle))
    if (!smooth || this.calm) { this.controls.target.copy(to); this.camera.position.copy(eye); this.controls.update(); this.poke(300); return }
    this.moved = performance.now()
    this.tween = { at: this.moved, ms, from: this.camera.position.clone(), to: eye, tf: this.controls.target.clone(), tt: to }
    this.poke(1700)
  }

  /** The part of the picture that no panel covers */
  free() {
    const i = this.inset || { left: 0, right: 0, top: 0, bottom: 0 }
    return { fw: Math.max(200, this.W - i.left - i.right), fh: Math.max(160, this.H - i.top - i.bottom), dx: (i.right - i.left) / 2, dy: (i.bottom - i.top) / 2 }
  }

  /** Moves the middle of the picture to the middle of the free part. */
  aim() { const { dx, dy } = this.free(); this.camera.setViewOffset(this.W, this.H, dx, dy, this.W, this.H) }

  setInset(i) { if (JSON.stringify(i) === JSON.stringify(this.inset)) return; this.inset = i; this.aim(); if (this.fitted && this.follow && !this.tween) this.fit(...this.fitted.slice(0, 4), false, this.fitted[4]) }

  resize() {
    const w = this.W = Math.max(1, this.box.clientWidth), h = this.H = Math.max(1, this.box.clientHeight)
    this.renderer.setSize(w, h, false)
    this.camera.aspect = w / h; this.aim()
    if (this.fitted) this.fit(...this.fitted.slice(0, 4), false, this.fitted[4])
    this.poke()
  }

  links(now) {
    const o = this.dummy ||= new THREE.Object3D(), from = this.hub.position, col = new THREE.Color(), up = new THREE.Vector3(0, 1, 0), dir = new THREE.Vector3(), to = new THREE.Vector3()
    let i = 0, k = 0
    for (const [id, a] of this.active) {
      const s = this.plan?.spots.get(id)
      if (!s) continue
      const age = (now - a.born) / 1000, grow = this.calm ? 1 : ease(Math.min(1, age / 0.6))
      to.set(s.x, (s.h || 1) + 0.15, s.z); dir.subVectors(to, from)
      const len = dir.length()
      col.set(a.job === 'PATCH' ? '#f2c14e' : COLOR.live)
      o.position.copy(from); o.quaternion.setFromUnitVectors(up, dir.normalize()); o.scale.set(0.045, len * grow, 0.045); o.updateMatrix()
      this.beams.setMatrixAt(i, o.matrix); this.beams.setColorAt(i, col)
      const pulse = this.calm ? 0.5 : (age * 0.9) % 1
      o.quaternion.identity(); o.position.set(s.x, 0.03, s.z); o.scale.setScalar(1 + pulse * 0.9); o.updateMatrix()
      this.halos.setMatrixAt(i, o.matrix); this.halos.setColorAt(i, col.clone().multiplyScalar(1 - pulse * 0.85))
      if (grow >= 1 && !this.calm) for (let q = 0; q < 3; q++) {
        const t = (age * 0.55 + q / 3 + id * 0.13) % 1, back = q === 1
        o.position.copy(from).addScaledVector(dir, len * (back ? 1 - t : t)); o.scale.setScalar(back ? 0.7 : 1); o.updateMatrix()
        this.packets.setMatrixAt(k, o.matrix); this.packets.setColorAt(k++, col)
      }
      i++
    }
    this.beams.count = this.halos.count = i; this.packets.count = k
    for (const m of [this.beams, this.halos, this.packets]) { m.instanceMatrix.needsUpdate = true; if (m.instanceColor) m.instanceColor.needsUpdate = true }
  }

  /** Name and current step beside the servers we are connected to; the newest first, never on top of each other. */
  tagsNow() {
    const v = new THREE.Vector3(), used = [], inset = this.inset || { left: 0, right: 0, top: 0, bottom: 0 }
    let n = 0
    for (const [id, a] of [...this.active].reverse()) {
      if (n >= MAX_TAGS) break
      const s = this.plan?.spots.get(id)
      if (!s) continue
      v.set(s.x, (s.h || 1) + 0.6, s.z).project(this.camera)
      const x = ((v.x + 1) / 2) * this.W, y = ((1 - v.y) / 2) * this.H
      if (v.z > 1 || x < inset.left || x > this.W - inset.right - 60 || y < inset.top + 30 || y > this.H - inset.bottom) continue
      if (used.some(([ux, uy]) => Math.abs(ux - x) < 176 && Math.abs(uy - y) < 40)) continue
      used.push([x, y])
      const d = this.tags[n++], text = `${a.hostname || a.ip}\n${a.step}`
      if (d.dataset.t !== text) { d.dataset.t = text; d.replaceChildren(Object.assign(document.createElement('b'), { textContent: a.hostname || a.ip }), Object.assign(document.createElement('span'), { textContent: a.step })) }
      d.hidden = false; d.style.transform = `translate(${Math.round(x)}px, ${Math.round(y)}px) translate(-50%, -100%)`
    }
    for (; n < MAX_TAGS; n++) this.tags[n].hidden = true
  }

  frame(now) {
    if (this.dead) return
    this.raf = requestAnimationFrame(this.frame)
    const busy = this.active.size > 0 || this.tween || now < this.wake
    if (!busy && now - this.lastDraw < 1000) return // nothing moves: one picture per second is enough
    if (this.active.size > 0 && !this.tween && now >= this.wake && now - this.lastDraw < 30) return // about 30 pictures per second while connected
    if (this.tween) {
      const t = Math.min(1, (now - this.tween.at) / this.tween.ms), e = t < 0.5 ? 4 * t ** 3 : 1 - (-2 * t + 2) ** 3 / 2
      this.camera.position.lerpVectors(this.tween.from, this.tween.to, e); this.controls.target.lerpVectors(this.tween.tf, this.tween.tt, e)
      if (t >= 1) this.tween = null
    }
    this.controls.update(); this.keepOver()
    if (this.pointer && (this.pointed || this.tween)) { this.pointed = false; const vm = this.at(this.pointer[0], this.pointer[1]); if (vm !== this.hovered) this.repaint = true; if (vm || this.hovered) this.setHover(vm, this.pointer[2], this.pointer[3]); if (!vm && this.nameAt(this.pointer[0], this.pointer[1])) this.renderer.domElement.style.cursor = 'pointer'; else if (!vm) this.renderer.domElement.style.cursor = 'grab' }
    if (this.repaint || this.growing || this.flashes.size) { this.repaint = false; this.growing = this.paint(now); if (this.growing) this.poke(80) }
    this.links(now)
    if (this.active.size && !this.calm) { this.rings[0].rotation.z = now / 1400; this.rings[1].rotation.x = Math.PI / 2 + Math.sin(now / 1700) * 0.35; this.rings[2].rotation.y = Math.sin(now / 1300) * 0.4 }
    const start = performance.now()
    this.renderer.render(this.scene, this.camera)
    this.tagsNow()
    // Slow graphics (a remote desktop, for example): draw fewer pixels
    if (busy && now - this.lastDraw > 90 && performance.now() - start > 45 && this.ratio > 0.75) { this.slow = (this.slow || 0) + 1; if (this.slow > 5) { this.slow = 0; this.ratio *= 0.75; this.renderer.setPixelRatio(this.ratio); this.resize() } }
    this.lastDraw = now
  }

  dispose() {
    this.dead = true
    cancelAnimationFrame(this.raf); this.watch.disconnect(); this.controls.dispose()
    this.box.removeEventListener('wheel', this.wheel, { capture: true })
    Object.entries(this.on).forEach(([k, f]) => this.renderer.domElement.removeEventListener(k, f))
    this.clear(this.scene); this.tagBox.replaceChildren(); this.renderer.dispose(); this.renderer.domElement.remove()
  }
}
