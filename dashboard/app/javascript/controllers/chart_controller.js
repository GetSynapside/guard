import { Controller } from "@hotwired/stimulus"

const SVG_NS = "http://www.w3.org/2000/svg"
const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]

let sharedTooltip = null

function getTooltip() {
  if (sharedTooltip && document.body.contains(sharedTooltip)) return sharedTooltip
  sharedTooltip = document.createElement("div")
  sharedTooltip.className = "fixed z-50 pointer-events-none hidden px-3 py-2 rounded-lg bg-base-100/95 backdrop-blur-md border border-primary/40 shadow-2xl text-xs font-mono text-base-content transition-opacity duration-75"
  sharedTooltip.style.maxWidth = "280px"
  document.body.appendChild(sharedTooltip)
  return sharedTooltip
}

function hideTooltip() {
  if (sharedTooltip) sharedTooltip.classList.add("hidden")
}

function showTooltip(event, html) {
  const tip = getTooltip()
  tip.innerHTML = html
  tip.classList.remove("hidden")
  const pad = 14
  const rect = tip.getBoundingClientRect()
  let x = event.clientX + pad
  let y = event.clientY - rect.height - 10
  if (x + rect.width > window.innerWidth - 10) x = event.clientX - rect.width - pad
  if (x < 10) x = 10
  if (y < 10) y = event.clientY + pad
  tip.style.left = `${x}px`
  tip.style.top = `${y}px`
}

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag)
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v))
  }
  return el
}

function fmtNum(n) {
  const num = Number(n || 0)
  return Number.isFinite(num) ? num.toLocaleString("en-US") : "0"
}

function fmtTs(raw, short = false) {
  if (!raw) return ""
  const d = new Date(raw)
  if (Number.isNaN(d.getTime())) return String(raw)
  if (short) {
    return d.toISOString().slice(11, 16)
  }
  const mon = d.toLocaleString("en-US", { month: "short", timeZone: "UTC" })
  const day = String(d.getUTCDate()).padStart(2, "0")
  const hhmm = d.toISOString().slice(11, 16)
  return `${mon} ${day}, ${hhmm} UTC`
}

function cssVar(name, fallback) {
  const val = getComputedStyle(document.documentElement).getPropertyValue(name).trim()
  return val || fallback
}

// Reusable zero-dependency, theme-aware SVG chart controller for Synapside Guard.
// Modes: "sparkline", "timeseries", "heatmap", "donut"
export default class extends Controller {
  static targets = ["canvas"]
  static values = {
    mode: { type: String, default: "sparkline" },
    series: { type: Array, default: [] },
    metric: { type: String, default: "total" },
    label: { type: String, default: "Requests" },
    color: { type: String, default: "primary" },
    height: { type: Number, default: 240 },
    zoomUrl: { type: String, default: "" },
    filterUrl: { type: String, default: "" },
    filterParam: { type: String, default: "" },
    showLatency: { type: Boolean, default: true }
  }

  connect() {
    this.hiddenSeries = new Set()
    this.renderTarget = this.hasCanvasTarget ? this.canvasTarget : this.element
    this.render()
    this.resizeObserver = new ResizeObserver(() => this.render())
    this.resizeObserver.observe(this.renderTarget)
    this.renderTarget.addEventListener("mouseleave", hideTooltip)
  }

  disconnect() {
    if (this.resizeObserver) this.resizeObserver.disconnect()
    if (this.renderTarget) this.renderTarget.removeEventListener("mouseleave", hideTooltip)
    hideTooltip()
  }

  toggleSeries(event) {
    const key = event.currentTarget.dataset.seriesKey
    if (!key) return
    if (this.hiddenSeries.has(key)) {
      this.hiddenSeries.delete(key)
      event.currentTarget.classList.remove("opacity-40")
    } else {
      this.hiddenSeries.add(key)
      event.currentTarget.classList.add("opacity-40")
    }
    this.render()
  }

  colorToken(name) {
    switch (name) {
      case "secondary": return cssVar("--color-secondary", "#06b6d4")
      case "accent": return cssVar("--color-accent", "#a3e635")
      case "success": return cssVar("--color-success", "#22c55e")
      case "warning": return cssVar("--color-warning", "#f59e0b")
      case "error": return cssVar("--color-error", "#ef4444")
      case "info": return cssVar("--color-info", "#3b82f6")
      default: return cssVar("--color-primary", "#4ade80")
    }
  }

  render() {
    const data = Array.isArray(this.seriesValue) ? this.seriesValue : []
    const host = this.renderTarget || this.element
    host.innerHTML = ""

    switch (this.modeValue) {
      case "sparkline":
        this.renderSparkline(data, host)
        break
      case "timeseries":
        this.renderTimeseries(data, host)
        break
      case "heatmap":
        this.renderHeatmap(data, host)
        break
      case "donut":
        this.renderDonut(data, host)
        break
    }
  }

  // ── 1. Real Interactive KPI Sparkline ──────────────────────────────────────
  renderSparkline(data, host) {
    const width = Math.max(host.clientWidth || 180, 120)
    const height = this.heightValue || 36
    const svg = svgEl("svg", {
      viewBox: `0 0 ${width} ${height}`,
      width: "100%",
      height: height,
      role: "img",
      "aria-label": `${this.labelValue} trend`,
      class: "overflow-visible select-none"
    })

    if (data.length === 0) {
      const line = svgEl("line", {
        x1: 0, y1: height - 3, x2: width, y2: height - 3,
        stroke: cssVar("--color-base-300", "#334155"),
        "stroke-width": 2,
        "stroke-dasharray": "4 4"
      })
      svg.appendChild(line)
      host.appendChild(svg)
      return
    }

    const metric = this.metricValue
    const values = data.map(d => Number(d[metric] || 0))
    const maxVal = Math.max(...values, 0)
    const primaryCol = this.colorToken(this.colorValue)
    const mutedCol = cssVar("--color-base-300", "#334155")
    const gap = Math.max(2, Math.min(4, width / (data.length * 6)))
    const barW = Math.max(2, (width - gap * (data.length - 1)) / data.length)

    data.forEach((d, idx) => {
      const v = values[idx]
      const x = idx * (barW + gap)
      const h = maxVal > 0 ? Math.max(v > 0 ? 4 : 2, (v / maxVal) * (height - 4)) : 2
      const y = height - h
      const isLast = idx === data.length - 1

      // Invisible wide hit target for smooth hover
      const hit = svgEl("rect", {
        x: x - gap / 2, y: 0, width: barW + gap, height: height,
        fill: "transparent", class: "cursor-crosshair"
      })

      const bar = svgEl("rect", {
        x: x, y: y, width: barW, height: h, rx: 2,
        fill: v === 0 ? mutedCol : (isLast ? primaryCol : primaryCol),
        opacity: v === 0 ? "0.45" : (isLast ? "1" : "0.62"),
        class: "transition-opacity duration-100"
      })

      const buildTip = () => {
        const lines = [
          `<div class="text-primary font-semibold mb-1">${fmtTs(d.ts)}</div>`,
          `<div class="flex justify-between gap-4"><span>${this.labelValue}</span><span class="font-bold">${fmtNum(v)}</span></div>`
        ]
        if (metric === "total" && d.blocked !== undefined) {
          lines.push(`<div class="flex justify-between gap-4 text-base-content/75"><span>Allowed</span><span>${fmtNum(d.allowed)}</span></div>`)
          lines.push(`<div class="flex justify-between gap-4 text-secondary"><span>Blocked</span><span>${fmtNum(d.blocked)}</span></div>`)
          if (d.avg_dur_ms > 0) {
            lines.push(`<div class="flex justify-between gap-4 text-base-content/75"><span>Latency</span><span>${d.avg_dur_ms}ms</span></div>`)
          }
        } else if (metric === "blocked" && d.total > 0) {
          const pct = ((Number(d.blocked || 0) / Number(d.total)) * 100).toFixed(1)
          lines.push(`<div class="flex justify-between gap-4 text-base-content/75"><span>Drop rate</span><span>${pct}%</span></div>`)
        } else if (metric === "bans_created") {
          lines.push(`<div class="flex justify-between gap-4 text-base-content/75"><span>Shadow hits</span><span>${fmtNum(d.shadow_hits)}</span></div>`)
        } else if (metric === "unique_ips") {
          lines.push(`<div class="flex justify-between gap-4 text-base-content/75"><span>Latency</span><span>${d.avg_dur_ms || 0}ms</span></div>`)
        }
        return lines.join("")
      }

      hit.addEventListener("mouseenter", (e) => {
        bar.setAttribute("opacity", "1")
        bar.setAttribute("fill", primaryCol)
        showTooltip(e, buildTip())
      })
      hit.addEventListener("mousemove", (e) => showTooltip(e, buildTip()))
      hit.addEventListener("mouseleave", () => {
        bar.setAttribute("opacity", v === 0 ? "0.45" : (isLast ? "1" : "0.62"))
        bar.setAttribute("fill", v === 0 ? mutedCol : primaryCol)
        hideTooltip()
      })

      svg.appendChild(bar)
      svg.appendChild(hit)
    })

    host.appendChild(svg)
  }

  // ── 2. Hero Stacked Time-Series + Latency Line + Drag-to-Zoom ─────────────
  renderTimeseries(data, host) {
    const width = Math.max(host.clientWidth || 720, 300)
    const height = this.heightValue || 260
    const padL = 48
    const padR = this.showLatencyValue ? 46 : 16
    const padT = 16
    const padB = 30
    const plotW = Math.max(width - padL - padR, 40)
    const plotH = Math.max(height - padT - padB, 40)

    const svg = svgEl("svg", {
      viewBox: `0 0 ${width} ${height}`,
      width: "100%",
      height: height,
      role: "img",
      "aria-label": "Traffic time-series chart",
      class: "select-none"
    })

    const gridCol = cssVar("--color-base-300", "#334155")
    const textCol = cssVar("--color-base-content", "#e2e8f0")
    const primaryCol = this.colorToken("primary")
    const secondaryCol = this.colorToken("secondary")
    const accentCol = this.colorToken("accent")
    const errorCol = this.colorToken("error")

    const showAllowed = !this.hiddenSeries.has("allowed")
    const showBlocked = !this.hiddenSeries.has("blocked")
    const showLatency = this.showLatencyValue && !this.hiddenSeries.has("latency")

    if (data.length === 0) {
      const msg = svgEl("text", {
        x: width / 2, y: height / 2, "text-anchor": "middle",
        fill: textCol, opacity: "0.55", "font-size": 13, "font-family": "monospace"
      })
      msg.textContent = "No telemetry buckets recorded for this window"
      svg.appendChild(msg)
      host.appendChild(svg)
      return
    }

    const totals = data.map(d => (showAllowed ? Number(d.allowed || 0) : 0) + (showBlocked ? Number(d.blocked || 0) : 0))
    const maxReq = Math.max(...totals, 1)
    const maxLat = Math.max(...data.map(d => Number(d.avg_dur_ms || 0)), 10)

    // Horizontal gridlines & Y-axis labels
    const yTicks = 4
    for (let i = 0; i <= yTicks; i++) {
      const ratio = i / yTicks
      const y = padT + plotH - ratio * plotH
      svg.appendChild(svgEl("line", {
        x1: padL, y1: y, x2: padL + plotW, y2: y,
        stroke: gridCol, "stroke-width": 1, "stroke-dasharray": i === 0 ? "none" : "3 4", opacity: "0.55"
      }))
      const lbl = svgEl("text", {
        x: padL - 8, y: y + 4, "text-anchor": "end",
        fill: textCol, opacity: "0.65", "font-size": 10, "font-family": "monospace"
      })
      lbl.textContent = fmtNum(Math.round(ratio * maxReq))
      svg.appendChild(lbl)

      if (showLatency) {
        const latLbl = svgEl("text", {
          x: padL + plotW + 8, y: y + 4, "text-anchor": "start",
          fill: accentCol, opacity: "0.8", "font-size": 10, "font-family": "monospace"
        })
        latLbl.textContent = `${Math.round(ratio * maxLat)}ms`
        svg.appendChild(latLbl)
      }
    }

    const step = plotW / data.length
    const barW = Math.max(3, Math.min(28, step * 0.68))

    // Stacked Bars + Ban markers
    data.forEach((d, idx) => {
      const cx = padL + idx * step + step / 2
      const bx = cx - barW / 2
      const allowed = showAllowed ? Number(d.allowed || 0) : 0
      const blocked = showBlocked ? Number(d.blocked || 0) : 0

      let currentTop = padT + plotH
      if (allowed > 0) {
        const h = Math.max(2, (allowed / maxReq) * plotH)
        currentTop -= h
        svg.appendChild(svgEl("rect", {
          x: bx, y: currentTop, width: barW, height: h, rx: 1.5,
          fill: primaryCol, opacity: "0.78"
        }))
      }
      if (blocked > 0) {
        const h = Math.max(2, (blocked / maxReq) * plotH)
        currentTop -= h
        svg.appendChild(svgEl("rect", {
          x: bx, y: currentTop, width: barW, height: h, rx: 1.5,
          fill: secondaryCol, opacity: "0.95"
        }))
      }
      if (Number(d.bans_created || 0) > 0) {
        svg.appendChild(svgEl("circle", {
          cx: cx, cy: Math.max(padT + 5, currentTop - 6), r: 3.5,
          fill: errorCol, stroke: cssVar("--color-base-100", "#0f172a"), "stroke-width": 1.2
        }))
      }

      // X-axis tick labels
      const every = Math.max(1, Math.ceil(data.length / 8))
      if (idx % every === 0 || idx === data.length - 1) {
        const tx = svgEl("text", {
          x: cx, y: height - 8, "text-anchor": "middle",
          fill: textCol, opacity: "0.65", "font-size": 10, "font-family": "monospace"
        })
        tx.textContent = fmtTs(d.ts, true)
        svg.appendChild(tx)
      }
    })

    // Latency overlay polyline
    if (showLatency && data.some(d => Number(d.avg_dur_ms || 0) > 0)) {
      const pts = data.map((d, idx) => {
        const x = padL + idx * step + step / 2
        const y = padT + plotH - (Number(d.avg_dur_ms || 0) / maxLat) * plotH
        return `${x.toFixed(1)},${y.toFixed(1)}`
      }).join(" ")
      svg.appendChild(svgEl("polyline", {
        points: pts, fill: "none", stroke: accentCol, "stroke-width": 2,
        "stroke-linejoin": "round", "stroke-linecap": "round", opacity: "0.9"
      }))
    }

    // Crosshair & drag-to-zoom overlay
    const crosshair = svgEl("line", {
      x1: padL, y1: padT, x2: padL, y2: padT + plotH,
      stroke: primaryCol, "stroke-width": 1, "stroke-dasharray": "2 2",
      visibility: "hidden"
    })
    const zoomRect = svgEl("rect", {
      x: padL, y: padT, width: 0, height: plotH,
      fill: primaryCol, opacity: "0.18", visibility: "hidden"
    })
    svg.appendChild(zoomRect)
    svg.appendChild(crosshair)

    const overlay = svgEl("rect", {
      x: padL, y: padT, width: plotW, height: plotH,
      fill: "transparent", class: "cursor-crosshair"
    })

    let dragStartIdx = null

    const idxFromEvent = (e) => {
      const rect = svg.getBoundingClientRect()
      const relX = ((e.clientX - rect.left) / rect.width) * width - padL
      return Math.max(0, Math.min(data.length - 1, Math.floor(relX / step)))
    }

    overlay.addEventListener("mousedown", (e) => {
      if (!this.zoomUrlValue) return
      dragStartIdx = idxFromEvent(e)
      zoomRect.setAttribute("visibility", "visible")
      zoomRect.setAttribute("x", padL + dragStartIdx * step)
      zoomRect.setAttribute("width", step)
    })

    overlay.addEventListener("mousemove", (e) => {
      const idx = idxFromEvent(e)
      const d = data[idx]
      const cx = padL + idx * step + step / 2
      crosshair.setAttribute("x1", cx)
      crosshair.setAttribute("x2", cx)
      crosshair.setAttribute("visibility", "visible")

      if (dragStartIdx !== null) {
        const a = Math.min(dragStartIdx, idx)
        const b = Math.max(dragStartIdx, idx)
        zoomRect.setAttribute("x", padL + a * step)
        zoomRect.setAttribute("width", (b - a + 1) * step)
      }

      const dropPct = Number(d.total || 0) > 0 ? ((Number(d.blocked || 0) / Number(d.total)) * 100).toFixed(1) : "0.0"
      const html = [
        `<div class="text-primary font-semibold border-b border-base-300 pb-1 mb-1.5">${fmtTs(d.ts)}</div>`,
        `<div class="flex justify-between gap-4"><span>Total</span><span class="font-bold">${fmtNum(d.total)}</span></div>`,
        `<div class="flex justify-between gap-4"><span class="text-primary">Allowed</span><span>${fmtNum(d.allowed)}</span></div>`,
        `<div class="flex justify-between gap-4"><span class="text-secondary">Blocked (${dropPct}%)</span><span class="font-semibold">${fmtNum(d.blocked)}</span></div>`,
        `<div class="flex justify-between gap-4 text-base-content/75"><span>4xx / 5xx</span><span>${fmtNum(d.status_4xx)} / ${fmtNum(d.status_5xx)}</span></div>`,
        `<div class="flex justify-between gap-4 text-base-content/75"><span>Avg Latency</span><span>${d.avg_dur_ms || 0}ms</span></div>`,
        `<div class="flex justify-between gap-4 text-base-content/75"><span>Unique IPs</span><span>${fmtNum(d.unique_ips)}</span></div>`,
        Number(d.bans_created || 0) > 0 ? `<div class="flex justify-between gap-4 text-error font-semibold mt-0.5"><span>Bans Created</span><span>+${fmtNum(d.bans_created)}</span></div>` : "",
        this.zoomUrlValue ? `<div class="text-[10px] text-base-content/55 mt-1.5 pt-1 border-t border-base-300/60">Drag to zoom into range</div>` : ""
      ].join("")
      showTooltip(e, html)
    })

    const finishDrag = (e) => {
      if (dragStartIdx === null) return
      const endIdx = idxFromEvent(e)
      const a = Math.min(dragStartIdx, endIdx)
      const b = Math.max(dragStartIdx, endIdx)
      dragStartIdx = null
      zoomRect.setAttribute("visibility", "hidden")
      if (b > a && this.zoomUrlValue) {
        const fromIso = new Date(data[a].ts).toISOString()
        const toIso = new Date(new Date(data[b].ts).getTime() + 3600 * 1000).toISOString()
        const sep = this.zoomUrlValue.includes("?") ? "&" : "?"
        window.location.href = `${this.zoomUrlValue}${sep}from=${encodeURIComponent(fromIso)}&to=${encodeURIComponent(toIso)}`
      }
    }

    overlay.addEventListener("mouseup", finishDrag)
    overlay.addEventListener("mouseleave", () => {
      dragStartIdx = null
      crosshair.setAttribute("visibility", "hidden")
      zoomRect.setAttribute("visibility", "hidden")
      hideTooltip()
    })

    svg.appendChild(overlay)
    host.appendChild(svg)
  }

  // ── 3. Day-of-Week × Hour UTC Heatmap ──────────────────────────────────────
  renderHeatmap(data, host) {
    const map = new Map()
    let maxVal = 0
    for (const c of data) {
      const k = `${c.day_of_week}-${c.hour}`
      map.set(k, c)
      if (Number(c.total || 0) > maxVal) maxVal = Number(c.total)
    }

    const width = Math.max(host.clientWidth || 640, 320)
    const padL = 38
    const padT = 18
    const cellW = Math.max(8, (width - padL - 6) / 24)
    const cellH = 22
    const height = padT + DAYS.length * (cellH + 3) + 6

    const svg = svgEl("svg", {
      viewBox: `0 0 ${width} ${height}`,
      width: "100%",
      height: height,
      role: "img",
      "aria-label": "Traffic intensity heatmap"
    })

    const primaryCol = this.colorToken("primary")
    const emptyCol = cssVar("--color-base-200", "#1e293b")
    const textCol = cssVar("--color-base-content", "#e2e8f0")

    for (let h = 0; h < 24; h += 3) {
      const lbl = svgEl("text", {
        x: padL + h * cellW + cellW / 2, y: 12, "text-anchor": "middle",
        fill: textCol, opacity: "0.6", "font-size": 9, "font-family": "monospace"
      })
      lbl.textContent = `${String(h).padStart(2, "0")}h`
      svg.appendChild(lbl)
    }

    DAYS.forEach((dayLabel, dow) => {
      const y = padT + dow * (cellH + 3)
      const lbl = svgEl("text", {
        x: padL - 6, y: y + cellH / 2 + 3, "text-anchor": "end",
        fill: textCol, opacity: "0.7", "font-size": 10, "font-family": "monospace"
      })
      lbl.textContent = dayLabel
      svg.appendChild(lbl)

      for (let h = 0; h < 24; h++) {
        const cell = map.get(`${dow}-${h}`) || { total: 0, blocked: 0 }
        const val = Number(cell.total || 0)
        const ratio = maxVal > 0 ? val / maxVal : 0
        const rect = svgEl("rect", {
          x: padL + h * cellW + 1, y: y, width: cellW - 2, height: cellH, rx: 3,
          fill: val > 0 ? primaryCol : emptyCol,
          opacity: val > 0 ? (0.18 + ratio * 0.82).toFixed(2) : "0.75",
          class: "cursor-pointer transition-opacity"
        })
        const tip = () => {
          const blk = Number(cell.blocked || 0)
          const pct = val > 0 ? ((blk / val) * 100).toFixed(1) : "0.0"
          return [
            `<div class="text-primary font-semibold mb-1">${dayLabel} ${String(h).padStart(2, "0")}:00 UTC</div>`,
            `<div class="flex justify-between gap-4"><span>Requests</span><span class="font-bold">${fmtNum(val)}</span></div>`,
            `<div class="flex justify-between gap-4 text-secondary"><span>Blocked</span><span>${fmtNum(blk)} (${pct}%)</span></div>`
          ].join("")
        }
        rect.addEventListener("mouseenter", (e) => showTooltip(e, tip()))
        rect.addEventListener("mousemove", (e) => showTooltip(e, tip()))
        rect.addEventListener("mouseleave", hideTooltip)
        svg.appendChild(rect)
      }
    })

    host.appendChild(svg)
  }

  // ── 4. Interactive Segmented Donut ─────────────────────────────────────────
  renderDonut(data, host) {
    const clean = data.filter(d => Number(d.total || 0) > 0)
    const size = this.heightValue || 168
    const r = size * 0.36
    const strokeW = size * 0.13
    const cx = size / 2
    const cy = size / 2
    const circ = 2 * Math.PI * r
    const palette = ["primary", "secondary", "accent", "warning", "error", "info"]

    const svg = svgEl("svg", {
      viewBox: `0 0 ${size} ${size}`,
      width: size,
      height: size,
      role: "img",
      "aria-label": `${this.labelValue} breakdown`,
      class: "shrink-0"
    })

    const total = clean.reduce((s, d) => s + Number(d.total || 0), 0)
    if (total === 0) {
      svg.appendChild(svgEl("circle", {
        cx, cy, r, fill: "none", stroke: cssVar("--color-base-300", "#334155"), "stroke-width": strokeW
      }))
      const t = svgEl("text", {
        x: cx, y: cy + 4, "text-anchor": "middle",
        fill: cssVar("--color-base-content", "#e2e8f0"), opacity: "0.6", "font-size": 12, "font-family": "monospace"
      })
      t.textContent = "0"
      svg.appendChild(t)
      host.appendChild(svg)
      return
    }

    let offset = 0
    clean.forEach((d, idx) => {
      const val = Number(d.total || 0)
      const frac = val / total
      const dash = frac * circ
      const col = this.colorToken(d.color || palette[idx % palette.length])
      const seg = svgEl("circle", {
        cx, cy, r, fill: "none", stroke: col, "stroke-width": strokeW,
        "stroke-dasharray": `${dash} ${circ - dash}`,
        "stroke-dashoffset": -offset,
        transform: `rotate(-90 ${cx} ${cy})`,
        class: "cursor-pointer transition-all duration-150"
      })
      const pct = (frac * 100).toFixed(1)
      const tip = () => [
        `<div class="font-semibold mb-1" style="color:${col}">${d.label || d.key}</div>`,
        `<div class="flex justify-between gap-4"><span>Count</span><span class="font-bold">${fmtNum(val)}</span></div>`,
        `<div class="flex justify-between gap-4 text-base-content/75"><span>Share</span><span>${pct}%</span></div>`
      ].join("")
      seg.addEventListener("mouseenter", (e) => {
        seg.setAttribute("stroke-width", strokeW + 4)
        showTooltip(e, tip())
      })
      seg.addEventListener("mousemove", (e) => showTooltip(e, tip()))
      seg.addEventListener("mouseleave", () => {
        seg.setAttribute("stroke-width", strokeW)
        hideTooltip()
      })
      if (this.filterUrlValue && this.filterParamValue && d.key) {
        seg.addEventListener("click", () => {
          const sep = this.filterUrlValue.includes("?") ? "&" : "?"
          window.location.href = `${this.filterUrlValue}${sep}${this.filterParamValue}=${encodeURIComponent(d.key)}`
        })
      }
      svg.appendChild(seg)
      offset += dash
    })

    const centerVal = svgEl("text", {
      x: cx, y: cy + 2, "text-anchor": "middle",
      fill: cssVar("--color-base-content", "#f8fafc"), "font-size": 16, "font-weight": "700", "font-family": "monospace"
    })
    centerVal.textContent = fmtNum(total)
    const centerLbl = svgEl("text", {
      x: cx, y: cy + 16, "text-anchor": "middle",
      fill: cssVar("--color-base-content", "#f8fafc"), opacity: "0.6", "font-size": 9, "font-family": "monospace"
    })
    centerLbl.textContent = "TOTAL"
    svg.appendChild(centerVal)
    svg.appendChild(centerLbl)

    host.appendChild(svg)
  }
}
