import { Controller } from "@hotwired/stimulus"

const PRESETS_KEY = "guard_analytics_presets_v1"

// Manages saved filter presets (localStorage) and keyboard shortcuts on Analytics pages.
export default class extends Controller {
  static targets = ["advancedPanel", "presetsList", "presetName", "searchInput"]

  connect() {
    this.renderPresets()
    this._onKey = (e) => {
      if (e.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)) {
        if (this.hasSearchInputTarget) {
          e.preventDefault()
          this.searchInputTarget.focus()
        }
      }
    }
    document.addEventListener("keydown", this._onKey)
  }

  disconnect() {
    document.removeEventListener("keydown", this._onKey)
  }

  toggleAdvanced() {
    if (!this.hasAdvancedPanelTarget) return
    this.advancedPanelTarget.classList.toggle("hidden")
  }

  savePreset(event) {
    event.preventDefault()
    const name = this.hasPresetNameTarget ? this.presetNameTarget.value.trim() : ""
    if (!name) return
    const query = window.location.search
    const presets = this.loadPresets().filter(p => p.name !== name)
    presets.unshift({ name, path: window.location.pathname, query })
    localStorage.setItem(PRESETS_KEY, JSON.stringify(presets.slice(0, 12)))
    if (this.hasPresetNameTarget) this.presetNameTarget.value = ""
    this.renderPresets()
  }

  deletePreset(event) {
    const name = event.currentTarget.dataset.presetName
    const presets = this.loadPresets().filter(p => p.name !== name)
    localStorage.setItem(PRESETS_KEY, JSON.stringify(presets))
    this.renderPresets()
  }

  loadPresets() {
    try {
      const raw = localStorage.getItem(PRESETS_KEY)
      const parsed = raw ? JSON.parse(raw) : []
      return Array.isArray(parsed) ? parsed : []
    } catch {
      return []
    }
  }

  renderPresets() {
    if (!this.hasPresetsListTarget) return
    const presets = this.loadPresets()
    this.presetsListTarget.innerHTML = ""
    if (presets.length === 0) {
      const empty = document.createElement("span")
      empty.className = "text-xs font-mono text-base-content/55"
      empty.textContent = "No saved presets yet"
      this.presetsListTarget.appendChild(empty)
      return
    }
    presets.forEach(p => {
      const wrap = document.createElement("div")
      wrap.className = "inline-flex items-center gap-1 px-2 py-0.5 rounded bg-base-200 border border-base-300 text-xs font-mono"
      const a = document.createElement("a")
      a.href = `${p.path}${p.query}`
      a.textContent = p.name
      a.className = "hover:text-primary"
      const btn = document.createElement("button")
      btn.type = "button"
      btn.textContent = "×"
      btn.dataset.presetName = p.name
      btn.className = "text-base-content/50 hover:text-error ml-0.5 cursor-pointer"
      btn.setAttribute("aria-label", `Remove preset ${p.name}`)
      btn.addEventListener("click", (e) => this.deletePreset(e))
      wrap.appendChild(a)
      wrap.appendChild(btn)
      this.presetsListTarget.appendChild(wrap)
    })
  }
}
