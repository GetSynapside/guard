import { Controller } from "@hotwired/stimulus"

const ALLOWED_ACCENTS = ["green", "purple", "blue"]

// Toggles DaisyUI dark/light theme and neon accent palette, persisting preferences via cookies for SSR consistency.
export default class extends Controller {
  static targets = ["sunIcon", "moonIcon", "label", "accentOption"]

  connect() {
    this.syncUI(document.documentElement.dataset.theme || "dark")
    this.syncAccentUI(document.documentElement.dataset.accent || "green")
  }

  toggle() {
    const current = document.documentElement.dataset.theme === "light" ? "light" : "dark"
    const next = current === "dark" ? "light" : "dark"
    document.documentElement.dataset.theme = next
    document.cookie = `guard_theme=${next}; Path=/; Max-Age=31536000; SameSite=Lax`
    this.syncUI(next)
  }

  setAccent(event) {
    const accent = event.currentTarget.dataset.accentValue
    if (!ALLOWED_ACCENTS.includes(accent)) return

    document.documentElement.dataset.accent = accent
    document.cookie = `guard_accent=${accent}; Path=/; Max-Age=31536000; SameSite=Lax`
    this.syncAccentUI(accent)
  }

  syncUI(theme) {
    const isLight = theme === "light"
    for (const icon of this.sunIconTargets) {
      icon.classList.toggle("hidden", isLight)
    }
    for (const icon of this.moonIconTargets) {
      icon.classList.toggle("hidden", !isLight)
    }
    for (const lbl of this.labelTargets) {
      lbl.textContent = isLight ? "LIGHT" : "DARK"
    }
  }

  syncAccentUI(accent) {
    const active = ALLOWED_ACCENTS.includes(accent) ? accent : "green"
    for (const btn of this.accentOptionTargets) {
      const isSelected = btn.dataset.accentValue === active
      btn.setAttribute("aria-pressed", isSelected ? "true" : "false")
      btn.classList.toggle("bg-primary/15", isSelected)
      btn.classList.toggle("text-base-content", isSelected)
      btn.classList.toggle("border-primary/50", isSelected)
      btn.classList.toggle("text-base-content/70", !isSelected)
      btn.classList.toggle("border-transparent", !isSelected)
    }
  }
}
