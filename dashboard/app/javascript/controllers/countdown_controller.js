import { Controller } from "@hotwired/stimulus"

// Displays a live MM:SS countdown until an ISO-8601 UTC timestamp using textContent only.
// Optionally disables an attached download target when expired.
export default class extends Controller {
  static targets = ["badge", "download"]
  static values = {
    expiresAt: String
  }

  connect() {
    this.targetMs = Date.parse(this.expiresAtValue)
    if (Number.isNaN(this.targetMs)) return

    this.tick()
    this.timer = setInterval(() => this.tick(), 1000)
  }

  disconnect() {
    if (this.timer) clearInterval(this.timer)
  }

  tick() {
    const badge = this.hasBadgeTarget ? this.badgeTarget : this.element
    const remainingSec = Math.max(0, Math.floor((this.targetMs - Date.now()) / 1000))

    if (remainingSec <= 0) {
      badge.textContent = "Expired"
      badge.classList.remove("badge-success", "badge-warning")
      badge.classList.add("badge-error")

      if (this.hasDownloadTarget) {
        this.downloadTarget.setAttribute("aria-disabled", "true")
        this.downloadTarget.setAttribute("tabindex", "-1")
        this.downloadTarget.classList.add("btn-disabled", "pointer-events-none")
      }

      if (this.timer) {
        clearInterval(this.timer)
        this.timer = null
      }
      return
    }

    const minutes = Math.floor(remainingSec / 60)
    const seconds = String(remainingSec % 60).padStart(2, "0")
    badge.textContent = `${minutes}:${seconds} left`
    if (remainingSec <= 60) {
      badge.classList.remove("badge-success")
      badge.classList.add("badge-warning")
    }
  }
}
