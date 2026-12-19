import { Controller } from "@hotwired/stimulus"

// Safe textContent clipboard copy helper with crisp visual button state feedback.
export default class extends Controller {
  static targets = ["source", "button"]
  static values = {
    copiedLabel: { type: String, default: "Copied" }
  }

  disconnect() {
    if (this.timer) clearTimeout(this.timer)
  }

  async copy() {
    if (!this.hasSourceTarget) return
    const text = (this.sourceTarget.textContent || "").trim()
    if (!text) return

    const originalLabel = this.originalLabel || (this.hasButtonTarget ? this.buttonTarget.textContent.trim() : "Copy")
    this.originalLabel = originalLabel

    let copied = false
    try {
      await navigator.clipboard.writeText(text)
      copied = true
    } catch {
      copied = false
    }

    if (this.hasButtonTarget) {
      const btn = this.buttonTarget
      btn.textContent = copied ? this.copiedLabelValue : "Copy failed"
      btn.classList.toggle("text-success", copied)
      btn.classList.toggle("text-error", !copied)

      clearTimeout(this.timer)
      this.timer = setTimeout(() => {
        btn.textContent = this.originalLabel
        btn.classList.remove("text-success", "text-error")
      }, 1800)
    }
  }
}
