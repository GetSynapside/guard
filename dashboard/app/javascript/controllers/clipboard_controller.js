import { Controller } from "@hotwired/stimulus"

// Safe textContent clipboard copy helper with visual button state feedback.
export default class extends Controller {
  static targets = ["source", "button"]

  disconnect() {
    if (this.timer) clearTimeout(this.timer)
  }

  async copy() {
    if (!this.hasSourceTarget) return
    const text = (this.sourceTarget.textContent || "").trim()
    if (!text) return

    const originalLabel = this.hasButtonTarget ? this.buttonTarget.textContent : "Copy"
    let copied = false
    try {
      await navigator.clipboard.writeText(text)
      copied = true
    } catch {
      copied = false
    }

    if (this.hasButtonTarget) {
      this.buttonTarget.textContent = copied ? "Copied!" : "Copy failed"
      clearTimeout(this.timer)
      this.timer = setTimeout(() => {
        this.buttonTarget.textContent = originalLabel
      }, 2000)
    }
  }
}
