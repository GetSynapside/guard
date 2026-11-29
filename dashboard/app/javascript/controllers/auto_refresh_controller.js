import { Controller } from "@hotwired/stimulus"

// Polls a Turbo Frame at a configurable interval without full-page reloads.
export default class extends Controller {
  static values = {
    interval: { type: Number, default: 10000 },
    enabled: { type: Boolean, default: true }
  }

  connect() {
    this.start()
  }

  disconnect() {
    this.stop()
  }

  toggle(event) {
    this.enabledValue = event.target.checked
    if (this.enabledValue) {
      this.start()
    } else {
      this.stop()
    }
  }

  refreshNow() {
    if (!this.element.src) {
      this.element.src = window.location.href
      return
    }
    if (typeof this.element.reload === "function") {
      this.element.reload()
    }
  }

  start() {
    this.stop()
    if (!this.enabledValue) return
    this.timer = setInterval(() => this.refreshNow(), this.intervalValue)
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer)
      this.timer = null
    }
  }
}
