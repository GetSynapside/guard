import { Controller } from "@hotwired/stimulus"

// Polls a Turbo Frame at a configurable interval without full-page reloads.
export default class extends Controller {
  static targets = ["indicator"]
  static values = {
    interval: { type: Number, default: 10000 },
    enabled: { type: Boolean, default: true },
    frameId: { type: String, default: "" }
  }

  connect() {
    this.updateIndicator()
    this.start()
  }

  disconnect() {
    this.stop()
  }

  toggle(event) {
    this.enabledValue = event.target.checked
    this.updateIndicator()
    if (this.enabledValue) {
      this.start()
    } else {
      this.stop()
    }
  }

  targetFrame() {
    if (this.frameIdValue) {
      return document.getElementById(this.frameIdValue)
    }
    return this.element
  }

  refreshNow() {
    const frame = this.targetFrame()
    if (!frame) return
    if (!frame.src) {
      frame.src = window.location.href
      return
    }
    if (typeof frame.reload === "function") {
      frame.reload()
    }
  }

  updateIndicator() {
    if (!this.hasIndicatorTarget) return
    this.indicatorTarget.classList.toggle("status-success", this.enabledValue)
    this.indicatorTarget.classList.toggle("status-neutral", !this.enabledValue)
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
