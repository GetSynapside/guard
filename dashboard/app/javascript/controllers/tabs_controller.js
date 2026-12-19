import { Controller } from "@hotwired/stimulus"

// Accessible tabbed panel controller with keyboard navigation (ArrowLeft/ArrowRight/Home/End).
export default class extends Controller {
  static targets = ["tab", "panel"]
  static values = {
    active: { type: String, default: "" }
  }

  connect() {
    if (this.activeValue) {
      this.activate(this.activeValue, false)
    }
  }

  select(event) {
    const tabId = event.currentTarget.dataset.tabId
    if (tabId) {
      this.activate(tabId, false)
    }
  }

  keydown(event) {
    const tabs = this.tabTargets
    const index = tabs.indexOf(event.currentTarget)
    if (index === -1) return

    let nextIndex = -1
    if (event.key === "ArrowRight") {
      nextIndex = (index + 1) % tabs.length
    } else if (event.key === "ArrowLeft") {
      nextIndex = (index - 1 + tabs.length) % tabs.length
    } else if (event.key === "Home") {
      nextIndex = 0
    } else if (event.key === "End") {
      nextIndex = tabs.length - 1
    }

    if (nextIndex !== -1) {
      event.preventDefault()
      const nextTab = tabs[nextIndex]
      this.activate(nextTab.dataset.tabId, true)
    }
  }

  selectAgentYaml(event) {
    const agentName = event.currentTarget.dataset.agentName
    this.activate("deploy", false)
    const input = document.getElementById("coolify-agent-id-input")
    if (input && agentName) {
      input.value = agentName
      input.dispatchEvent(new Event("input", { bubbles: true }))
      input.focus()
    }
  }

  activate(tabId, moveFocus = false) {
    this.activeValue = tabId
    for (const tab of this.tabTargets) {
      const selected = tab.dataset.tabId === tabId
      tab.setAttribute("aria-selected", selected ? "true" : "false")
      tab.classList.toggle("tab-active", selected)
      tab.classList.toggle("bg-base-100", selected)
      tab.classList.toggle("text-base-content", selected)
      tab.classList.toggle("text-base-content/60", !selected)
      tab.tabIndex = selected ? 0 : -1
      if (selected && moveFocus) {
        tab.focus()
      }
    }
    for (const panel of this.panelTargets) {
      panel.hidden = panel.dataset.tabId !== tabId
    }
  }
}
