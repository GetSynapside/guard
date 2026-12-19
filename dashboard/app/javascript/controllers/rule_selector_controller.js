import { Controller } from "@hotwired/stimulus"

// Master-detail rule menu controller: shows one rule panel at a time with keyboard navigation and live filtering.
export default class extends Controller {
  static targets = ["tab", "panel", "searchInput", "empty"]
  static values = {
    active: { type: String, default: "" }
  }

  connect() {
    if (this.activeValue) {
      this.activate(this.activeValue, false)
    } else if (this.tabTargets.length > 0) {
      this.activate(this.tabTargets[0].dataset.ruleId, false)
    }
  }

  select(event) {
    const ruleId = event.currentTarget.dataset.ruleId
    if (ruleId) {
      this.activate(ruleId, false)
    }
  }

  keydown(event) {
    const visibleTabs = this.tabTargets.filter((tab) => !tab.classList.contains("hidden"))
    const index = visibleTabs.indexOf(event.currentTarget)
    if (index === -1) return

    let nextIndex = -1
    if (event.key === "ArrowDown" || event.key === "ArrowRight") {
      nextIndex = (index + 1) % visibleTabs.length
    } else if (event.key === "ArrowUp" || event.key === "ArrowLeft") {
      nextIndex = (index - 1 + visibleTabs.length) % visibleTabs.length
    } else if (event.key === "Home") {
      nextIndex = 0
    } else if (event.key === "End") {
      nextIndex = visibleTabs.length - 1
    }

    if (nextIndex !== -1) {
      event.preventDefault()
      const nextTab = visibleTabs[nextIndex]
      this.activate(nextTab.dataset.ruleId, true)
    }
  }

  filter() {
    const query = (this.hasSearchInputTarget ? this.searchInputTarget.value : "").trim().toLowerCase()
    const visibleTabs = []

    for (const tab of this.tabTargets) {
      const text = (tab.dataset.searchText || tab.textContent || "").toLowerCase()
      const matches = query === "" || text.includes(query)
      tab.classList.toggle("hidden", !matches)
      if (matches) visibleTabs.push(tab)
    }

    if (this.hasEmptyTarget) {
      this.emptyTarget.classList.toggle("hidden", visibleTabs.length > 0 || this.tabTargets.length === 0)
    }

    const currentVisible = visibleTabs.some((tab) => tab.dataset.ruleId === this.activeValue)
    if (!currentVisible) {
      if (visibleTabs.length > 0) {
        this.activate(visibleTabs[0].dataset.ruleId, false)
      } else {
        for (const panel of this.panelTargets) {
          panel.hidden = true
        }
      }
    }
  }

  activate(ruleId, moveFocus = false) {
    this.activeValue = ruleId

    for (const tab of this.tabTargets) {
      const selected = tab.dataset.ruleId === ruleId
      tab.setAttribute("aria-selected", selected ? "true" : "false")
      tab.classList.toggle("bg-base-200", selected)
      tab.classList.toggle("text-base-content", selected)
      tab.classList.toggle("font-semibold", selected)
      tab.classList.toggle("text-base-content/75", !selected)
      tab.tabIndex = selected ? 0 : -1
      if (selected && moveFocus) {
        tab.focus()
      }
    }

    for (const panel of this.panelTargets) {
      panel.hidden = panel.dataset.ruleId !== ruleId
    }
  }
}
