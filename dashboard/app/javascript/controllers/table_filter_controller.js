import { Controller } from "@hotwired/stimulus"

// Client-side instant search filter over table rows or cards using safe textContent matching.
export default class extends Controller {
  static targets = ["input", "item", "empty"]

  filter() {
    const query = (this.hasInputTarget ? this.inputTarget.value : "").trim().toLowerCase()
    let visibleCount = 0

    for (const item of this.itemTargets) {
      const text = (item.textContent || "").toLowerCase()
      const matches = query === "" || text.includes(query)
      item.classList.toggle("hidden", !matches)
      if (matches) visibleCount += 1
    }

    if (this.hasEmptyTarget) {
      this.emptyTarget.classList.toggle("hidden", visibleCount > 0 || this.itemTargets.length === 0)
    }
  }
}
