import { Controller } from "@hotwired/stimulus"

// Opens/closes native <dialog class="modal"> elements safely (no native confirm/alert).
export default class extends Controller {
  connect() {
    this.openAutoDialogs()
    this.boundTurboLoad = () => this.openAutoDialogs()
    document.addEventListener("turbo:load", this.boundTurboLoad)
  }

  disconnect() {
    if (this.boundTurboLoad) {
      document.removeEventListener("turbo:load", this.boundTurboLoad)
    }
  }

  openAutoDialogs() {
    const dialogs = this.element.querySelectorAll('dialog[data-auto-open="true"]')
    for (const dialog of dialogs) {
      if (!dialog.open && typeof dialog.showModal === "function") {
        dialog.showModal()
        dialog.dataset.autoOpen = "false"
      }
    }
  }

  open(event) {
    const targetId = event.currentTarget.dataset.modalTarget
    const dialog = document.getElementById(targetId)
    if (dialog && typeof dialog.showModal === "function") {
      dialog.showModal()
    }
  }

  close(event) {
    const dialog = event.currentTarget.closest("dialog")
    if (dialog && typeof dialog.close === "function") {
      dialog.close()
    }
  }
}
