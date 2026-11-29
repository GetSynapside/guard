import { Controller } from "@hotwired/stimulus"

// Opens/closes native <dialog class="modal"> elements (no native confirm/alert).
export default class extends Controller {
  open(event) {
    const targetId = event.currentTarget.dataset.modalTarget
    const dialog = document.getElementById(targetId)
    if (dialog && typeof dialog.showModal === "function") {
      dialog.showModal()
    }
  }
}
