import { Controller } from "@hotwired/stimulus"

// Toggles provider-specific fields in the Alert Channel creation form.
export default class extends Controller {
  static targets = ["channelType", "webhookGroup", "telegramGroup", "hmacGroup", "webhookInput", "botTokenInput", "chatIdInput"]

  connect() {
    this.toggle()
  }

  toggle() {
    const type = this.channelTypeTarget.value
    const isTelegram = type === "telegram"
    const isGenericWebhook = type === "webhook"

    this.webhookGroupTarget.classList.toggle("hidden", isTelegram)
    this.telegramGroupTarget.classList.toggle("hidden", !isTelegram)
    this.hmacGroupTarget.classList.toggle("hidden", !isGenericWebhook)

    this.webhookInputTarget.required = !isTelegram
    this.botTokenInputTarget.required = isTelegram
    this.chatIdInputTarget.required = isTelegram
  }
}
