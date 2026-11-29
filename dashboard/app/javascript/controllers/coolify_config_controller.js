import { Controller } from "@hotwired/stimulus"

// Generates sanitized /data/coolify/proxy/dynamic/guard.yml YAML and copies it safely via Clipboard API.
export default class extends Controller {
  static targets = [
    "backendUrl",
    "agentId",
    "apiKey",
    "trustedHeader",
    "trustedPreset",
    "syncInterval",
    "flushInterval",
    "burstLimit",
    "burstWindow",
    "excludePaths",
    "output",
    "copyButton",
    "copyStatus"
  ]

  connect() {
    this.lastCopyMessage = ""
    this.copyTimer = null
    this.render()
  }

  disconnect() {
    if (this.copyTimer) {
      clearTimeout(this.copyTimer)
    }
  }

  render() {
    const backendUrl = this.sanitizeScalar(this.backendUrlTarget.value, "https://guard.yourdomain.com")
    const agentId = this.sanitizeScalar(this.agentIdTarget.value, "coolify-prod-01")
    const apiKey = this.sanitizeScalar(this.apiKeyTarget.value, "tg_live_xxxxxxxxxxxxxxxx")
    const trustedHeader = this.sanitizeScalar(this.trustedHeaderTarget.value, "CF-Connecting-IP")
    const syncInterval = this.sanitizeScalar(this.syncIntervalTarget.value, "5s")
    const flushInterval = this.sanitizeScalar(this.flushIntervalTarget.value, "5s")
    const burstLimit = Math.max(0, parseInt(this.burstLimitTarget.value || "200", 10) || 0)
    const burstWindow = this.sanitizeScalar(this.burstWindowTarget.value, "5s")

    const trustedIPs = this.trustedIPsForPreset(this.trustedPresetTarget.value)
    const excludeList = this.excludePathsTarget.value
      .split(/[\s,]+/)
      .map((item) => this.sanitizeScalar(item, ""))
      .filter((item) => item.length > 0)

    const lines = [
      "# Save to /data/coolify/proxy/dynamic/guard.yml on your Coolify server",
      "# Ensure Traefik static config loads plugin: github.com/getSynapside/guard-bouncer",
      "http:",
      "  middlewares:",
      "    synapsideguard:",
      "      plugin:",
      "        synapsideguard:",
      `          backendURL: "${backendUrl}"`,
      `          apiKey: "${apiKey}"`,
      `          agentID: "${agentId}"`,
      `          syncInterval: "${syncInterval}"`,
      `          flushInterval: "${flushInterval}"`,
      "          failOpen: true",
      `          localBurstLimit: ${burstLimit}`,
      `          localBurstWindow: "${burstWindow}"`,
      `          trustedHeader: "${trustedHeader}"`,
      "          trustedIPs:"
    ]

    for (const cidr of trustedIPs) {
      lines.push(`            - "${cidr}"`)
    }

    if (excludeList.length > 0) {
      lines.push("          burstExcludePaths:")
      for (const path of excludeList) {
        lines.push(`            - "${path}"`)
      }
    }

    this.outputTarget.textContent = lines.join("\n")
  }

  async copy() {
    const text = this.outputTarget.textContent.trim()
    if (!text) return

    let ok = false
    try {
      await navigator.clipboard.writeText(text)
      ok = true
    } catch {
      ok = this.legacyCopy(text)
    }
    this.reportCopy(ok)
  }

  reportCopy(ok) {
    const btn = this.copyButtonTarget
    const status = this.copyStatusTarget
    clearTimeout(this.copyTimer)
    btn.removeAttribute("data-copied")
    btn.removeAttribute("data-failed")

    let message = ok ? "Copied" : "Copy failed"
    if (message === this.lastCopyMessage) {
      message += "\u00A0"
    }
    this.lastCopyMessage = message

    status.textContent = ""
    void btn.offsetWidth
    btn.setAttribute(ok ? "data-copied" : "data-failed", "")
    btn.textContent = ok ? "Copied!" : "Copy failed"
    requestAnimationFrame(() => {
      status.textContent = message
    })

    this.copyTimer = setTimeout(() => {
      btn.removeAttribute("data-copied")
      btn.removeAttribute("data-failed")
      btn.textContent = "Copy YAML"
      status.textContent = ""
    }, 2000)
  }

  legacyCopy(text) {
    const previousFocus = document.activeElement
    const field = Object.assign(document.createElement("textarea"), { value: text })
    field.setAttribute("readonly", "")
    field.style.cssText = "position:fixed;inset-block-start:0;opacity:0"
    document.body.append(field)
    field.select()
    try {
      return document.execCommand("copy")
    } finally {
      field.remove()
      previousFocus?.focus({ preventScroll: true })
    }
  }

  sanitizeScalar(raw, fallback) {
    const cleaned = String(raw || "")
      .replace(/[\u0000-\u001F\u007F]/g, "")
      .trim()
      .replace(/\\/g, "\\\\")
      .replace(/"/g, '\\"')
    return cleaned || fallback
  }

  trustedIPsForPreset(preset) {
    const base = [
      "127.0.0.1/32",
      "10.0.0.0/8",
      "172.16.0.0/12",
      "192.168.0.0/16"
    ]
    if (preset === "cloudflare") {
      return base.concat([
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22"
      ])
    }
    return base
  }
}
