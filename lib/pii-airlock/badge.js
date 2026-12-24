// Zero-dependency <claim-lens-badge> open Shadow DOM Web Component
// styled in Obsidian Telemetry (#05070B / #0B1018, Cryo Emerald #10E89F, Alert Crimson #FF2E54, Helios Amber #FFB020).
// Safely guards globalThis.HTMLElement / customElements so importing in Node never crashes.

export const BADGE_TAG_NAME = "claim-lens-badge";

export const BADGE_TOKENS = Object.freeze({
  bgVoid: "#05070B",
  bgSurface: "#0B1018",
  bgElevated: "#101723",
  textPrimary: "#F4F8FC",
  textSecondary: "#94A6BC",
  textMuted: "#5E7087",
  cryoEmerald: "#10E89F",
  alertCrimson: "#FF2E54",
  heliosAmber: "#FFB020",
  orbitalCyan: "#00E5FF",
  hairline: "rgba(148, 179, 214, 0.18)",
  specular: "rgba(210, 232, 255, 0.28)",
});

const STATUS_META = Object.freeze({
  protected: {
    label: "AIRLOCK PROTECTED",
    color: BADGE_TOKENS.cryoEmerald,
    soft: "rgba(16, 232, 159, 0.12)",
    border: "rgba(16, 232, 159, 0.42)",
  },
  verified: {
    label: "CHAIN VERIFIED",
    color: BADGE_TOKENS.cryoEmerald,
    soft: "rgba(16, 232, 159, 0.14)",
    border: "rgba(16, 232, 159, 0.46)",
  },
  blocked: {
    label: "IPI QUARANTINED",
    color: BADGE_TOKENS.alertCrimson,
    soft: "rgba(255, 46, 84, 0.14)",
    border: "rgba(255, 46, 84, 0.46)",
  },
  tampered: {
    label: "TAMPER DETECTED",
    color: BADGE_TOKENS.alertCrimson,
    soft: "rgba(255, 46, 84, 0.16)",
    border: "rgba(255, 46, 84, 0.56)",
  },
  "awaiting-consent": {
    label: "AWAITING CONSENT",
    color: BADGE_TOKENS.heliosAmber,
    soft: "rgba(255, 176, 32, 0.12)",
    border: "rgba(255, 176, 32, 0.42)",
  },
  caution: {
    label: "CONSENT CHECK",
    color: BADGE_TOKENS.heliosAmber,
    soft: "rgba(255, 176, 32, 0.12)",
    border: "rgba(255, 176, 32, 0.42)",
  },
  idle: {
    label: "AIRLOCK READY",
    color: BADGE_TOKENS.textMuted,
    soft: "rgba(94, 112, 135, 0.12)",
    border: "rgba(148, 179, 214, 0.22)",
  },
});

function parseNonNegInt(value, fallback = 0) {
  const n = Number.parseInt(String(value ?? ""), 10);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

/**
 * Pure DOM-free state formatter usable in both browser rendering and Node tests.
 */
export function formatBadgeState(input = {}) {
  const rawStatus = String(input.status || "idle").toLowerCase();
  const status = Object.hasOwn(STATUS_META, rawStatus) ? rawStatus : "idle";
  const theme = String(input.theme || "emerald").toLowerCase() === "cyan" ? "cyan" : "emerald";
  const meta =
    theme === "cyan" && (status === "protected" || status === "verified")
      ? {
          ...STATUS_META[status],
          color: BADGE_TOKENS.orbitalCyan,
          soft: "rgba(0, 229, 255, 0.12)",
          border: "rgba(0, 229, 255, 0.42)",
        }
      : STATUS_META[status];

  const piiMasked = parseNonNegInt(input.piiMasked ?? input.piiMaskedCount, 0);
  const ipiBlocked = parseNonNegInt(input.ipiBlocked ?? input.ipiBlockedCount, 0);
  const rawPiiBytes = parseNonNegInt(input.rawPiiBytes ?? input.piiLeakedBytes, 0);
  const fullHash = String(input.receiptHash ?? input.chain?.chainRootSha256 ?? "").trim();
  const shortHash = fullHash ? fullHash.slice(0, 12) : "";
  const originLabel = String(input.originLabel ?? input.peerOrigin ?? "").trim();
  const compact = Boolean(input.compact);

  return {
    status,
    theme,
    label: meta.label,
    color: meta.color,
    soft: meta.soft,
    border: meta.border,
    piiMasked,
    ipiBlocked,
    rawPiiBytes,
    receiptHash: fullHash,
    shortHash,
    originLabel,
    compact,
  };
}

export const BADGE_STYLES = `
:host {
  display: inline-block;
  font-family: "JetBrains Mono", "SF Mono", ui-monospace, monospace;
  font-variant-numeric: tabular-nums;
  color: ${BADGE_TOKENS.textPrimary};
  --cl-signal: ${BADGE_TOKENS.cryoEmerald};
  --cl-soft: rgba(16, 232, 159, 0.12);
  --cl-border: rgba(16, 232, 159, 0.42);
}

.cl-pill {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 6px 11px;
  border-radius: 999px;
  background: linear-gradient(180deg, ${BADGE_TOKENS.bgSurface} 0%, ${BADGE_TOKENS.bgVoid} 100%);
  border: 1px solid ${BADGE_TOKENS.hairline};
  box-shadow: inset 0 1px 0 ${BADGE_TOKENS.specular}, 0 4px 16px rgba(0, 0, 0, 0.42);
  font-size: 11px;
  line-height: 1.2;
  letter-spacing: 0.02em;
  color: ${BADGE_TOKENS.textPrimary};
  box-sizing: border-box;
  max-width: 100%;
  flex-wrap: wrap;
}

.cl-pill[data-compact="true"] {
  padding: 4px 9px;
  gap: 6px;
  font-size: 10px;
}

.cl-main-btn {
  appearance: none;
  border: 0;
  background: transparent;
  color: inherit;
  font: inherit;
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 0;
  cursor: pointer;
}

.cl-main-btn:focus-visible,
.cl-verify-btn:focus-visible {
  outline: 2px solid var(--cl-signal);
  outline-offset: 2px;
  border-radius: 4px;
}

.cl-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--cl-signal);
  box-shadow: 0 0 8px var(--cl-signal);
  flex-shrink: 0;
}

.cl-status {
  color: var(--cl-signal);
  font-weight: 600;
  white-space: nowrap;
}

.cl-sep {
  color: ${BADGE_TOKENS.textMuted};
  user-select: none;
}

.cl-metric {
  color: ${BADGE_TOKENS.textSecondary};
  white-space: nowrap;
}

.cl-metric strong {
  color: ${BADGE_TOKENS.textPrimary};
  font-weight: 600;
}

.cl-origin {
  padding: 2px 6px;
  border-radius: 4px;
  background: rgba(0, 229, 255, 0.1);
  border: 1px solid rgba(0, 229, 255, 0.34);
  color: ${BADGE_TOKENS.orbitalCyan};
  font-size: 10px;
  white-space: nowrap;
}

.cl-verify-btn {
  appearance: none;
  border: 1px solid var(--cl-border);
  background: var(--cl-soft);
  color: var(--cl-signal);
  font: inherit;
  font-size: 10px;
  padding: 2px 7px;
  border-radius: 5px;
  cursor: pointer;
  transition: transform 160ms cubic-bezier(0.16, 1, 0.3, 1), background 160ms ease;
}

.cl-verify-btn:hover {
  background: rgba(255, 255, 255, 0.08);
}

@media (prefers-reduced-motion: reduce) {
  .cl-verify-btn {
    transition: none;
  }
}
`;

let ClaimLensBadgeClass = null;

if (typeof globalThis.HTMLElement !== "undefined") {
  class ClaimLensBadgeElement extends globalThis.HTMLElement {
    static get observedAttributes() {
      return [
        "status",
        "pii-masked",
        "ipi-blocked",
        "receipt-hash",
        "origin-label",
        "peer-origin",
        "raw-pii-bytes",
        "theme",
        "compact",
      ];
    }

    constructor() {
      super();
      this._state = formatBadgeState({});
      this._root = this.attachShadow({ mode: "open" });
      this._renderSkeleton();
    }

    connectedCallback() {
      this._syncFromAttributes();
    }

    attributeChangedCallback() {
      this._syncFromAttributes();
    }

    updateTelemetry(telemetry = {}) {
      if (!telemetry || typeof telemetry !== "object") return;
      const next = formatBadgeState({
        status: telemetry.status ?? this.getAttribute("status") ?? "protected",
        piiMasked: telemetry.piiMasked ?? telemetry.piiMaskedCount ?? this.getAttribute("pii-masked"),
        ipiBlocked: telemetry.ipiBlocked ?? telemetry.ipiBlockedCount ?? this.getAttribute("ipi-blocked"),
        receiptHash: telemetry.receiptHash ?? telemetry.chain?.chainRootSha256 ?? this.getAttribute("receipt-hash"),
        rawPiiBytes: telemetry.rawPiiBytes ?? telemetry.piiLeakedBytes ?? this.getAttribute("raw-pii-bytes") ?? 0,
        originLabel: telemetry.originLabel ?? telemetry.peerOrigin ?? this.getAttribute("origin-label") ?? this.getAttribute("peer-origin"),
        theme: telemetry.theme ?? this.getAttribute("theme"),
        compact: telemetry.compact !== undefined ? telemetry.compact : this.hasAttribute("compact"),
      });

      this.setAttribute("status", next.status);
      this.setAttribute("pii-masked", String(next.piiMasked));
      this.setAttribute("ipi-blocked", String(next.ipiBlocked));
      this.setAttribute("raw-pii-bytes", String(next.rawPiiBytes));
      if (next.receiptHash) {
        this.setAttribute("receipt-hash", next.receiptHash);
      }
      if (next.originLabel) {
        this.setAttribute("origin-label", next.originLabel);
      }
      this._state = next;
      this._applyState();
    }

    _syncFromAttributes() {
      this._state = formatBadgeState({
        status: this.getAttribute("status") || "idle",
        piiMasked: this.getAttribute("pii-masked"),
        ipiBlocked: this.getAttribute("ipi-blocked"),
        receiptHash: this.getAttribute("receipt-hash"),
        rawPiiBytes: this.getAttribute("raw-pii-bytes"),
        originLabel: this.getAttribute("origin-label") || this.getAttribute("peer-origin"),
        theme: this.getAttribute("theme"),
        compact: this.hasAttribute("compact"),
      });
      this._applyState();
    }

    _renderSkeleton() {
      const style = document.createElement("style");
      style.textContent = BADGE_STYLES;

      const pill = document.createElement("div");
      pill.className = "cl-pill";
      pill.setAttribute("role", "status");
      pill.setAttribute("aria-live", "polite");

      const mainBtn = document.createElement("button");
      mainBtn.type = "button";
      mainBtn.className = "cl-main-btn";

      const dot = document.createElement("span");
      dot.className = "cl-dot";
      dot.setAttribute("aria-hidden", "true");

      const statusEl = document.createElement("span");
      statusEl.className = "cl-status";

      const sep1 = document.createElement("span");
      sep1.className = "cl-sep";
      sep1.textContent = "·";

      const piiEl = document.createElement("span");
      piiEl.className = "cl-metric";

      const sep2 = document.createElement("span");
      sep2.className = "cl-sep";
      sep2.textContent = "·";

      const ipiEl = document.createElement("span");
      ipiEl.className = "cl-metric";

      const sep3 = document.createElement("span");
      sep3.className = "cl-sep";
      sep3.textContent = "·";

      const egressEl = document.createElement("span");
      egressEl.className = "cl-metric";

      mainBtn.append(dot, statusEl, sep1, piiEl, sep2, ipiEl, sep3, egressEl);
      mainBtn.addEventListener("click", () => {
        this.dispatchEvent(
          new CustomEvent("claimlens:inspect", {
            bubbles: true,
            composed: true,
            detail: {
              status: this._state.status,
              piiMasked: this._state.piiMasked,
              ipiBlocked: this._state.ipiBlocked,
              rawPiiBytes: this._state.rawPiiBytes,
              receiptHash: this._state.receiptHash,
              originLabel: this._state.originLabel,
            },
          })
        );
      });

      const originEl = document.createElement("span");
      originEl.className = "cl-origin";
      originEl.hidden = true;

      const verifyBtn = document.createElement("button");
      verifyBtn.type = "button";
      verifyBtn.className = "cl-verify-btn";
      verifyBtn.hidden = true;
      verifyBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        this.dispatchEvent(
          new CustomEvent("claimlens:verify", {
            bubbles: true,
            composed: true,
            detail: {
              status: this._state.status,
              receiptHash: this._state.receiptHash,
            },
          })
        );
      });

      pill.append(mainBtn, originEl, verifyBtn);
      this._root.append(style, pill);

      this._els = { pill, statusEl, piiEl, ipiEl, egressEl, sep3, originEl, verifyBtn };
    }

    _applyState() {
      if (!this._els) return;
      const s = this._state;
      this.style.setProperty("--cl-signal", s.color);
      this.style.setProperty("--cl-soft", s.soft);
      this.style.setProperty("--cl-border", s.border);
      this._els.pill.setAttribute("data-status", s.status);
      this._els.pill.setAttribute("data-compact", s.compact ? "true" : "false");

      this._els.statusEl.textContent = s.label;
      this._els.piiEl.textContent = `PII ${s.piiMasked}`;
      this._els.ipiEl.textContent = `IPI ${s.ipiBlocked}`;
      this._els.egressEl.textContent = `${s.rawPiiBytes} B OUT`;
      this._els.egressEl.hidden = s.compact;
      this._els.sep3.hidden = s.compact;

      if (s.originLabel) {
        this._els.originEl.hidden = false;
        this._els.originEl.textContent = s.originLabel;
      } else {
        this._els.originEl.hidden = true;
      }

      if (s.shortHash) {
        this._els.verifyBtn.hidden = false;
        this._els.verifyBtn.textContent = `#${s.shortHash}`;
        this._els.verifyBtn.title = `Verify SHA-256 receipt ${s.receiptHash}`;
      } else {
        this._els.verifyBtn.hidden = true;
      }
    }
  }

  ClaimLensBadgeClass = ClaimLensBadgeElement;

  if (
    typeof globalThis.customElements !== "undefined" &&
    typeof globalThis.customElements.get === "function" &&
    !globalThis.customElements.get(BADGE_TAG_NAME)
  ) {
    globalThis.customElements.define(BADGE_TAG_NAME, ClaimLensBadgeElement);
  }
}

export const ClaimLensBadge = ClaimLensBadgeClass;

export function defineClaimLensBadge(tagName = BADGE_TAG_NAME) {
  if (
    !ClaimLensBadgeClass ||
    typeof globalThis.customElements === "undefined" ||
    typeof globalThis.customElements.define !== "function"
  ) {
    return false;
  }
  if (!globalThis.customElements.get(tagName)) {
    globalThis.customElements.define(tagName, ClaimLensBadgeClass);
  }
  return true;
}
