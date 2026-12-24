/**
 * 4-Segment SHA-256 Hash-Chain Receipt view, 1-byte tamper simulator,
 * zero-PII ?receipt=<base64url> deep-link copy & verification banner,
 * and local .md / .json export helpers.
 */

import { encodeReceiptProof, verifyReceipt } from "../lib/pii-airlock/index.js";

function triggerDownload(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export class ReceiptView {
  constructor(elements, appState, onLog, onBadgeStatus) {
    this.el = elements;
    this.appState = appState;
    this.onLog = onLog;
    this.onBadgeStatus = onBadgeStatus;
    this._lastVerification = null;
    this._bindActions();
  }

  isTampered() {
    return Boolean(this._lastVerification && this._lastVerification.valid === false);
  }

  resetVerification() {
    this._lastVerification = null;
  }

  _bindActions() {
    this.el.verifyBtn?.addEventListener("click", () => this.runVerify(false));
    this.el.tamperBtn?.addEventListener("click", () => this.runTamperTest());
    this.el.copyProofBtn?.addEventListener("click", () => this.copyProofUrl());
    this.el.exportMdBtn?.addEventListener("click", () => this.exportMarkdown());
    this.el.exportJsonBtn?.addEventListener("click", () => this.exportJson());
    this.el.deeplinkDismissBtn?.addEventListener("click", () => {
      if (this.el.deeplinkBanner) this.el.deeplinkBanner.hidden = true;
    });
  }

  render(receipt = this.appState.lastReceipt, verification = this._lastVerification) {
    const activeReceipt = receipt || this.appState.deepLinkReceipt?.receipt || null;
    const hasReceipt = Boolean(activeReceipt);

    if (this.el.receiptIdDisplay) {
      this.el.receiptIdDisplay.textContent = hasReceipt ? activeReceipt.receiptId : "UNSEALED";
    }
    if (this.el.receiptHashDisplay) {
      this.el.receiptHashDisplay.textContent = hasReceipt
        ? activeReceipt.chain.chainRootSha256.slice(0, 16)
        : "Seal to compute";
    }

    const segMap = [
      ["segRaw", activeReceipt?.chain?.rawDocSha256, verification?.checks?.rawDocOk],
      ["segRedacted", activeReceipt?.chain?.redactedPayloadSha256, verification?.checks?.redactedPayloadOk],
      ["segFindings", activeReceipt?.chain?.findingsSha256, verification?.checks?.findingsOk],
      ["segRoot", activeReceipt?.chain?.chainRootSha256, verification?.checks?.chainRootOk],
    ];

    for (const [key, hash, ok] of segMap) {
      const box = this.el[key];
      if (!box) continue;
      box.classList.remove("is-ok", "is-fail");
      const hashNode = box.querySelector(".chain-seg-hash");
      const markNode = box.querySelector(".chain-seg-mark");
      if (hashNode) hashNode.textContent = hash ? `${hash.slice(0, 14)}…` : "—";
      if (markNode) {
        if (!hasReceipt) {
          markNode.textContent = "WAIT";
        } else if (ok === false) {
          markNode.textContent = "FAIL";
          box.classList.add("is-fail");
        } else {
          markNode.textContent = "OK";
          box.classList.add("is-ok");
        }
      }
    }

    if (this.el.verifyBtn) this.el.verifyBtn.disabled = !hasReceipt;
    if (this.el.tamperBtn) this.el.tamperBtn.disabled = !hasReceipt;
    if (this.el.copyProofBtn) this.el.copyProofBtn.disabled = !hasReceipt;
    if (this.el.exportJsonBtn) this.el.exportJsonBtn.disabled = !hasReceipt;

    if (this.el.statusLine) {
      this.el.statusLine.classList.remove("is-valid", "is-tampered");
      if (!hasReceipt) {
        this.el.statusLine.textContent =
          "Click 'Issue SHA-256 Appeal Receipt' above to seal a verifiable 4-segment hash-chain proof.";
      } else if (verification && !verification.valid) {
        this.el.statusLine.classList.add("is-tampered");
        this.el.statusLine.textContent = `TAMPER DETECTED: mismatched [${verification.mismatchedSegments.join(", ")}]`;
      } else if (verification && verification.valid) {
        this.el.statusLine.classList.add("is-valid");
        this.el.statusLine.textContent = `VERIFIED ${activeReceipt.receiptId}: all 4 SHA-256 chain segments valid · 0 B raw PII`;
      } else {
        this.el.statusLine.classList.add("is-valid");
        this.el.statusLine.textContent = `SEALED ${activeReceipt.receiptId} (v${activeReceipt.stateVersion}) · 0 B raw PII · ready to verify or share`;
      }
    }
  }

  async runVerify(quiet = false) {
    const activeReceipt = this.appState.lastReceipt || this.appState.deepLinkReceipt?.receipt;
    if (!activeReceipt) return null;
    const verification = await this.appState.verifyCurrentReceipt(activeReceipt);
    this._lastVerification = verification;
    this.render(activeReceipt, verification);
    if (this.onBadgeStatus) {
      this.onBadgeStatus(verification.valid ? "verified" : "tampered");
    }
    if (!quiet && this.onLog) {
      this.onLog(
        "RECEIPT",
        verification.valid
          ? `Cryptographic verify passed for ${activeReceipt.receiptId} (4/4 SHA-256 segments intact)`
          : `Cryptographic verify FAILED: ${verification.mismatchedSegments.join(", ")}`,
        verification.valid ? "PASS" : "BLOCKED",
      );
    }
    return verification;
  }

  async runTamperTest() {
    const activeReceipt = this.appState.lastReceipt || this.appState.deepLinkReceipt?.receipt;
    if (!activeReceipt) return;
    const tampered = structuredClone(activeReceipt);
    const original = String(tampered.payload.redactedPayload || "");
    tampered.payload.redactedPayload = `${original} `;
    const verification = await verifyReceipt(tampered);
    this._lastVerification = verification;
    this.render(activeReceipt, verification);
    if (this.onBadgeStatus) {
      this.onBadgeStatus(verification.valid ? "verified" : "tampered");
    }
    if (this.onLog) {
      this.onLog(
        "RECEIPT",
        `1-Byte Tamper Test -> rejected [${verification.mismatchedSegments.join(", ")}] (original receipt remains intact)`,
        "BLOCKED",
      );
    }
  }

  async copyProofUrl() {
    const activeReceipt = this.appState.lastReceipt || this.appState.deepLinkReceipt?.receipt;
    if (!activeReceipt) return;
    const token = encodeReceiptProof(activeReceipt);
    const url = `${window.location.origin}${window.location.pathname}?receipt=${token}`;
    try {
      await navigator.clipboard.writeText(url);
      if (this.el.statusLine) {
        this.el.statusLine.classList.remove("is-tampered");
        this.el.statusLine.classList.add("is-valid");
        this.el.statusLine.textContent = `Copied zero-PII proof deep-link (${token.length} chars, 0 B raw PII).`;
      }
    } catch {
      window.history.replaceState(null, "", `?receipt=${token}`);
      if (this.el.statusLine) {
        this.el.statusLine.textContent = "Updated address bar with zero-PII ?receipt= proof deep-link.";
      }
    }
    if (this.onLog) {
      this.onLog("RECEIPT", `Generated zero-PII ?receipt= proof URL for ${activeReceipt.receiptId}`, "PASS");
    }
  }

  exportMarkdown() {
    const letter = this.appState.getPrivateLetter();
    if (!letter) return;
    const filename = `claimlens-appeal-${letter.caseId}-${letter.receiptId.toLowerCase()}.md`;
    triggerDownload(filename, letter.rehydratedLetter, "text/markdown;charset=utf-8");
    if (this.onLog) {
      this.onLog("RECEIPT", `Exported local rehydrated appeal letter (${filename}) — never uploaded`, "PASS");
    }
  }

  exportJson() {
    const activeReceipt = this.appState.lastReceipt || this.appState.deepLinkReceipt?.receipt;
    if (!activeReceipt) return;
    const filename = `claimlens-receipt-${activeReceipt.receiptId.toLowerCase()}.json`;
    triggerDownload(filename, `${JSON.stringify(activeReceipt, null, 2)}\n`, "application/json;charset=utf-8");
    if (this.onLog) {
      this.onLog("RECEIPT", `Exported zero-PII SHA-256 proof JSON (${filename})`, "PASS");
    }
  }

  renderDeepLinkBanner(deepLinkData) {
    if (!this.el.deeplinkBanner || !deepLinkData) return;
    const { receipt, verification } = deepLinkData;
    this.el.deeplinkBanner.hidden = false;
    this.el.deeplinkBanner.classList.toggle("is-invalid", !verification.valid);
    if (this.el.deeplinkText) {
      this.el.deeplinkText.textContent = verification.valid
        ? `Deep-Link Proof Verified: ${receipt.receiptId} · Case ${receipt.payload?.findingsPayload?.caseId || "audit"} · 4/4 SHA-256 segments valid · 0 B Raw PII in URL`
        : `Deep-Link Proof INVALID: mismatched [${verification.mismatchedSegments.join(", ")}]`;
    }
    this._lastVerification = verification;
    this.render(receipt, verification);
    if (this.onBadgeStatus) {
      this.onBadgeStatus(verification.valid ? "verified" : "tampered");
    }
  }
}
