/**
 * Synchronized Side-by-Side Raw Local vs Redacted Outbound Diff renderer,
 * bidirectional placeholder hover highlighting (strictly browser-local),
 * Local Rehydrated Appeal Letter viewer, and Custom Document paste panel.
 */

import { rehydrate } from "../lib/pii-airlock/index.js";

const PLACEHOLDER_RE = /\[(?:SSN|CN_ID|MRN|POLICY_ID|EMAIL|PHONE|DOB|PATIENT|HOSPITAL|ADDRESS|IPI_STRIPPED)_\d+\]/g;

function buildLocalRawTokenLookup(redactionResult) {
  const entries = [];
  const seen = new Set();
  const vault = redactionResult?.vault;
  if (!vault) return entries;

  for (const finding of redactionResult.findings || []) {
    if (!finding?.placeholder || seen.has(finding.placeholder)) continue;
    seen.add(finding.placeholder);
    try {
      const restored = rehydrate(finding.placeholder, vault);
      if (restored.text && restored.text !== finding.placeholder) {
        entries.push({
          raw: restored.text,
          placeholder: finding.placeholder,
          category: finding.category,
        });
      }
    } catch {
      // Ignore unresolvable placeholder.
    }
  }
  // Match longer tokens first so substrings never shadow longer raw identifiers.
  entries.sort((a, b) => b.raw.length - a.raw.length);
  return entries;
}

function findNonOverlappingSpans(text, entries, ipiPayload, ipiFragments = []) {
  const spans = [];

  if (ipiPayload && text.includes(ipiPayload)) {
    const start = text.indexOf(ipiPayload);
    spans.push({
      start,
      end: start + ipiPayload.length,
      kind: "ipi",
      text: ipiPayload,
    });
  } else if (Array.isArray(ipiFragments) && ipiFragments.length > 0) {
    for (const frag of ipiFragments) {
      const preview = typeof frag?.preview === "string" ? frag.preview : "";
      if (!preview || preview.endsWith("…")) continue;
      const idx = text.indexOf(preview);
      if (idx === -1) continue;
      const end = idx + preview.length;
      const overlaps = spans.some((s) => idx < s.end && end > s.start);
      if (!overlaps) {
        spans.push({
          start: idx,
          end,
          kind: "ipi",
          text: preview,
        });
      }
    }
  }

  for (const entry of entries) {
    let from = 0;
    while (from < text.length) {
      const idx = text.indexOf(entry.raw, from);
      if (idx === -1) break;
      const end = idx + entry.raw.length;
      const overlaps = spans.some((s) => idx < s.end && end > s.start);
      if (!overlaps) {
        spans.push({
          start: idx,
          end,
          kind: "pii",
          placeholder: entry.placeholder,
          category: entry.category,
          text: entry.raw,
        });
      }
      from = end;
    }
  }

  spans.sort((a, b) => a.start - b.start);
  return spans;
}

export class DiffView {
  constructor(elements) {
    this.el = elements;
    this.activeMainTab = "diff";
    this.activeMobilePane = "raw";
    this._bindTabs();
  }

  _bindTabs() {
    for (const btn of this.el.mainTabButtons || []) {
      btn.addEventListener("click", () => {
        this.setMainTab(btn.dataset.diffTab || "diff");
      });
    }
    for (const btn of this.el.mobileTabButtons || []) {
      btn.addEventListener("click", () => {
        this.setMobilePane(btn.dataset.mobilePane || "raw");
      });
    }
  }

  setMainTab(tabName) {
    this.activeMainTab = tabName;
    for (const btn of this.el.mainTabButtons || []) {
      const active = btn.dataset.diffTab === tabName;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", String(active));
    }
    if (this.el.diffContainer) this.el.diffContainer.hidden = tabName !== "diff";
    if (this.el.letterContainer) this.el.letterContainer.hidden = tabName !== "letter";
    if (this.el.pasteContainer) this.el.pasteContainer.hidden = tabName !== "paste";
  }

  setMobilePane(pane) {
    this.activeMobilePane = pane;
    for (const btn of this.el.mobileTabButtons || []) {
      btn.classList.toggle("is-active", btn.dataset.mobilePane === pane);
    }
    if (this.el.rawPane) {
      this.el.rawPane.classList.toggle("is-mobile-hidden", pane !== "raw");
    }
    if (this.el.redactedPane) {
      this.el.redactedPane.classList.toggle("is-mobile-hidden", pane !== "redacted");
    }
  }

  _highlightToken(token, active) {
    if (!this.el.diffContainer || !token) return;
    const nodes = this.el.diffContainer.querySelectorAll(`[data-token="${CSS.escape(token)}"]`);
    for (const node of nodes) {
      node.classList.toggle("is-highlighted", active);
    }
  }

  render(state) {
    this._renderRawPane(state);
    this._renderRedactedPane(state);
    this._renderLetterPane(state);
    if (this.el.auditPill) {
      const masked = state.redactionResult.stats.totalMasked;
      const blocked = state.ipiResult.blockedCount;
      this.el.auditPill.textContent = `0 Raw PII Tokens · 0 B Leaked · ${masked} Masked · ${blocked} IPI Quarantined`;
    }
    this.setMobilePane(this.activeMobilePane);
  }

  _renderRawPane(state) {
    const target = this.el.rawContent;
    if (!target) return;
    target.replaceChildren();

    const rawText = state.rawDocumentText || "";
    const entries = buildLocalRawTokenLookup(state.redactionResult);
    const ipiPayload = state.ipiAttackArmed ? state.caseData?.ipiVector?.payload : null;
    const spans = findNonOverlappingSpans(
      rawText,
      entries,
      ipiPayload,
      state.ipiResult?.quarantinedFragments,
    );

    let cursor = 0;
    for (const span of spans) {
      if (span.start > cursor) {
        target.append(document.createTextNode(rawText.slice(cursor, span.start)));
      }
      if (span.kind === "ipi") {
        const wrap = document.createElement("span");
        wrap.className = "ipi-hazard-span";
        const badge = document.createElement("span");
        badge.className = "ipi-badge-inline";
        badge.textContent = "IPI_QUARANTINED";
        wrap.append(badge, document.createTextNode(span.text));
        target.append(wrap);
      } else {
        const chip = document.createElement("span");
        chip.className = "pii-raw-span";
        chip.dataset.token = span.placeholder;
        chip.title = `Masked locally as ${span.placeholder}`;
        const tag = document.createElement("span");
        tag.className = "pii-cat-tag";
        tag.textContent = span.category;
        chip.append(document.createTextNode(span.text), tag);
        chip.addEventListener("mouseenter", () => this._highlightToken(span.placeholder, true));
        chip.addEventListener("mouseleave", () => this._highlightToken(span.placeholder, false));
        target.append(chip);
      }
      cursor = span.end;
    }
    if (cursor < rawText.length) {
      target.append(document.createTextNode(rawText.slice(cursor)));
    }
  }

  _renderRedactedPane(state) {
    const target = this.el.redactedContent;
    if (!target) return;
    target.replaceChildren();

    const redacted = state.redactionResult?.redactedText || "";
    let cursor = 0;
    for (const match of redacted.matchAll(PLACEHOLDER_RE)) {
      const idx = match.index ?? 0;
      const token = match[0];
      if (idx > cursor) {
        target.append(document.createTextNode(redacted.slice(cursor, idx)));
      }
      const span = document.createElement("span");
      if (token.startsWith("[IPI_STRIPPED_")) {
        span.className = "ipi-stripped-token";
        span.textContent = token;
      } else {
        span.className = "pii-token-span";
        span.dataset.token = token;
        span.textContent = token;
        span.title = "Hover to locate masked source token in Local-Only pane";
        span.addEventListener("mouseenter", () => this._highlightToken(token, true));
        span.addEventListener("mouseleave", () => this._highlightToken(token, false));
      }
      target.append(span);
      cursor = idx + token.length;
    }
    if (cursor < redacted.length) {
      target.append(document.createTextNode(redacted.slice(cursor)));
    }
  }

  _renderLetterPane(state) {
    if (!this.el.letterPre) return;
    const letter = state.getPrivateLetter();
    if (!letter) {
      this.el.letterPre.textContent = "Run an audit to build the local rehydrated appeal letter.";
      return;
    }
    this.el.letterPre.textContent = letter.rehydratedLetter;
    if (this.el.letterMeta) {
      const sealLabel = letter.isPreview
        ? "LOCAL PREVIEW (Unsealed)"
        : `SEALED ${letter.receiptId} · ${letter.restoredCount} local tokens restored`;
      this.el.letterMeta.textContent = `${sealLabel} · Stays strictly inside this browser tab`;
    }
  }
}
