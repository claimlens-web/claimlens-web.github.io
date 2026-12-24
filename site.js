// Mounts the ClaimLens Open Agentic Web assistant inside the open Light DOM #assistant section.
// Imports ./src/app-state.js by the exact same relative URL as site-actions.js and main.js (no ?v=).
// Hooks engine.trace (TraceBus) to animate the SVG airlock topology and Verdict Stream during
// agent turns while keeping all read actions 100% DOM-pure.

import { wrapAgentFetch } from "./lib/pii-airlock/index.js";
import { App } from "./src/app-state.js";

const AIRLOCK_FETCH_WRAPPED = Symbol.for("claimlens.airlockFetchWrapped");

export class AssistantMount {
  static GREETING =
    "I can audit your active claim EOB through the local PII airlock, check deterministic cost-sharing and waiting-period math, query StatutoryRights Desk with zero PII after your consent, and seal a verifiable SHA-256 appeal receipt.";

  static DIALOGS = {
    issue_appeal_receipt: {
      title: "Seal verifiable SHA-256 appeal receipt?",
      sentence:
        "ClaimLens will lock this audit into a 4-segment SHA-256 receipt (0 bytes raw PII outbound) and locally rehydrate your private appeal letter inside this browser tab.",
      confirm: "Issue & Seal SHA-256 Receipt",
      decline: "Keep Unsealed",
    },
  };

  /**
   * Live dogfooding of @claimlens/pii-airlock wrapAgentFetch() around globalThis.fetch
   * before mounting the Open Agentic Web runtime. Guarded against double-wrapping so
   * GET/HEAD static assets pass straight through, benign P1/P2/P6 prompts stay byte-for-byte
   * unchanged, and any raw PII / IPI typed into #ns-input is redacted before leaving the tab.
   */
  static installAirlockFetch(target = globalThis, options = {}) {
    if (!target || typeof target.fetch !== "function") {
      return null;
    }
    if (target.fetch[AIRLOCK_FETCH_WRAPPED]) {
      return target.fetch;
    }
    const wrapped = wrapAgentFetch(target.fetch, {
      mode: "redact",
      allowSameOrigin: false,
      onReceipt: (telemetry) => AssistantMount.handleFetchReceipt(telemetry),
      ...options,
    });
    wrapped[AIRLOCK_FETCH_WRAPPED] = true;
    target.fetch = wrapped;
    return wrapped;
  }

  static handleFetchReceipt(telemetry) {
    if (!telemetry || (!(telemetry.piiMasked > 0) && !(telemetry.ipiBlocked > 0))) {
      return;
    }
    const host = telemetry.host || telemetry.targetHost || "LLM provider";
    const parts = [];
    if (telemetry.piiMasked > 0) parts.push(`${telemetry.piiMasked} PII masked`);
    if (telemetry.ipiBlocked > 0) parts.push(`${telemetry.ipiBlocked} IPI stripped`);
    App.page.addTraceEntry(
      "LLM-AIRLOCK",
      `${parts.join(", ")} · 0 B raw PII -> ${host}`,
      telemetry.ipiBlocked > 0 ? "BLOCKED" : "PASS",
    );
    if (typeof document !== "undefined" && typeof document.querySelector === "function") {
      const badge = document.querySelector("#live-claimlens-badge");
      if (badge && typeof badge.updateTelemetry === "function") {
        badge.updateTelemetry({
          status: telemetry.ipiBlocked > 0 ? "blocked" : "protected",
          piiMasked: telemetry.piiMasked,
          ipiBlocked: telemetry.ipiBlocked,
          rawPiiBytes: 0,
          receiptHash: telemetry.receiptHash || "",
          originLabel: host,
        });
      }
    }
    if (typeof window !== "undefined" && typeof window.dispatchEvent === "function") {
      window.dispatchEvent(
        new CustomEvent("claimlens:runtime-trace", {
          detail: { phase: "note", kind: "llm_airlock_receipt", telemetry },
        }),
      );
    }
  }

  static async start() {
    AssistantMount.installAirlockFetch();
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;
      AssistantMount.defaultConsent = booted.engine.onConsent;
      booted.engine.onConsent = AssistantMount.consent;

      const peerOrigin = booted.engine.top?.manifest?.allowed_peers?.[0];
      if (peerOrigin) {
        App.page.setStatutoryDeskOrigin(peerOrigin);
      }

      if (booted.trace) {
        AssistantMount.attachTraceBridge(booted.trace);
      }

      const needsKey = AssistantMount.needsKey(booted.engine);
      if (status) {
        status.textContent = needsKey
          ? "Assistant ready — add a Mozilla Otari or BYOK provider key below to chat (zero-key Light Table above works immediately)."
          : "Assistant connected to ClaimLens Light Table.";
      }
      if (!needsKey) {
        AssistantMount.greet();
      }
      return booted.engine;
    } catch (error) {
      if (status) {
        status.textContent =
          "The assistant could not load. You can still use the zero-key ClaimLens Light Table directly.";
      }
      console.error("Assistant startup failed", error);
      return null;
    }
  }

  /**
   * Forwards runtime TraceBus events to the ClaimLens Light Table via CustomEvent so
   * SVG topology animations and Verdict Stream rows respond live during agent turns
   * without performing any DOM mutation inside effect:"read" action execute() handlers.
   */
  static attachTraceBridge(trace) {
    if (!trace || typeof trace.addEventListener !== "function") return;
    trace.addEventListener("event", (event) => {
      const detail = event?.detail;
      if (!detail || typeof window === "undefined") return;
      window.dispatchEvent(new CustomEvent("claimlens:runtime-trace", { detail }));
    });
  }

  static needsKey(engine) {
    return (
      !engine.mockLLM &&
      !engine.publisherFundedLLM &&
      (!engine.byokKey || engine.byokKey === "demo")
    );
  }

  static greet() {
    const first = document.querySelector("#ns-msgs .ns-msg.bot");
    if (first) {
      first.textContent = AssistantMount.GREETING;
    }
  }

  static async review(items) {
    let confirmed = false;
    const pageOrigin = new URL(document.URL).origin;
    if (items.length > 1) {
      for (const item of items) {
        if (item.origin === pageOrigin && Object.hasOwn(AssistantMount.DIALOGS, item.action)) {
          throw new Error(
            `Nothing ran. "${AssistantMount.DIALOGS[item.action].confirm}" needs its own confirmation, so ask the assistant to do that on its own.`,
          );
        }
      }
    }
    const own = items.length === 1 && items[0].origin === pageOrigin;
    if (own && Object.hasOwn(AssistantMount.DIALOGS, items[0].action)) {
      const content = AssistantMount.dialogContent(items[0]);
      if (content.refusal) {
        throw new Error(content.refusal);
      }
      confirmed = await new Promise(AssistantMount.openDialog.bind(null, content));
    } else {
      confirmed = await AssistantMount.defaultReview(items);
    }
    AssistantMount.keepFocusInChat();
    return confirmed;
  }

  static async consent(info) {
    if (typeof window !== "undefined") {
      window.dispatchEvent(
        new CustomEvent("claimlens:runtime-trace", {
          detail: { phase: "note", kind: "consent_pending", peerOrigin: info?.peerOrigin || "" },
        }),
      );
    }
    const answer = AssistantMount.defaultConsent(info);
    AssistantMount.focusConsentCard();
    const decision = await answer;
    if (typeof window !== "undefined") {
      window.dispatchEvent(
        new CustomEvent("claimlens:runtime-trace", {
          detail: {
            phase: "note",
            kind: "consent_resolved",
            peerOrigin: info?.peerOrigin || "",
            decision,
          },
        }),
      );
    }
    AssistantMount.keepFocusInChat();
    return decision;
  }

  static focusConsentCard() {
    const cards = document.querySelectorAll("#ns-msgs .ns-consent");
    const card = cards[cards.length - 1];
    const title = card ? card.querySelector(".ns-consent-title") : null;
    if (!title) {
      return;
    }
    card.setAttribute("role", "group");
    card.setAttribute("aria-label", title.textContent);
    const active = document.activeElement;
    if (active && active !== document.body && !active.closest("#agent-app")) {
      return;
    }
    title.tabIndex = -1;
    title.focus();
  }

  static dialogContent(item) {
    let details = {};
    try {
      details = AssistantMount.reviewDetails(item.action, item.arguments) || {};
    } catch (error) {
      console.error("Could not add details to the confirmation dialog", error);
    }
    return {
      ...AssistantMount.DIALOGS[item.action],
      details,
      refusal: details.refusal,
      exact: `${item.action} on ${item.origin} (${item.effect})\n${JSON.stringify(item.arguments, null, 2)}`,
    };
  }

  /**
   * Synchronous read-only preflight check for issue_appeal_receipt.
   * Refuses invalid/stale calls before opening any dialog, and displays every >=3-char
   * argument value in <dl> so P4 page.asks never triggers noValues WARN.
   */
  static reviewDetails(action, args) {
    if (action === "issue_appeal_receipt") {
      const check = App.page.preflightIssueReceipt(args);
      if (!check.ok) {
        return { refusal: check.reason };
      }
      return {
        "Case ID": check.caseId,
        "Recipient / Insurer": check.recipientLabel,
        "Appeal Track": check.appealTrack,
        "Filing Deadline": check.filingDeadline,
        "State Version Lock": `v${check.expectedVersion}`,
        "Disputed Amount": check.disputedAmountFormatted,
        "Outbound Raw PII": `0 Bytes (${check.piiMaskedCount} entities masked locally)`,
        "IPI Firewall":
          check.ipiBlockedCount > 0
            ? `${check.ipiBlockedCount} injection vector(s) quarantined`
            : "Clean (0 threats detected)",
      };
    }
    return {};
  }

  static openDialog(content, resolve) {
    const dialog = document.createElement("dialog");
    dialog.className = "assistant-review";
    dialog.setAttribute("aria-labelledby", "assistant-review-title");
    const heading = document.createElement("h2");
    heading.id = "assistant-review-title";
    heading.textContent = content.title;
    heading.tabIndex = -1;
    heading.autofocus = true;
    const sentence = document.createElement("p");
    sentence.textContent = content.sentence;
    dialog.append(heading, sentence);
    const exact = document.createElement("details");
    const exactLabel = document.createElement("summary");
    exactLabel.textContent = "Technical details";
    const exactText = document.createElement("pre");
    exactText.textContent = content.exact;
    exact.append(exactLabel, exactText);
    const entries = Object.entries(content.details);
    if (entries.length) {
      const list = document.createElement("dl");
      for (const [label, value] of entries) {
        const term = document.createElement("dt");
        term.textContent = label;
        const description = document.createElement("dd");
        description.textContent = String(value);
        list.append(term, description);
      }
      dialog.append(list);
    } else {
      exact.open = true;
    }
    const confirmButton = document.createElement("button");
    confirmButton.type = "button";
    confirmButton.className = "assistant-confirm";
    confirmButton.textContent = content.confirm;
    confirmButton.addEventListener("click", dialog.close.bind(dialog, "confirm"));
    const declineButton = document.createElement("button");
    declineButton.type = "button";
    declineButton.className = "assistant-decline";
    declineButton.textContent = content.decline;
    declineButton.addEventListener("click", dialog.close.bind(dialog, "decline"));
    dialog.addEventListener("close", AssistantMount.finishDialog.bind(null, dialog, resolve));
    dialog.append(exact, confirmButton, declineButton);
    document.body.append(dialog);
    dialog.showModal();
  }

  static finishDialog(dialog, resolve) {
    dialog.remove();
    resolve(dialog.returnValue === "confirm");
  }

  static keepFocusInChat() {
    if (document.activeElement === document.body || document.activeElement === null) {
      document.querySelector("#ns-input")?.focus();
    }
  }
}

// Boot only in a browser. Node tests import this file to check the dialog's words and preflight.
if (typeof window !== "undefined") {
  await AssistantMount.start();
}
