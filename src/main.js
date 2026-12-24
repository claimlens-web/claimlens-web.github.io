/**
 * ClaimLens (Origin 1) Zero-Key Light-Table Workbench Controller.
 * Imports ./app-state.js by exact canonical URL so manual UI and agent tools share one singleton.
 *
 * Strictly enforces P5 (page.partner): ZERO requests touch Origin 2 on page load!
 * Origin 2's bridge/action-bridge.html iframe is mounted ONLY after the visitor explicitly clicks
 * "Approve Zero-PII Peer Call" inside the Helios Amber Consent Card, and tool calls run
 * sequentially (await one after another with unique UUID requestIds per action-transport.js L213).
 */

import "../lib/pii-airlock/badge.js";
import { centsToAmount, extractCustomClaimFields, shiftIsoDate } from "../lib/domain-core/index.js";
import { ActionBridgeClient } from "../runtime/action-transport.js";
import { appState } from "./app-state.js";
import { DiffView } from "./diff-view.js";
import { ReceiptView } from "./receipt-view.js";
import { TopologyViz } from "./topology-viz.js";

function buildSampleCustomErEob(auditDate) {
  const detDate = shiftIsoDate(auditDate, -18);
  return [
    "SYNTHETIC CUSTOM EOB — OUT-OF-NETWORK EMERGENCY ROOM VISIT",
    "Patient: Jane Doe",
    "DOB: 1991-08-22",
    "SSN: 900-44-7788",
    "Policy ID: UHC-CA-5520914",
    "MRN: MRN-308114",
    "Phone: (415) 555-0142",
    "Email: jane.doe.demo@example.test",
    "Emergency Facility: Pacific Harbor Medical Center",
    `Adverse Determination Date: ${detDate}`,
    "",
    "Gross Billed Charges: $9,000.00",
    "Out-of-Network Patient Responsibility Assessed: $6,200.00",
    "Plan Qualifying Payment Amount (QPA): $2,500.00",
    "Remaining In-Network Deductible: $500.00",
    "In-Network Coinsurance: 20%",
  ].join("\n");
}

const RECORDED_REPLAY_BEATS = Object.freeze([
  {
    step: 1,
    actor: "Visitor -> claim_triage_concierge",
    tool: "Sample Query #3",
    tone: "emerald",
    pulse: "byok",
    body: "\"Ask StatutoryRights Desk for the exact ACA expedited external review and HIPAA record access deadlines for the oncology denial, then issue a verifiable appeal receipt.\"",
  },
  {
    step: 2,
    actor: "claim_triage_concierge -> Local PII Airlock",
    tool: "website_load_synthetic_case({ caseId: \"us-aca-oncology\" })",
    tone: "emerald",
    pulse: "airlock",
    body: "Switches active fixture from Case 1 to us-aca-oncology (v2). Browser-local AirlockVault masks 8 PII entities ([PATIENT_1], [SSN_1], [POLICY_ID_1], [MRN_1]) with 0 B raw PII outbound.",
  },
  {
    step: 3,
    actor: "Helios Amber Consent Card -> StatutoryRights Desk (Origin 2)",
    tool: "statutory_rights (118 chars · 0 B PII)",
    tone: "amber",
    pulse: "peer",
    body: "Visitor approves zero-PII prompt (US-FED oncology-urgent-denial). Origin 2 answers via Action Bridge: 45 CFR § 147.136 <=72h concurrent expedited IRO review + 45 CFR § 164.524 30-day HIPAA claim file access ($0 retrieval fee).",
  },
  {
    step: 4,
    actor: "claim_triage_concierge -> appeal_packet_specialist",
    tool: "to_downstream.sly_data: false -> website_get_audit_state + website_run_airlock_audit",
    tone: "cyan",
    pulse: "airlock",
    body: "Front agent delegates sealing with zero raw PII in transit. Specialist reads fresh expectedVersion (v2) and verifies deterministic exposure ($15,800.00/mo vs $4,400.00 remaining OOP cap, $185,200.00 12-month protected exposure, 0 B raw PII).",
  },
  {
    step: 5,
    actor: "Browser <dialog class=\"assistant-review\"> -> SHA-256 Receipt Seal",
    tool: "website_issue_appeal_receipt({ caseId: \"us-aca-oncology\", appealTrack: \"expedited-iro\", expectedVersion: 2 })",
    tone: "emerald",
    pulse: "receipt",
    body: "Visitor clicks Confirm on the browser review dialog. Seals 4-segment SHA-256 chainRoot proof (0 B PII) and writes private_rehydrated_letter strictly to tab-local sly_data (stripped from model output).",
  },
]);

function byId(id) {
  return document.getElementById(id);
}

function hostOf(url) {
  try {
    return new URL(url).host;
  } catch {
    return String(url || "Origin 2");
  }
}

class ClaimLensWorkbench {
  constructor() {
    this.topology = new TopologyViz(byId("airlock-topology-svg"));
    this.diffView = new DiffView({
      diffContainer: byId("view-diff-container"),
      letterContainer: byId("view-letter-container"),
      pasteContainer: byId("view-paste-container"),
      rawPane: byId("diff-pane-raw"),
      redactedPane: byId("diff-pane-redacted"),
      rawContent: byId("diff-raw-content"),
      redactedContent: byId("diff-redacted-content"),
      letterPre: byId("rehydrated-letter-pre"),
      letterMeta: byId("rehydrated-letter-meta"),
      auditPill: byId("diff-audit-pill"),
      mainTabButtons: Array.from(document.querySelectorAll("[data-diff-tab]")),
      mobileTabButtons: Array.from(document.querySelectorAll("[data-mobile-pane]")),
    });
    this.receiptView = new ReceiptView(
      {
        receiptIdDisplay: byId("receipt-id-display"),
        receiptHashDisplay: byId("receipt-hash-display"),
        segRaw: byId("chain-seg-raw"),
        segRedacted: byId("chain-seg-redacted"),
        segFindings: byId("chain-seg-findings"),
        segRoot: byId("chain-seg-root"),
        statusLine: byId("receipt-status-line"),
        verifyBtn: byId("btn-verify-receipt"),
        tamperBtn: byId("btn-tamper-test"),
        copyProofBtn: byId("btn-copy-proof"),
        exportMdBtn: byId("btn-export-md"),
        exportJsonBtn: byId("btn-export-json"),
        deeplinkBanner: byId("deeplink-receipt-banner"),
        deeplinkText: byId("deeplink-receipt-text"),
        deeplinkDismissBtn: byId("btn-dismiss-deeplink"),
      },
      appState,
      (stage, detail, status) => {
        appState.addTraceEntry(stage, detail, status);
        this.renderVerdictStream();
      },
      (badgeStatus) => {
        this.updateBadge(badgeStatus);
      },
    );

    this._pendingConsentPayload = null;
    this._replayTimer = null;
    this._replaySubTimer = null;
    this._replayIndex = 0;
    this._bindControls();
    this._bindRuntimeTraceListener();
    appState.subscribe((eventType) => this.handleStateChange(eventType));
  }

  async init() {
    await appState.resolveStatutoryDeskOrigin();
    const params = new URLSearchParams(window.location.search);
    const auditDate = params.get("auditDate");
    if (auditDate) {
      appState.setAuditDateOverride(auditDate);
    }

    const caseParam = params.get("case");
    const ipiParam = params.get("ipi") === "1" || params.get("ipi") === "true";
    if (caseParam && ["us-nsa-er", "us-aca-oncology", "cn-nfra-short-term"].includes(caseParam)) {
      appState.loadSyntheticCase({ caseId: caseParam, armRedTeamIpi: ipiParam });
    } else if (ipiParam) {
      appState.setIpiAttackArmed(true);
    } else {
      appState.addTraceEntry(
        "AIRLOCK",
        `Initialized ${appState.caseId} (${appState.redactionResult.stats.totalMasked} PII entities masked locally, 0 B raw PII outbound)`,
        "PASS",
      );
    }

    this.renderAll();
    if (params.get("autorun") === "1" || params.get("autorun") === "true") {
      this.runAirlockVisualAudit();
    } else if (appState.ipiAttackArmed) {
      this.topology.pulseIpiBlocked({
        piiMasked: appState.redactionResult.stats.totalMasked,
        ipiBlocked: appState.ipiResult.blockedCount,
        peerHost: hostOf(appState.getStatutoryDeskOrigin()),
      });
    } else {
      this.topology.pulseCleanAudit({
        piiMasked: appState.redactionResult.stats.totalMasked,
        peerHost: hostOf(appState.getStatutoryDeskOrigin()),
      });
    }

    const receiptParam = params.get("receipt");
    if (receiptParam) {
      try {
        const result = await appState.verifyDeepLinkProof(receiptParam);
        this.receiptView.renderDeepLinkBanner(result);
        appState.addTraceEntry(
          "RECEIPT",
          result.verification.valid
            ? `Verified deep-link receipt ${result.receipt.receiptId} (0 B raw PII in URL)`
            : `Deep-link receipt failed integrity check: ${result.verification.mismatchedSegments.join(", ")}`,
          result.verification.valid ? "PASS" : "BLOCKED",
        );
        this.renderVerdictStream();
      } catch (err) {
        const banner = byId("deeplink-receipt-banner");
        const text = byId("deeplink-receipt-text");
        if (banner && text) {
          banner.hidden = false;
          banner.classList.add("is-invalid");
          text.textContent = `Deep-link receipt could not be decoded: ${err.message}`;
        }
      }
    }
  }

  _bindControls() {
    for (const pill of document.querySelectorAll("[data-case-id]")) {
      pill.addEventListener("click", () => {
        const caseId = pill.dataset.caseId;
        appState.loadSyntheticCase({ caseId, armRedTeamIpi: appState.ipiAttackArmed });
        this.runAirlockVisualAudit();
      });
    }

    byId("btn-run-airlock")?.addEventListener("click", () => {
      this.runAirlockVisualAudit();
    });

    byId("btn-toggle-ipi")?.addEventListener("click", () => {
      appState.setIpiAttackArmed(!appState.ipiAttackArmed);
      this.runAirlockVisualAudit();
    });

    byId("btn-query-peer")?.addEventListener("click", () => {
      void this.openOrigin2ConsentCard();
    });

    byId("btn-issue-receipt")?.addEventListener("click", () => {
      void this.openManualSealFlow();
    });

    byId("btn-paste-toggle")?.addEventListener("click", () => {
      this.diffView.setMainTab("paste");
      byId("custom-eob-textarea")?.focus();
    });

    byId("btn-reset-workbench")?.addEventListener("click", () => {
      appState.resetWorkbench();
      this.diffView.setMainTab("diff");
      this.runAirlockVisualAudit();
    });

    const slider = byId("policy-day-slider");
    slider?.addEventListener("input", () => {
      const day = Number.parseInt(slider.value, 10);
      if (Number.isInteger(day) && day >= 1 && day <= 365) {
        appState.adjustPolicyDay({ policyDay: day });
      }
    });

    byId("btn-load-sample-custom")?.addEventListener("click", () => {
      const textarea = byId("custom-eob-textarea");
      const errEl = byId("paste-error-msg");
      const sampleText = buildSampleCustomErEob(appState.getEffectiveAuditDate());
      if (textarea) textarea.value = sampleText;
      const res = appState.applyCustomDocument(sampleText);
      if (!res.ok) {
        if (errEl) errEl.textContent = res.reason;
        return;
      }
      if (errEl) errEl.textContent = "";
      this._populateCustomOverrideInputs(res.extractedFields);
      this.runAirlockVisualAudit();
    });

    const overrideInputs = [
      ["custom-gross-input", "grossBilled"],
      ["custom-payer-input", "payerAssessedOrOffer"],
      ["custom-allowed-input", "allowedOrSocial"],
      ["custom-deductible-input", "deductible"],
    ];
    for (const [inputId, fieldKey] of overrideInputs) {
      const inputEl = byId(inputId);
      const handleOverrideEdit = () => {
        const errEl = byId("paste-error-msg");
        if (!appState.customDocumentActive) {
          const textarea = byId("custom-eob-textarea");
          const raw = textarea?.value || "";
          if (raw.trim().length < 10) return;
          const initRes = appState.applyCustomDocument(raw);
          if (!initRes.ok) {
            if (errEl) errEl.textContent = initRes.reason;
            return;
          }
        }
        const rawVal = inputEl.value.trim();
        const res = appState.updateCustomOverrides({
          [fieldKey]: rawVal === "" ? null : rawVal,
        });
        if (!res.ok) {
          if (errEl) errEl.textContent = res.reason;
          return;
        }
        if (errEl) errEl.textContent = "";
      };
      inputEl?.addEventListener("input", handleOverrideEdit);
      inputEl?.addEventListener("change", handleOverrideEdit);
    }

    byId("btn-apply-custom-doc")?.addEventListener("click", () => {
      const textarea = byId("custom-eob-textarea");
      const errEl = byId("paste-error-msg");
      const rawText = textarea?.value || "";
      const res = appState.applyCustomDocument(rawText);
      if (!res.ok) {
        if (errEl) errEl.textContent = res.reason;
        return;
      }
      if (errEl) errEl.textContent = "";
      this._populateCustomOverrideInputs(res.extractedFields || extractCustomClaimFields(rawText, { auditDate: appState.getEffectiveAuditDate() }));
      this.diffView.setMainTab("diff");
      this.runAirlockVisualAudit();
    });

    byId("btn-restore-synthetic")?.addEventListener("click", () => {
      appState.loadSyntheticCase({
        caseId: appState.getLastSyntheticCaseId(),
        armRedTeamIpi: appState.ipiAttackArmed,
      });
      this._clearCustomOverrideInputs();
      this.diffView.setMainTab("diff");
      this.runAirlockVisualAudit();
    });

    // Conformance-safe Zero-Key Recorded 2-Agent Replay controls (never auto-plays on load)
    byId("btn-replay-2agent")?.addEventListener("click", () => {
      this.openRecordedReplay();
    });
    byId("btn-replay-next")?.addEventListener("click", () => {
      this.advanceRecordedReplay(true);
    });
    byId("btn-replay-close")?.addEventListener("click", () => {
      this.closeRecordedReplay();
    });
    byId("btn-replay-focus-key")?.addEventListener("click", () => {
      const settings = document.querySelector("#agent-app .ns-settings");
      if (settings && "open" in settings) {
        settings.open = true;
      }
      const keyInput = document.querySelector("#ns-key");
      if (keyInput) {
        keyInput.scrollIntoView({ behavior: "smooth", block: "center" });
        keyInput.focus();
      }
    });

    byId("btn-copy-letter")?.addEventListener("click", async () => {
      const letter = appState.getPrivateLetter();
      if (!letter) return;
      try {
        await navigator.clipboard.writeText(letter.rehydratedLetter);
        appState.addTraceEntry("RECEIPT", "Copied locally rehydrated appeal letter to clipboard.", "PASS");
        this.renderVerdictStream();
      } catch {
        // Clipboard permission unavailable in headless mode.
      }
    });

    byId("btn-download-letter")?.addEventListener("click", () => {
      this.receiptView.exportMarkdown();
    });

    // Consent Dialog handlers
    const consentDialog = byId("peer-consent-dialog");
    byId("btn-consent-approve")?.addEventListener("click", () => {
      consentDialog?.close("approve");
    });
    byId("btn-consent-decline")?.addEventListener("click", () => {
      consentDialog?.close("decline");
    });
    consentDialog?.addEventListener("close", () => {
      const approved = consentDialog.returnValue === "approve";
      const payload = this._pendingConsentPayload;
      this._pendingConsentPayload = null;
      if (approved && payload) {
        void this.executeApprovedOrigin2Call(payload);
      } else {
        this.topology.setAwaitingConsent(false);
        appState.addTraceEntry(
          "CONSENT",
          "Visitor declined Origin 2 cross-origin call (0 network requests sent).",
          "WARN",
        );
        this.renderVerdictStream();
        this.updateBadge("protected");
      }
    });

    // Live <claim-lens-badge> custom events
    const badge = byId("live-claimlens-badge");
    badge?.addEventListener("claimlens:inspect", () => {
      this.diffView.setMainTab("diff");
      byId("receipt-panel")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    });
    badge?.addEventListener("claimlens:verify", () => {
      void this.receiptView.runVerify(false);
    });
  }

  _bindRuntimeTraceListener() {
    window.addEventListener("claimlens:runtime-trace", (event) => {
      const d = event.detail || {};
      const peerHost = hostOf(appState.getStatutoryDeskOrigin());
      if (d.kind === "consent_pending") {
        this.topology.setAwaitingConsent(true);
        this.updateBadge("awaiting-consent");
        appState.addTraceEntry("CONSENT", `Assistant awaiting visitor approval for ${d.peerOrigin || peerHost}`, "WARN");
        this.renderVerdictStream();
      } else if (d.kind === "consent_resolved") {
        if (d.decision === "decline") {
          this.topology.setAwaitingConsent(false);
          appState.addTraceEntry("CONSENT", `Assistant peer call declined for ${d.peerOrigin || peerHost}`, "WARN");
        } else {
          this.topology.pulsePeerApproved({
            piiMasked: appState.redactionResult.stats.totalMasked,
            ipiBlocked: appState.ipiResult.blockedCount,
            peerHost: d.peerOrigin || peerHost,
          });
          appState.addTraceEntry("ORIGIN-2", `Assistant approved zero-PII peer call -> ${d.peerOrigin || peerHost}`, "PEER");
        }
        this.renderVerdictStream();
      } else if (d.kind === "llm_airlock_receipt") {
        const hostLabel = d.telemetry?.host ? String(d.telemetry.host).slice(0, 18) : "LLM Airlock";
        this.topology.pulseByokActive({ modelLabel: hostLabel });
        this.renderVerdictStream();
      } else if (d.phase === "start" && d.kind === "llm_call") {
        this.topology.pulseByokActive({ modelLabel: d.model ? String(d.model).slice(0, 18) : "Direct BYOK" });
      } else if (d.phase === "end" && d.kind === "tool_call" && typeof d.tool === "string") {
        if (d.tool.startsWith("website_")) {
          if (appState.ipiResult.blockedCount > 0) {
            this.topology.pulseIpiBlocked({
              piiMasked: appState.redactionResult.stats.totalMasked,
              ipiBlocked: appState.ipiResult.blockedCount,
              peerHost,
            });
          } else {
            this.topology.pulseCleanAudit({
              piiMasked: appState.redactionResult.stats.totalMasked,
              peerHost,
            });
          }
          appState.addTraceEntry("AIRLOCK", `Agent invoked ${d.tool} (0 B raw PII out)`, "PASS");
          this.renderVerdictStream();
        }
      }
    });
  }

  handleStateChange(eventType) {
    if (
      eventType === "case-loaded" ||
      eventType === "reset" ||
      eventType === "custom-document-applied" ||
      eventType === "custom-overrides-updated" ||
      eventType === "receipt-issued"
    ) {
      this.receiptView.resetVerification();
    }
    this.renderAll();
    if (eventType === "receipt-issued") {
      this.receiptView.render(appState.lastReceipt, null);
      this.diffView.setMainTab("letter");
    }
  }

  _populateCustomOverrideInputs(fields) {
    if (!fields) return;
    const map = [
      ["custom-gross-input", fields.grossBilledCents],
      ["custom-payer-input", fields.payerAssessedOrOfferCents],
      ["custom-allowed-input", fields.allowedOrSocialCents],
      ["custom-deductible-input", fields.deductibleCents],
    ];
    for (const [id, cents] of map) {
      const el = byId(id);
      if (el) {
        el.value = Number.isInteger(cents) ? centsToAmount(cents).toFixed(2) : "0.00";
      }
    }
  }

  _clearCustomOverrideInputs() {
    for (const id of [
      "custom-gross-input",
      "custom-payer-input",
      "custom-allowed-input",
      "custom-deductible-input",
    ]) {
      const el = byId(id);
      if (el) el.value = "";
    }
  }

  _clearReplayTimer() {
    if (this._replayTimer !== null) {
      clearTimeout(this._replayTimer);
      this._replayTimer = null;
    }
    if (this._replaySubTimer !== null) {
      clearTimeout(this._replaySubTimer);
      this._replaySubTimer = null;
    }
  }

  openRecordedReplay() {
    const drawer = byId("recorded-replay-drawer");
    const list = byId("replay-beats-list");
    if (!drawer || !list) return;
    this._clearReplayTimer();
    this._replayIndex = 0;
    list.replaceChildren();
    drawer.hidden = false;
    const reducedMotion =
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reducedMotion) {
      while (this._replayIndex < RECORDED_REPLAY_BEATS.length) {
        this._renderReplayBeat(RECORDED_REPLAY_BEATS[this._replayIndex]);
        this._replayIndex += 1;
      }
      this._updateReplayControls();
      return;
    }
    this.advanceRecordedReplay(false);
  }

  advanceRecordedReplay(manual = false) {
    this._clearReplayTimer();
    if (this._replayIndex >= RECORDED_REPLAY_BEATS.length) {
      this._updateReplayControls();
      return;
    }
    const beat = RECORDED_REPLAY_BEATS[this._replayIndex];
    this._renderReplayBeat(beat);
    this._replayIndex += 1;
    this._updateReplayControls();
    if (!manual && this._replayIndex < RECORDED_REPLAY_BEATS.length) {
      this._replayTimer = setTimeout(() => {
        this._replayTimer = null;
        this.advanceRecordedReplay(false);
      }, 1100);
    }
  }

  closeRecordedReplay() {
    this._clearReplayTimer();
    const drawer = byId("recorded-replay-drawer");
    if (drawer) drawer.hidden = true;
  }

  _renderReplayBeat(beat) {
    const list = byId("replay-beats-list");
    if (!list || !beat) return;
    const li = document.createElement("li");
    li.className = `replay-beat is-${beat.tone}`;

    const head = document.createElement("div");
    head.className = "replay-beat-head";
    const actor = document.createElement("span");
    actor.className = "replay-beat-actor";
    actor.textContent = `${beat.step}. ${beat.actor}`;
    const tool = document.createElement("span");
    tool.className = "replay-beat-tool";
    tool.textContent = beat.tool;
    head.append(actor, tool);

    const body = document.createElement("p");
    body.className = "replay-beat-body";
    body.textContent = beat.body;

    li.append(head, body);
    list.append(li);

    const peerHost = hostOf(appState.getStatutoryDeskOrigin());
    if (beat.pulse === "byok") {
      this.topology.pulseByokActive({ modelLabel: "Recorded Trace" });
    } else if (beat.pulse === "airlock") {
      this.topology.pulseCleanAudit({ piiMasked: 8, peerHost });
    } else if (beat.pulse === "peer") {
      const reducedMotion =
        typeof window !== "undefined" &&
        typeof window.matchMedia === "function" &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      if (reducedMotion) {
        this.topology.pulsePeerApproved({ piiMasked: 8, ipiBlocked: 0, peerHost });
      } else {
        this.topology.setAwaitingConsent(true);
        this._replaySubTimer = setTimeout(() => {
          this._replaySubTimer = null;
          this.topology.pulsePeerApproved({ piiMasked: 8, ipiBlocked: 0, peerHost });
        }, 380);
      }
    } else if (beat.pulse === "receipt") {
      this.topology.pulseCleanAudit({ piiMasked: 8, peerHost });
    }
  }

  _updateReplayControls() {
    const counter = byId("replay-step-counter");
    const nextBtn = byId("btn-replay-next");
    if (counter) {
      counter.textContent = `Beat ${this._replayIndex} / ${RECORDED_REPLAY_BEATS.length}`;
    }
    if (nextBtn) {
      nextBtn.disabled = this._replayIndex >= RECORDED_REPLAY_BEATS.length;
    }
  }

  runAirlockVisualAudit() {
    const audit = appState.runAirlockAudit();
    const peerHost = hostOf(appState.getStatutoryDeskOrigin());
    if (audit.ipiBlockedCount > 0) {
      this.topology.pulseIpiBlocked({
        piiMasked: audit.piiMaskedCount,
        ipiBlocked: audit.ipiBlockedCount,
        peerHost,
      });
      appState.addTraceEntry(
        "IPI-FW",
        `Blocked [${audit.ipiRuleIds.join(", ")}] -> Quarantine Sink (0 packets crossed boundary)`,
        "BLOCKED",
      );
      this.updateBadge("blocked");
    } else {
      this.topology.pulseCleanAudit({
        piiMasked: audit.piiMaskedCount,
        peerHost,
      });
      appState.addTraceEntry(
        "RULES",
        `${audit.caseId}: ${audit.financialAudit.kpiLabel} = ${audit.financialAudit.disputedAmountFormatted} · ${audit.piiMaskedCount} PII masked`,
        "PASS",
      );
      this.updateBadge(appState.lastReceipt ? "verified" : "protected");
    }
    this.renderAll();
  }

  async openOrigin2ConsentCard() {
    const origin2 = await appState.resolveStatutoryDeskOrigin();
    const peerQuery = appState.evaluation?.zeroPiiPeerQuery;
    if (!peerQuery) return;

    const payload = {
      targetOrigin: origin2,
      bridgePath: "/bridge/action-bridge.html",
      toolCalls: peerQuery.toolCalls,
      rawPiiBytes: 0,
    };
    this._pendingConsentPayload = payload;

    const dialog = byId("peer-consent-dialog");
    const originNode = byId("consent-target-origin");
    const preNode = byId("consent-payload-pre");
    if (originNode) originNode.textContent = origin2;
    if (preNode) preNode.textContent = JSON.stringify(payload, null, 2);

    this.topology.setAwaitingConsent(true);
    this.updateBadge("awaiting-consent");
    appState.addTraceEntry(
      "CONSENT",
      `Consent Card opened for ${hostOf(origin2)} (rawPiiBytes: 0, awaiting explicit approval)`,
      "WARN",
    );
    this.renderVerdictStream();
    dialog?.showModal();
  }

  /**
   * Executes ONLY after the visitor explicitly clicks Approve on the Consent Card.
   * Dynamically mounts Origin 2's hidden bridge iframe and executes lookup_statutory_rights
   * and check_appeal_deadline SEQUENTIALLY (respecting action-transport.js L213 busy lock).
   */
  async executeApprovedOrigin2Call(payload) {
    const peerBtn = byId("btn-query-peer");
    const peerHost = hostOf(payload.targetOrigin);
    if (peerBtn) peerBtn.disabled = true;

    const bridgeUrl = `${payload.targetOrigin}${payload.bridgePath}`;
    const client = new ActionBridgeClient(bridgeUrl, "StatutoryRights Desk");
    const startedAt = performance.now();

    try {
      await client.connect(false);
      const catalog = await client.request("catalog");

      const responses = [];
      for (const call of payload.toolCalls) {
        const requestId =
          typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
            ? crypto.randomUUID()
            : `cl-${Date.now()}-${Math.random().toString(16).slice(2)}`;
        const result = await client.request("execute", {
          name: call.action,
          args: call.arguments,
          requestId,
          slyData: {},
        });
        responses.push({ action: call.action, result });
      }

      const latencyMs = Math.round(performance.now() - startedAt);
      const peerRecord = {
        ok: true,
        origin: payload.targetOrigin,
        host: peerHost,
        latencyMs,
        catalogCount: Array.isArray(catalog) ? catalog.length : 0,
        responses,
        rawPiiBytes: 0,
      };
      appState.recordPeerResult(peerRecord);

      this.topology.pulsePeerApproved({
        piiMasked: appState.redactionResult.stats.totalMasked,
        ipiBlocked: appState.ipiResult.blockedCount,
        peerHost,
      });
      appState.addTraceEntry(
        "ORIGIN-2",
        `${peerHost} answered ${responses.map((r) => r.action).join(" + ")} in ${latencyMs}ms (0 B PII)`,
        "PEER",
      );
      this.updateBadge("verified", peerHost);
      this.renderPeerResult(peerRecord);
    } catch (error) {
      this.topology.setAwaitingConsent(false);
      appState.addTraceEntry(
        "ORIGIN-2",
        `Cross-origin bridge unavailable at ${peerHost}: ${error.message}`,
        "WARN",
      );
      this.renderPeerResult({
        ok: false,
        origin: payload.targetOrigin,
        host: peerHost,
        error: error.message,
      });
    } finally {
      client.dispose();
      if (peerBtn) peerBtn.disabled = false;
      this.renderVerdictStream();
    }
  }

  async openManualSealFlow() {
    const state = appState.getAuditState();
    const args = {
      caseId: state.caseId,
      recipientLabel: state.recipientLabel,
      appealTrack: state.appealTrack,
      filingDeadline: state.filingDeadline,
      expectedVersion: state.version,
    };

    const reviewFn = window.__nsweb?.engine?.onActionConfirm;
    if (typeof reviewFn === "function") {
      try {
        const confirmed = await reviewFn([
          {
            action: "issue_appeal_receipt",
            origin: window.location.origin,
            effect: "irreversible",
            arguments: args,
          },
        ]);
        if (!confirmed) {
          appState.addTraceEntry("RECEIPT", "Visitor kept audit unsealed (0 writes committed).", "WARN");
          this.renderVerdictStream();
          return;
        }
        const sealed = await appState.issueAppealReceipt(args);
        if (!sealed.ok) {
          appState.addTraceEntry("RECEIPT", `Seal refused: ${sealed.reason}`, "BLOCKED");
          this.renderVerdictStream();
          return;
        }
        await this.receiptView.runVerify(true);
        this.updateBadge("verified");
      } catch (err) {
        appState.addTraceEntry("RECEIPT", `Pre-flight refused seal: ${err.message}`, "BLOCKED");
        this.renderVerdictStream();
      }
      return;
    }

    // Fallback if runtime not yet booted: still uses preflightIssueReceipt + explicit dialog
    const check = appState.preflightIssueReceipt(args);
    if (!check.ok) {
      appState.addTraceEntry("RECEIPT", `Pre-flight refused: ${check.reason}`, "BLOCKED");
      this.renderVerdictStream();
      return;
    }
    const confirmed = window.confirm(
      `Seal SHA-256 receipt for ${check.caseId} (${check.recipientLabel}, ${check.appealTrack}, deadline ${check.filingDeadline}, v${check.expectedVersion})?`,
    );
    if (confirmed) {
      await appState.issueAppealReceipt(args);
      await this.receiptView.runVerify(true);
      this.updateBadge("verified");
    }
  }

  renderAll() {
    const state = appState.getAuditState();
    const ev = appState.evaluation;

    // Topbar & command strip indicators
    const verEl = byId("state-version-badge");
    if (verEl) verEl.textContent = `v${state.version}`;

    const caseLabel = byId("active-case-label");
    if (caseLabel) caseLabel.textContent = appState.caseData.shortTitle;

    const hudStatus = byId("hud-airlock-status");
    if (hudStatus) {
      hudStatus.textContent = `LOCAL AIRLOCK · ${state.piiMaskedCount} MASKED · 0 B PII OUT`;
    }

    for (const pill of document.querySelectorAll("[data-case-id]")) {
      const active = pill.dataset.caseId === state.caseId;
      pill.classList.toggle("is-active", active);
      pill.setAttribute("aria-pressed", String(active));
    }

    const ipiBtn = byId("btn-toggle-ipi");
    if (ipiBtn) {
      ipiBtn.classList.toggle("is-armed", state.ipiAttackArmed);
      ipiBtn.setAttribute("aria-pressed", String(state.ipiAttackArmed));
      ipiBtn.textContent = state.ipiAttackArmed
        ? "Red-Team IPI: ARMED (Quarantined)"
        : "Arm Red-Team IPI Attack";
    }

    const sliderWrap = byId("policy-slider-wrap");
    if (sliderWrap) {
      sliderWrap.hidden = state.caseId !== "cn-nfra-short-term";
    }
    const slider = byId("policy-day-slider");
    if (slider) slider.value = String(appState.policyDay);
    const dayVal = byId("policy-day-value");
    if (dayVal) {
      const cleared = ev?.waitingPeriodAudit?.cleared;
      dayVal.textContent = `Day ${appState.policyDay} / 365 (${cleared ? "CLEARED" : "< 90d WAIT"})`;
    }

    const peerBtn = byId("btn-query-peer");
    if (peerBtn) {
      peerBtn.classList.toggle("is-verified", Boolean(appState.peerResult?.ok));
    }

    // Topology chips & peer host label
    this.topology.updateLabels({
      piiMasked: state.piiMaskedCount,
      ipiBlocked: state.ipiBlockedCount,
      peerHost: hostOf(appState.getStatutoryDeskOrigin()),
    });
    const chipPii = byId("chip-pii-masked");
    if (chipPii) chipPii.textContent = `PII Masked: ${state.piiMaskedCount}`;
    const chipIpi = byId("chip-ipi-blocked");
    if (chipIpi) {
      chipIpi.textContent = `IPI Quarantined: ${state.ipiBlockedCount}`;
      chipIpi.classList.toggle("is-crimson", state.ipiBlockedCount > 0);
    }
    const chipPeer = byId("chip-peer-status");
    if (chipPeer) {
      chipPeer.textContent = appState.peerResult?.ok
        ? `Origin 2: Verified (${appState.peerResult.latencyMs}ms)`
        : "Origin 2: Pre-Consent (0 Req)";
      chipPeer.classList.toggle("is-cyan", Boolean(appState.peerResult?.ok));
    }

    // Deterministic Math KPI & Gauge
    this.renderMathRail(ev);
    this.diffView.render(appState);
    this.renderVerdictStream();
    this.receiptView.render();
    this.updateBadge(
      this.receiptView.isTampered()
        ? "tampered"
        : state.ipiBlockedCount > 0
          ? "blocked"
          : appState.lastReceipt
            ? "verified"
            : "protected",
      appState.peerResult?.ok ? appState.peerResult.host : "",
    );
  }

  renderMathRail(ev) {
    if (!ev || !ev.ok) return;
    const fa = ev.financialAudit;
    const amountEl = byId("kpi-amount");
    const labelEl = byId("kpi-label");
    const deadlineEl = byId("kpi-deadline-chip");
    const fillEl = byId("gauge-fill");
    const markerEl = byId("gauge-marker");
    const leftLegend = byId("gauge-legend-left");
    const rightLegend = byId("gauge-legend-right");

    if (amountEl) {
      amountEl.textContent = fa.disputedAmountFormatted;
      amountEl.classList.remove("is-warn", "is-pass");
      if (ev.waitingPeriodAudit?.applicable && !ev.waitingPeriodAudit.cleared) {
        amountEl.classList.add("is-warn");
      }
    }
    if (labelEl) labelEl.textContent = fa.kpiLabel;
    if (deadlineEl) {
      deadlineEl.textContent = `Deadline ${ev.recommendedAppealTrack.filingDeadline} (${ev.recommendedAppealTrack.urgency})`;
    }

    const assessedPct = Math.max(4, Math.min(100, Math.round((fa.gauge?.assessedRatio ?? 0.5) * 100)));
    const capPct = Math.max(2, Math.min(98, Math.round((fa.gauge?.capRatio ?? 0.2) * 100)));
    if (fillEl) {
      fillEl.style.width = `${assessedPct}%`;
      fillEl.classList.remove("is-warn", "is-pass");
      if (ev.waitingPeriodAudit?.applicable && !ev.waitingPeriodAudit.cleared) {
        fillEl.classList.add("is-warn");
      } else if (ev.waitingPeriodAudit?.applicable && ev.waitingPeriodAudit.cleared) {
        fillEl.classList.add("is-pass");
      }
    }
    if (markerEl) markerEl.style.left = `${capPct}%`;
    if (leftLegend) {
      leftLegend.textContent = ev.waitingPeriodAudit?.applicable
        ? `90d Wait Threshold (${capPct}%)`
        : `Lawful Cap Marker (${capPct}%)`;
    }
    if (rightLegend) {
      rightLegend.textContent = ev.waitingPeriodAudit?.applicable
        ? `Policy Day ${ev.waitingPeriodAudit.policyDay} / 365`
        : `Assessed ${assessedPct}% of scale`;
    }

    // Itemized deterministic formula rows
    const tbody = byId("math-table-body");
    if (tbody) {
      tbody.replaceChildren();
      for (const item of fa.lineItems || []) {
        const tr = document.createElement("tr");
        const tdLabel = document.createElement("td");
        tdLabel.append(document.createTextNode(item.label));
        const formula = document.createElement("span");
        formula.className = "math-formula";
        formula.textContent = item.formula;
        tdLabel.append(formula);
        const tdVal = document.createElement("td");
        tdVal.textContent = item.formatted;
        tr.append(tdLabel, tdVal);
        tbody.append(tr);
      }
    }

    // Regulatory findings
    const findingsEl = byId("findings-list");
    if (findingsEl) {
      findingsEl.replaceChildren();
      for (const f of ev.regulatoryFindings || []) {
        const row = document.createElement("div");
        row.className = `finding-row is-${String(f.severity || "high").toLowerCase()}`;
        const cite = document.createElement("span");
        cite.className = "finding-citation";
        cite.textContent = `${f.citation} · ${f.severity}`;
        const title = document.createElement("div");
        title.textContent = f.title;
        row.append(cite, title);
        findingsEl.append(row);
      }
    }
  }

  renderPeerResult(record) {
    const box = byId("peer-result-box");
    if (!box) return;
    box.hidden = false;
    box.replaceChildren();

    const header = document.createElement("div");
    header.className = "mono";
    header.style.marginBottom = "6px";
    header.style.color = record.ok ? "var(--peer-cyan)" : "var(--signal-amber)";
    header.textContent = record.ok
      ? `ORIGIN 2 VERIFIED (${record.host}) · ${record.latencyMs}ms · 0 B Raw PII`
      : `ORIGIN 2 BRIDGE NOTE (${record.host})`;
    box.append(header);

    if (!record.ok) {
      const msg = document.createElement("div");
      msg.textContent = `${record.error} — Start Origin 2 on ${record.origin} or open StatutoryRights Desk directly.`;
      box.append(msg);
      return;
    }

    const rulesCall = record.responses.find((r) => r.action === "lookup_statutory_rights")?.result;
    const deadlineCall = record.responses.find((r) => r.action === "check_appeal_deadline")?.result;

    if (rulesCall?.rules?.length) {
      for (const rule of rulesCall.rules.slice(0, 2)) {
        const line = document.createElement("div");
        line.style.marginBottom = "4px";
        line.textContent = `${rule.citation} — ${rule.officialTitle}`;
        box.append(line);
      }
    }
    if (deadlineCall?.tracks?.length) {
      const trackSummary = document.createElement("div");
      trackSummary.className = "mono";
      trackSummary.style.marginTop = "4px";
      trackSummary.style.color = "var(--text-secondary)";
      trackSummary.textContent = deadlineCall.tracks
        .slice(0, 2)
        .map((t) => `${t.trackName}: ${t.deadlineIso} (${t.status})`)
        .join(" | ");
      box.append(trackSummary);
    }
  }

  renderVerdictStream() {
    const container = byId("verdict-stream");
    if (!container) return;
    container.replaceChildren();
    for (const row of appState.traceLog.slice(0, 12)) {
      const el = document.createElement("div");
      el.className = "verdict-row";

      const delta = document.createElement("span");
      delta.className = "verdict-delta";
      delta.textContent = `+${row.deltaMs}ms`;

      const stage = document.createElement("span");
      stage.className = "verdict-stage";
      stage.textContent = row.stage;

      const detail = document.createElement("span");
      detail.className = "verdict-detail";
      detail.textContent = row.detail;

      const status = document.createElement("span");
      status.className = `verdict-status is-${row.status}`;
      status.textContent = row.status;

      el.append(delta, stage, detail, status);
      container.append(el);
    }
  }

  updateBadge(status, peerOrigin = "") {
    const badge = byId("live-claimlens-badge");
    if (!badge || typeof badge.updateTelemetry !== "function") return;
    badge.updateTelemetry({
      status,
      piiMasked: appState.redactionResult?.stats?.totalMasked ?? 0,
      ipiBlocked: appState.ipiResult?.blockedCount ?? 0,
      rawPiiBytes: 0,
      receiptHash: appState.lastReceipt?.chain?.chainRootSha256 ?? "",
      peerOrigin: peerOrigin || appState.peerResult?.host || "",
    });
  }
}

if (typeof window !== "undefined") {
  const workbench = new ClaimLensWorkbench();
  window.__claimlensWorkbench = workbench;
  void workbench.init();
}
