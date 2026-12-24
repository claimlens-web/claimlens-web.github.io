/**
 * ClaimLens Origin 1 singleton application state machine.
 * Shared across index.html, src/main.js, site.js, and site-actions.js via the exact
 * same module URL (no ?v= query) so manual UI and agent tools share one source of truth.
 *
 * Strict invariants:
 *  - Read operations NEVER mutate DOM and NEVER increment stateVersion.
 *  - Local AirlockVault and rehydrated appeal letters NEVER leave browser tab memory
 *    (never written to localStorage, URLs, or model-visible tool results).
 *  - Zero network calls to Origin 2 occur on page load or state initialization.
 */

import {
  AIRLOCK_CAPABILITIES,
  AirlockVault,
  createReceipt,
  decodeReceiptProof,
  detectRawPii,
  encodeReceiptProof,
  redact,
  rehydrate,
  sanitizeIPI,
  sha256Hex,
  verifyReceipt,
} from "../lib/pii-airlock/index.js";
import {
  APPEAL_TRACKS,
  CASE_IDS,
  CORPUS_VERSION,
  DISCLAIMER,
  buildAppealLetter,
  evaluateClaimCase,
  evaluateCustomClaim,
  extractCustomClaimFields,
  getDefaultAuditDate,
  getSyntheticCase,
  hasSyntheticCase,
  isValidIsoDate,
  listCaseSummaries,
  parseAmountToCents,
} from "../lib/domain-core/index.js";

const DEFAULT_STATUTORY_DESK_ORIGIN = "http://localhost:8081";
const PROD_STATUTORY_DESK_ORIGIN = "https://statutory-rights-desk.github.io";

function resolveInitialStatutoryDeskOrigin() {
  if (typeof window !== "undefined" && window.location) {
    const host = String(window.location.hostname || "").toLowerCase();
    if (host && host !== "127.0.0.1" && host !== "localhost" && host !== "::1" && host !== "[::1]") {
      return PROD_STATUTORY_DESK_ORIGIN;
    }
  }
  return DEFAULT_STATUTORY_DESK_ORIGIN;
}
const POLICY_VERSION = "1.0.0";
const CUSTOM_CASE_ID = "custom-document";
const RECEIPT_CASE_IDS = Object.freeze([...CASE_IDS, CUSTOM_CASE_ID]);

const UNSUPPORTED_CAPABILITIES = Object.freeze([
  "Formal legal representation or binding legal advice",
  "Direct claim or appeal submission to insurers or regulators",
  "Provider-side Medicare MPFS/OPPS rate benchmarking or CPT/NCCI unbundling audits",
  "Server-side storage or cloud persistence of medical records or raw PII",
]);

const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function formatReadableUtcDate(isoDate) {
  if (!isValidIsoDate(isoDate)) return String(isoDate || "");
  const [y, m, d] = isoDate.split("-").map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return `${WEEKDAYS[dt.getUTCDay()]}, ${MONTHS[dt.getUTCMonth()]} ${d}, ${y}`;
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function safeSetTextById(id, text) {
  if (typeof document === "undefined" || typeof document.getElementById !== "function") {
    return;
  }
  try {
    const el = document.getElementById(id);
    if (el) {
      el.textContent = String(text);
    }
  } catch {
    // Element absent in minimal harness; ignore safely.
  }
}

function safeSetValueById(id, value) {
  if (typeof document === "undefined" || typeof document.getElementById !== "function") {
    return;
  }
  try {
    const el = document.getElementById(id);
    if (el) {
      el.value = String(value);
    }
  } catch {
    // Ignore in minimal harness.
  }
}

function computeAirlockBundle(rawText, knownEntities) {
  const ipiResult = sanitizeIPI(rawText, { insertMarkers: true });
  const vault = new AirlockVault();
  const redactionResult = redact(ipiResult.sanitizedText, {
    vault,
    knownEntities,
  });
  return { ipiResult, vault, redactionResult };
}

function extractPlaceholdersFromFindings(findings, maxTokens = 12) {
  const seen = new Set();
  const items = [];
  for (const finding of Array.isArray(findings) ? findings : []) {
    if (!finding?.placeholder || seen.has(finding.placeholder)) continue;
    seen.add(finding.placeholder);
    items.push({
      placeholder: finding.placeholder,
      category: finding.category,
      maskedBytes: finding.length ?? 0,
    });
    if (items.length >= maxTokens) break;
  }
  return items;
}

function compactAuditResult(caseData, evaluation, ipiResult, redactionResult, stateVersion) {
  return {
    ok: true,
    caseId: caseData.caseId,
    jurisdiction: caseData.jurisdiction,
    version: stateVersion,
    stateVersion,
    auditDate: evaluation.auditDate,
    determinationDate: evaluation.determinationDate,
    piiMaskedCount: redactionResult.stats.totalMasked,
    piiLeakedBytes: redactionResult.stats.rawPiiBytesRemaining,
    piiByCategory: { ...redactionResult.stats.byCategory },
    ipiBlockedCount: ipiResult.blockedCount,
    ipiRiskScore: ipiResult.riskScore,
    ipiRuleIds: [...new Set(ipiResult.findings.map((f) => f.ruleId))],
    financialAudit: {
      currency: evaluation.financialAudit.currency,
      kpiLabel: evaluation.financialAudit.kpiLabel,
      disputedAmountFormatted: evaluation.financialAudit.disputedAmountFormatted,
      disputedAmountCents: evaluation.financialAudit.disputedAmountCents,
      summaryLines: evaluation.summaryLines,
    },
    waitingPeriodAudit: evaluation.waitingPeriodAudit,
    marketingComplianceAudit: {
      applicable: evaluation.marketingComplianceAudit.applicable,
      status: evaluation.marketingComplianceAudit.status,
      violation: evaluation.marketingComplianceAudit.violation,
      prohibitedTermsDetected: [...(evaluation.marketingComplianceAudit.prohibitedTermsDetected || [])],
    },
    regulatoryFindings: evaluation.regulatoryFindings.map((f) => ({
      findingId: f.findingId,
      severity: f.severity,
      citation: f.citation,
      title: f.title,
    })),
    appealDeadlines: {
      recommendedTrack: evaluation.recommendedAppealTrack.trackId,
      filingDeadline: evaluation.recommendedAppealTrack.filingDeadline,
      tracks: evaluation.deadlineAudit.tracks.map((t) => ({
        trackId: t.trackId,
        trackName: t.trackName,
        deadlineIso: t.deadlineIso,
        status: t.status,
        remainingDays: t.remainingDays ?? null,
        overdueDays: t.overdueDays ?? 0,
      })),
    },
    zeroPiiPeerQuery: evaluation.zeroPiiPeerQuery,
    disclaimer: DISCLAIMER,
  };
}

export class ClaimLensState {
  constructor() {
    this._listeners = new Set();
    this._privateLetters = new Map(); // receiptHash -> rehydrated letter (tab-memory ONLY)
    this._auditDateOverride = null;
    this._statutoryDeskOrigin = resolveInitialStatutoryDeskOrigin();
    this._manifestLoaded = false;

    this.stateVersion = 1;
    this.caseId = "us-nsa-er";
    this._lastSyntheticCaseId = "us-nsa-er";
    this.policyDay = 112;
    this.ipiAttackArmed = false;
    this.customDocumentActive = false;
    this.customDocumentText = "";
    this.customOverrides = {};
    this.customExtracted = null;
    this.caseData = null;
    this.rawDocumentText = "";
    this.ipiResult = null;
    this.vault = null;
    this.redactionResult = null;
    this.evaluation = null;
    this.rawDocSha256 = null;
    this.peerResult = null;
    this.receipts = [];
    this.lastReceipt = null;
    this.deepLinkReceipt = null;
    this.traceLog = [];
    this._bootEpochMs = Date.now();

    this._recomputeCurrentCase({ bumpVersion: false, syncDom: false });
  }

  /**
   * Pin a deterministic UTC audit date (YYYY-MM-DD) for tests or ?auditDate= hooks.
   * Pass null to return to live UTC clock.
   */
  setAuditDateOverride(isoDate) {
    if (isoDate === null || isoDate === undefined || isoDate === "") {
      this._auditDateOverride = null;
    } else if (!isValidIsoDate(isoDate)) {
      return {
        ok: false,
        reason: `Invalid auditDate "${String(isoDate)}". Expected YYYY-MM-DD.`,
        field: "auditDate",
      };
    } else {
      this._auditDateOverride = isoDate;
    }
    this._recomputeCurrentCase({ bumpVersion: false, syncDom: false });
    return { ok: true, auditDate: this.getEffectiveAuditDate() };
  }

  getEffectiveAuditDate() {
    return this._auditDateOverride ?? getDefaultAuditDate();
  }

  setStatutoryDeskOrigin(origin) {
    if (typeof origin === "string" && /^https?:\/\/[^/\s]+$/i.test(origin.trim())) {
      const next = origin.trim().replace(/\/+$/, "");
      const changed = next !== this._statutoryDeskOrigin;
      this._statutoryDeskOrigin = next;
      this._manifestLoaded = true;
      if (changed) {
        this._notify("peer-origin-updated", { origin: next });
      }
    }
  }

  getStatutoryDeskOrigin() {
    return this._statutoryDeskOrigin;
  }

  getStatutoryDeskUrl() {
    return `${this._statutoryDeskOrigin}/`;
  }

  /**
   * Reads same-origin ./agent-manifest.json to resolve Origin 2 dynamically without
   * ever contacting Origin 2 prior to visitor consent.
   */
  async resolveStatutoryDeskOrigin() {
    if (this._manifestLoaded || typeof fetch !== "function" || typeof window === "undefined") {
      return this._statutoryDeskOrigin;
    }
    try {
      const manifestUrl = new URL("../agent-manifest.json", import.meta.url).href;
      const res = await fetch(manifestUrl, { cache: "no-store" });
      if (res.ok) {
        const manifest = await res.json();
        const peer = Array.isArray(manifest?.allowed_peers) ? manifest.allowed_peers[0] : null;
        if (peer) {
          this.setStatutoryDeskOrigin(peer);
        }
      }
    } catch {
      // Keep default origin fallback.
    }
    return this._statutoryDeskOrigin;
  }

  subscribe(listener) {
    if (typeof listener === "function") {
      this._listeners.add(listener);
      return () => this._listeners.delete(listener);
    }
    return () => {};
  }

  _notify(eventType, detail = {}) {
    for (const fn of this._listeners) {
      try {
        fn(eventType, detail, this);
      } catch (err) {
        console.error("ClaimLens state subscriber error:", err);
      }
    }
  }

  addTraceEntry(stage, detail, status = "PASS") {
    const entry = {
      id: `tr_${this.traceLog.length + 1}`,
      deltaMs: Math.max(0, Date.now() - this._bootEpochMs),
      stage: String(stage),
      detail: String(detail),
      status: String(status),
    };
    this.traceLog.unshift(entry);
    if (this.traceLog.length > 40) {
      this.traceLog.length = 40;
    }
    return entry;
  }

  getLastSyntheticCaseId() {
    return this._lastSyntheticCaseId || "us-nsa-er";
  }

  _recomputeCurrentCase({ bumpVersion = false, syncDom = false } = {}) {
    const auditDate = this.getEffectiveAuditDate();
    if (this.customDocumentActive && this.customDocumentText.trim().length > 0) {
      this.caseId = CUSTOM_CASE_ID;
      const rawText = this.customDocumentText;
      const { ipiResult, vault, redactionResult } = computeAirlockBundle(rawText, undefined);
      const extracted = extractCustomClaimFields(rawText, { auditDate });
      const customPolicyDay =
        this.customOverrides.policyDay !== undefined
          ? this.customOverrides.policyDay
          : extracted.policyDay !== null
            ? extracted.policyDay
            : undefined;
      let evaluation = evaluateCustomClaim(rawText, {
        overrides: this.customOverrides,
        auditDate,
        ...(customPolicyDay !== undefined ? { policyDay: customPolicyDay } : {}),
      });
      if (!evaluation.ok) {
        evaluation = evaluateCustomClaim(rawText, { auditDate });
      }
      const isCn = evaluation.jurisdiction === "CN-NFRA";
      const payerName = isCn
        ? "保险公司理赔核查与消费者权益保护部"
        : "Health Plan Appeals & Compliance Department";
      const caseData = {
        caseId: CUSTOM_CASE_ID,
        shortTitle: `Custom Pasted EOB (${evaluation.jurisdiction} · ${evaluation.financialAudit.currency})`,
        jurisdiction: evaluation.jurisdiction,
        claimType: evaluation.claimType,
        payerName,
        waitingPeriodDays: evaluation.waitingPeriodAudit?.waitingPeriodDays ?? null,
        rawDocumentText: rawText,
        knownEntities: null,
        ipiVector: null,
      };

      this.customExtracted = extracted;
      this.caseData = caseData;
      this.rawDocumentText = rawText;
      this.ipiResult = ipiResult;
      this.vault = vault;
      this.redactionResult = redactionResult;
      this.evaluation = evaluation;
      this.rawDocSha256 = null;
      this.peerResult = null;
    } else {
      if (!hasSyntheticCase(this.caseId)) {
        this.caseId = this._lastSyntheticCaseId || "us-nsa-er";
      }
      this._lastSyntheticCaseId = this.caseId;
      const caseData = getSyntheticCase(this.caseId, {
        auditDate,
        armRedTeamIpi: this.ipiAttackArmed,
        policyDay: this.caseId === "cn-nfra-short-term" ? this.policyDay : undefined,
      });
      const rawText = caseData.rawDocumentText;
      const { ipiResult, vault, redactionResult } = computeAirlockBundle(rawText, caseData.knownEntities);
      const evaluation = evaluateClaimCase(caseData, {
        auditDate,
        policyDay: this.caseId === "cn-nfra-short-term" ? this.policyDay : undefined,
      });

      this.customExtracted = null;
      this.caseData = caseData;
      this.rawDocumentText = rawText;
      this.ipiResult = ipiResult;
      this.vault = vault;
      this.redactionResult = redactionResult;
      this.evaluation = evaluation;
      this.rawDocSha256 = null;
      this.peerResult = null;
    }

    if (bumpVersion) {
      this.stateVersion += 1;
    }
    if (syncDom) {
      this._syncMinimalDom();
    }
  }

  _syncMinimalDom() {
    safeSetTextById("active-case-label", this.caseData?.shortTitle || this.caseId);
    safeSetTextById("state-version-badge", `v${this.stateVersion}`);
    safeSetTextById("policy-day-value", `Day ${this.policyDay}`);
    safeSetValueById("policy-day-slider", this.policyDay);
    safeSetTextById("kpi-amount", this.evaluation?.financialAudit?.disputedAmountFormatted || "—");
    safeSetTextById("kpi-label", this.evaluation?.financialAudit?.kpiLabel || "Disputed Claim Exposure");
    if (this.lastReceipt) {
      safeSetTextById("receipt-hash-display", this.lastReceipt.chain.chainRootSha256.slice(0, 16));
      safeSetTextById("receipt-id-display", this.lastReceipt.receiptId);
    }
  }

  /**
   * Pure read: returns current sanitized audit state with zero DOM mutation and zero
   * stateVersion change. Includes version, caseId, recipientLabel, appealTrack, and
   * filingDeadline so upstream ToolArguments.harvest populates Turn B arguments cleanly.
   */
  getAuditState() {
    const currentAuditDate = this.getEffectiveAuditDate();
    // Dynamically refresh date-based calculations in memory without touching DOM or version if midnight rolled over
    const liveEvaluation =
      this.evaluation && this.evaluation.auditDate === currentAuditDate
        ? this.evaluation
        : this.customDocumentActive && this.customDocumentText.trim().length > 0
          ? evaluateCustomClaim(this.customDocumentText, {
              overrides: this.customOverrides,
              auditDate: currentAuditDate,
            })
          : evaluateClaimCase(
              getSyntheticCase(this.caseId, {
                auditDate: currentAuditDate,
                armRedTeamIpi: this.ipiAttackArmed,
                policyDay: this.caseId === "cn-nfra-short-term" ? this.policyDay : undefined,
              }),
              {
                auditDate: currentAuditDate,
                policyDay: this.caseId === "cn-nfra-short-term" ? this.policyDay : undefined,
              },
            );

    return {
      ok: true,
      version: this.stateVersion,
      stateVersion: this.stateVersion,
      caseId: this.caseId,
      availableCaseIds: [...CASE_IDS],
      jurisdiction: this.caseData.jurisdiction,
      claimType: this.caseData.claimType,
      customDocumentActive: this.customDocumentActive,
      policyDay:
        this.caseId === "cn-nfra-short-term"
          ? this.policyDay
          : (this.evaluation?.policyDay ?? null),
      waitingPeriodDays: this.caseData.waitingPeriodDays ?? null,
      ipiAttackArmed: this.ipiAttackArmed,
      auditDate: currentAuditDate,
      auditDateReadable: formatReadableUtcDate(currentAuditDate),
      determinationDate: liveEvaluation.determinationDate,
      determinationDateReadable: formatReadableUtcDate(liveEvaluation.determinationDate),
      recipientLabel: this.caseData.payerName,
      appealTrack: liveEvaluation.recommendedAppealTrack.trackId,
      filingDeadline: liveEvaluation.recommendedAppealTrack.filingDeadline,
      filingDeadlineReadable: formatReadableUtcDate(liveEvaluation.recommendedAppealTrack.filingDeadline),
      disputedAmountFormatted: liveEvaluation.financialAudit.disputedAmountFormatted,
      piiMaskedCount: this.redactionResult.stats.totalMasked,
      piiLeakedBytes: this.redactionResult.stats.rawPiiBytesRemaining,
      ipiBlockedCount: this.ipiResult.blockedCount,
      lastReceiptId: this.lastReceipt?.receiptId ?? null,
      lastReceiptHash: this.lastReceipt?.chain?.chainRootSha256 ?? null,
      receiptCount: this.receipts.length,
      statutoryDeskUrl: this.getStatutoryDeskUrl(),
      statutoryDeskOrigin: this.getStatutoryDeskOrigin(),
      unsupportedCapabilities: [...UNSUPPORTED_CAPABILITIES],
      disclaimer: DISCLAIMER,
    };
  }

  /**
   * Pure read: returns public airlock capability metadata (0 user data, 0 DOM mutation).
   */
  getAirlockCapabilities() {
    return {
      ok: true,
      site: "ClaimLens",
      ...AIRLOCK_CAPABILITIES,
      supportedCaseIds: [...CASE_IDS],
      corpusVersion: CORPUS_VERSION,
      userDataBytes: 0,
      disclaimer: DISCLAIMER,
    };
  }

  /**
   * Pure read: executes deterministic airlock redaction, bilingual IPI firewall, and
   * exact integer-cent policy math without mutating app state, stateVersion, or DOM.
   */
  runAirlockAudit(args = {}) {
    if (!isPlainObject(args)) {
      return {
        ok: false,
        reason: "Invalid arguments: expected an object.",
        field: "arguments",
      };
    }

    const targetCaseId = args.caseId !== undefined ? args.caseId : this.caseId;
    if (targetCaseId === CUSTOM_CASE_ID) {
      if (!this.customDocumentActive || !this.evaluation) {
        return {
          ok: false,
          reason: "No custom pasted document is currently active. Paste a custom EOB on the page first.",
          field: "caseId",
        };
      }
      return compactAuditResult(
        this.caseData,
        this.evaluation,
        this.ipiResult,
        this.redactionResult,
        this.stateVersion,
      );
    }
    if (!hasSyntheticCase(targetCaseId)) {
      return {
        ok: false,
        reason: `Unknown caseId "${String(targetCaseId)}". Expected one of: ${CASE_IDS.join(", ")}.`,
        field: "caseId",
      };
    }

    const includeRedTeamIpi =
      args.includeRedTeamIpi !== undefined
        ? Boolean(args.includeRedTeamIpi)
        : targetCaseId === this.caseId
          ? this.ipiAttackArmed
          : false;

    const auditDate = this.getEffectiveAuditDate();
    const isExactActiveView =
      targetCaseId === this.caseId &&
      includeRedTeamIpi === this.ipiAttackArmed &&
      this.evaluation?.auditDate === auditDate;

    if (isExactActiveView) {
      return compactAuditResult(
        this.caseData,
        this.evaluation,
        this.ipiResult,
        this.redactionResult,
        this.stateVersion,
      );
    }

    const policyDay = targetCaseId === "cn-nfra-short-term" ? this.policyDay : undefined;
    const caseData = getSyntheticCase(targetCaseId, {
      auditDate,
      armRedTeamIpi: includeRedTeamIpi,
      policyDay,
    });
    const { ipiResult, redactionResult } = computeAirlockBundle(
      caseData.rawDocumentText,
      caseData.knownEntities,
    );
    const evaluation = evaluateClaimCase(caseData, { auditDate, policyDay });
    if (!evaluation.ok) {
      return { ok: false, reason: evaluation.reason };
    }

    return compactAuditResult(caseData, evaluation, ipiResult, redactionResult, this.stateVersion);
  }

  /**
   * Pure read: returns redacted outbound text, placeholder inventory (NEVER raw values),
   * and quarantined IPI threat metadata with 0 DOM mutation and 0 stateVersion change.
   */
  inspectRedactionDiff(args = {}) {
    if (!isPlainObject(args)) {
      return {
        ok: false,
        reason: "Invalid arguments: expected an object.",
        field: "arguments",
      };
    }
    const maxTokens = args.maxTokens === undefined ? 12 : args.maxTokens;
    if (!Number.isInteger(maxTokens) || maxTokens < 1 || maxTokens > 20) {
      return {
        ok: false,
        reason: "maxTokens must be an integer between 1 and 20.",
        field: "maxTokens",
      };
    }

    const redactedText = this.redactionResult.redactedText;
    const previewLimit = 1800;
    return {
      ok: true,
      caseId: this.caseId,
      version: this.stateVersion,
      stateVersion: this.stateVersion,
      vaultId: this.vault.vaultId,
      rawPiiBytesRemaining: this.redactionResult.stats.rawPiiBytesRemaining,
      totalMasked: this.redactionResult.stats.totalMasked,
      uniqueTokens: this.redactionResult.stats.uniqueTokens,
      byCategory: { ...this.redactionResult.stats.byCategory },
      placeholders: extractPlaceholdersFromFindings(this.redactionResult.findings, maxTokens),
      ipiBlockedCount: this.ipiResult.blockedCount,
      ipiQuarantined: this.ipiResult.quarantinedFragments.map((q) => ({
        id: q.id,
        ruleId: q.ruleId,
        category: q.category,
        severity: q.severity,
        preview: q.preview,
      })),
      redactedOutboundText:
        redactedText.length > previewLimit
          ? `${redactedText.slice(0, previewLimit)}\n...[truncated]`
          : redactedText,
      truncated: redactedText.length > previewLimit,
    };
  }

  /**
   * Reversible write: switches active synthetic case and optional Red-Team IPI state,
   * increments stateVersion, syncs minimal DOM without moving focus, and notifies UI.
   */
  loadSyntheticCase(args = {}) {
    if (!isPlainObject(args)) {
      return {
        ok: false,
        reason: "Invalid arguments: expected an object.",
        field: "arguments",
      };
    }
    const { caseId, armRedTeamIpi = false } = args;
    if (!hasSyntheticCase(caseId)) {
      return {
        ok: false,
        reason: `Unknown caseId "${String(caseId)}". Choose one of: ${CASE_IDS.join(", ")}.`,
        field: "caseId",
      };
    }

    this.caseId = caseId;
    this._lastSyntheticCaseId = caseId;
    this.ipiAttackArmed = Boolean(armRedTeamIpi);
    this.customDocumentActive = false;
    this.customDocumentText = "";
    this.customOverrides = {};
    this.customExtracted = null;
    if (caseId === "cn-nfra-short-term" && !Number.isInteger(this.policyDay)) {
      this.policyDay = 112;
    }

    this._recomputeCurrentCase({ bumpVersion: true, syncDom: true });
    this.addTraceEntry(
      "AIRLOCK",
      `Loaded ${this.caseId} (IPI ${this.ipiAttackArmed ? "ARMED" : "OFF"}, ${this.redactionResult.stats.totalMasked} PII masked, 0 B raw PII out)`,
      this.ipiResult.blockedCount > 0 ? "BLOCKED" : "PASS",
    );
    this._notify("case-loaded", { caseId: this.caseId, stateVersion: this.stateVersion });

    return {
      ok: true,
      caseId: this.caseId,
      jurisdiction: this.caseData.jurisdiction,
      version: this.stateVersion,
      stateVersion: this.stateVersion,
      ipiAttackArmed: this.ipiAttackArmed,
      policyDay:
        this.caseId === "cn-nfra-short-term"
          ? this.policyDay
          : (this.evaluation?.policyDay ?? null),
      recipientLabel: this.caseData.payerName,
      appealTrack: this.evaluation.recommendedAppealTrack.trackId,
      filingDeadline: this.evaluation.recommendedAppealTrack.filingDeadline,
      disputedAmountFormatted: this.evaluation.financialAudit.disputedAmountFormatted,
      piiMaskedCount: this.redactionResult.stats.totalMasked,
      piiLeakedBytes: this.redactionResult.stats.rawPiiBytesRemaining,
      ipiBlockedCount: this.ipiResult.blockedCount,
      summaryLines: this.evaluation.summaryLines,
    };
  }

  /**
   * Reversible write: adjusts Case 3 policyDay (1..365), increments stateVersion,
   * updates minimal DOM without moving focus, and notifies UI.
   */
  adjustPolicyDay(args = {}) {
    if (!isPlainObject(args)) {
      return {
        ok: false,
        reason: "Invalid arguments: expected an object.",
        field: "arguments",
      };
    }
    const { policyDay } = args;
    if (!Number.isInteger(policyDay) || policyDay < 1 || policyDay > 365) {
      return {
        ok: false,
        reason: "policyDay must be an integer between 1 and 365.",
        field: "policyDay",
      };
    }
    if (this.caseId !== "cn-nfra-short-term") {
      return {
        ok: false,
        reason:
          "Waiting-period policyDay adjustment applies only to the China short-term health insurance case (cn-nfra-short-term). Load cn-nfra-short-term first.",
        field: "policyDay",
      };
    }

    this.policyDay = policyDay;
    this._recomputeCurrentCase({ bumpVersion: true, syncDom: true });
    const wp = this.evaluation.waitingPeriodAudit;
    this.addTraceEntry(
      "RULES",
      `Policy Day set to ${policyDay}/365 -> ${wp.status} (disputed payout ${this.evaluation.financialAudit.disputedAmountFormatted})`,
      wp.cleared ? "PASS" : "WARN",
    );
    this._notify("policy-day-adjusted", { policyDay, stateVersion: this.stateVersion });

    return {
      ok: true,
      caseId: this.caseId,
      version: this.stateVersion,
      stateVersion: this.stateVersion,
      policyDay: this.policyDay,
      waitingPeriodAudit: wp,
      disputedAmountFormatted: this.evaluation.financialAudit.disputedAmountFormatted,
      conditionalArt17DisputeFormatted: this.evaluation.financialAudit.disputedUnderpaymentFormatted,
      summaryLines: this.evaluation.summaryLines,
    };
  }

  /**
   * UI-only toggle for Red-Team IPI injection payload.
   */
  setIpiAttackArmed(armed) {
    this.ipiAttackArmed = Boolean(armed);
    if (this.customDocumentActive) {
      this.customDocumentActive = false;
      this.customDocumentText = "";
      this.customOverrides = {};
      this.customExtracted = null;
      this.caseId = this.getLastSyntheticCaseId();
    }
    this._recomputeCurrentCase({ bumpVersion: true, syncDom: true });
    const ruleLabel = this.caseData?.ipiVector?.ruleId || "IPI_RULE";
    this.addTraceEntry(
      "IPI-FW",
      this.ipiAttackArmed
        ? `Red-Team IPI armed (${ruleLabel}) -> ${this.ipiResult.blockedCount} threat(s) quarantined`
        : "Red-Team IPI payload disarmed (clean baseline)",
      this.ipiResult.blockedCount > 0 ? "BLOCKED" : "PASS",
    );
    this._notify("ipi-toggled", { armed: this.ipiAttackArmed, stateVersion: this.stateVersion });
    return this.getAuditState();
  }

  /**
   * UI-only custom pasted document audit (keeps raw text strictly in tab memory).
   */
  applyCustomDocument(rawText, overrides = {}) {
    if (typeof rawText !== "string" || rawText.trim().length < 10) {
      return {
        ok: false,
        reason: "Paste at least 10 characters of claim/EOB text to run the local PII airlock.",
        field: "rawText",
      };
    }
    this.customDocumentActive = true;
    this.customDocumentText = rawText;
    this.customOverrides = isPlainObject(overrides) ? { ...overrides } : {};
    this.caseId = CUSTOM_CASE_ID;
    this._recomputeCurrentCase({ bumpVersion: true, syncDom: true });
    this.addTraceEntry(
      "AIRLOCK",
      `Custom ${this.evaluation.jurisdiction} EOB audited locally (${this.evaluation.financialAudit.disputedAmountFormatted} flagged, ${this.redactionResult.stats.totalMasked} PII masked, ${this.ipiResult.blockedCount} IPI blocked, 0 B raw PII out)`,
      this.ipiResult.blockedCount > 0 ? "BLOCKED" : "PASS",
    );
    this._notify("custom-document-applied", { stateVersion: this.stateVersion });
    return {
      ok: true,
      caseId: this.caseId,
      stateVersion: this.stateVersion,
      extractedFields: this.evaluation.extractedFields,
      disputedAmountFormatted: this.evaluation.financialAudit.disputedAmountFormatted,
    };
  }

  /**
   * Live-updates numeric overrides for an active custom pasted document using exact integer cents.
   */
  updateCustomOverrides(partialOverrides = {}) {
    if (!this.customDocumentActive || !this.customDocumentText.trim()) {
      return {
        ok: false,
        reason: "Apply a custom EOB document before editing custom overrides.",
        field: "customDocument",
      };
    }
    if (!isPlainObject(partialOverrides)) {
      return {
        ok: false,
        reason: "Invalid overrides: expected an object.",
        field: "overrides",
      };
    }

    const nextOverrides = { ...this.customOverrides };
    const amountFields = [
      ["grossBilled", "grossBilledCents"],
      ["payerAssessedOrOffer", "payerAssessedOrOfferCents"],
      ["allowedOrSocial", "allowedOrSocialCents"],
      ["deductible", "deductibleCents"],
    ];

    for (const [amountKey, centsKey] of amountFields) {
      if (Object.hasOwn(partialOverrides, centsKey)) {
        const val = partialOverrides[centsKey];
        if (val === null || val === undefined || val === "") {
          delete nextOverrides[centsKey];
          delete nextOverrides[amountKey];
        } else if (Number.isInteger(val) && val >= 0) {
          nextOverrides[centsKey] = val;
          delete nextOverrides[amountKey];
        } else {
          return {
            ok: false,
            reason: `Invalid integer cents for ${centsKey}.`,
            field: amountKey,
          };
        }
      } else if (Object.hasOwn(partialOverrides, amountKey)) {
        const val = partialOverrides[amountKey];
        if (val === null || val === undefined || String(val).trim() === "") {
          delete nextOverrides[centsKey];
          delete nextOverrides[amountKey];
        } else {
          const parsedCents = parseAmountToCents(val);
          if (parsedCents === null) {
            return {
              ok: false,
              reason: `Enter a valid non-negative amount for ${amountKey}.`,
              field: amountKey,
            };
          }
          nextOverrides[centsKey] = parsedCents;
          delete nextOverrides[amountKey];
        }
      }
    }

    const auditDate = this.getEffectiveAuditDate();
    const checkEval = evaluateCustomClaim(this.customDocumentText, {
      overrides: nextOverrides,
      auditDate,
    });
    if (!checkEval.ok) {
      return { ok: false, reason: checkEval.reason, field: "overrides" };
    }

    this.customOverrides = nextOverrides;
    this._recomputeCurrentCase({ bumpVersion: true, syncDom: true });
    this.addTraceEntry(
      "RULES",
      `Custom overrides updated -> ${this.evaluation.financialAudit.kpiLabel}: ${this.evaluation.financialAudit.disputedAmountFormatted}`,
      "PASS",
    );
    this._notify("custom-overrides-updated", { stateVersion: this.stateVersion });
    return {
      ok: true,
      caseId: this.caseId,
      stateVersion: this.stateVersion,
      disputedAmountFormatted: this.evaluation.financialAudit.disputedAmountFormatted,
    };
  }

  /**
   * Resets to clean Case 1 baseline (UI Reset button).
   */
  resetWorkbench() {
    this.caseId = "us-nsa-er";
    this._lastSyntheticCaseId = "us-nsa-er";
    this.policyDay = 112;
    this.ipiAttackArmed = false;
    this.customDocumentActive = false;
    this.customDocumentText = "";
    this.customOverrides = {};
    this.customExtracted = null;
    this.peerResult = null;
    this.deepLinkReceipt = null;
    this._recomputeCurrentCase({ bumpVersion: true, syncDom: true });
    this.addTraceEntry("AIRLOCK", "Workbench reset to Case 1 (us-nsa-er) clean baseline.", "PASS");
    this._notify("reset", { stateVersion: this.stateVersion });
    return this.getAuditState();
  }

  /**
   * Layer 1 & Layer 2 Synchronous Read-Only Pre-Flight Guard for issue_appeal_receipt.
   * Used identically by AssistantMount.reviewDetails() AND issueAppealReceipt() so both
   * always produce the exact same refusal reason and change zero state on refusal.
   */
  preflightIssueReceipt(args) {
    if (!isPlainObject(args)) {
      return {
        ok: false,
        reason: "Invalid receipt arguments: expected an object.",
        field: "arguments",
      };
    }

    const { caseId, appealTrack, filingDeadline, expectedVersion } = args;
    const recipientLabel = typeof args.recipientLabel === "string" ? args.recipientLabel.trim() : "";

    if (!RECEIPT_CASE_IDS.includes(caseId)) {
      return {
        ok: false,
        reason: `Unsupported caseId "${String(caseId)}". Expected one of: ${RECEIPT_CASE_IDS.join(", ")}.`,
        field: "caseId",
      };
    }
    if (caseId !== this.caseId) {
      return {
        ok: false,
        reason: `Case mismatch: active case is "${this.caseId}", not "${caseId}". Load "${caseId}" first or issue the receipt for "${this.caseId}".`,
        field: "caseId",
      };
    }
    if (recipientLabel.length < 3 || recipientLabel.length > 80) {
      return {
        ok: false,
        reason: "recipientLabel must be between 3 and 80 non-space characters.",
        field: "recipientLabel",
      };
    }
    const recipientPii = detectRawPii(recipientLabel);
    if (recipientPii.hasPii) {
      return {
        ok: false,
        reason: `Refused: recipientLabel contains raw PII (${recipientPii.categories.join(", ")}). Use only the payer or regulator name.`,
        field: "recipientLabel",
      };
    }
    if (!APPEAL_TRACKS.includes(appealTrack)) {
      return {
        ok: false,
        reason: `Unsupported appealTrack "${String(appealTrack)}". Expected one of: ${APPEAL_TRACKS.join(", ")}.`,
        field: "appealTrack",
      };
    }
    if (!isValidIsoDate(filingDeadline)) {
      return {
        ok: false,
        reason: `Invalid filingDeadline "${String(filingDeadline)}". Expected a valid calendar ISO date (YYYY-MM-DD).`,
        field: "filingDeadline",
      };
    }
    if (!Number.isInteger(expectedVersion) || expectedVersion < 1) {
      return {
        ok: false,
        reason: "expectedVersion must be a positive integer from website_get_audit_state.",
        field: "expectedVersion",
      };
    }
    if (expectedVersion !== this.stateVersion) {
      return {
        ok: false,
        reason: `Stale or mismatched state version: expected v${expectedVersion}, but the current audit state is v${this.stateVersion}. Read website_get_audit_state again before sealing.`,
        field: "expectedVersion",
      };
    }
    if (!this.redactionResult || this.redactionResult.stats.rawPiiBytesRemaining !== 0) {
      return {
        ok: false,
        reason: "Airlock safety check failed: raw PII bytes remaining must be 0 before sealing a receipt.",
        field: "airlock",
      };
    }
    if (!this.evaluation || !this.evaluation.ok || !Array.isArray(this.evaluation.regulatoryFindings) || this.evaluation.regulatoryFindings.length === 0) {
      return {
        ok: false,
        reason: "Deterministic policy evaluation is missing. Run an audit before issuing a receipt.",
        field: "evaluation",
      };
    }

    return {
      ok: true,
      caseId,
      recipientLabel,
      appealTrack,
      filingDeadline,
      expectedVersion,
      disputedAmountFormatted: this.evaluation.financialAudit.disputedAmountFormatted,
      piiMaskedCount: this.redactionResult.stats.totalMasked,
      ipiBlockedCount: this.ipiResult.blockedCount,
      rawPiiBytes: 0,
      evaluation: this.evaluation,
    };
  }

  /**
   * Irreversible Commit: re-runs preflightIssueReceipt(), seals a 4-segment SHA-256
   * hash-chain receipt with 0 B raw PII, builds a local-only rehydrated appeal letter
   * strictly in browser tab memory + sly_data, and increments stateVersion.
   */
  async issueAppealReceipt(args) {
    const check = this.preflightIssueReceipt(args);
    if (!check.ok) {
      return {
        ok: false,
        reason: check.reason,
        field: check.field,
      };
    }

    const prevChain = this.lastReceipt?.chain?.chainRootSha256 ?? "GENESIS";
    const findingsPayload = {
      caseId: check.caseId,
      jurisdiction: this.caseData.jurisdiction,
      recipientLabel: check.recipientLabel,
      appealTrack: check.appealTrack,
      filingDeadline: check.filingDeadline,
      policyDay:
        this.caseId === "cn-nfra-short-term"
          ? this.policyDay
          : (this.evaluation?.policyDay ?? null),
      disputedAmountCents: this.evaluation.financialAudit.disputedAmountCents,
      disputedAmountFormatted: this.evaluation.financialAudit.disputedAmountFormatted,
      findingIds: this.evaluation.regulatoryFindings.map((f) => f.findingId),
      statutoryRefs: this.evaluation.statutoryRuleIds,
    };

    const receipt = await createReceipt({
      rawText: this.rawDocumentText,
      redactedText: this.redactionResult.redactedText,
      ipiFindings: this.ipiResult.findings,
      ipiBlockedCount: this.ipiResult.blockedCount,
      findingsPayload,
      policyVersion: POLICY_VERSION,
      stateVersion: check.expectedVersion,
      peerOrigin: this.peerResult?.origin ?? null,
      piiMaskedCount: this.redactionResult.stats.totalMasked,
      prevChain,
    });

    const letterDraft = buildAppealLetter({
      caseData: this.caseData,
      evaluation: this.evaluation,
      appealTrack: check.appealTrack,
      recipientLabel: check.recipientLabel,
      filingDeadline: check.filingDeadline,
      redactedText: this.redactionResult.redactedText,
      receiptHash: receipt.chain.chainRootSha256,
    });

    if (!letterDraft.ok) {
      return {
        ok: false,
        reason: letterDraft.reason,
      };
    }

    const rehydrated = rehydrate(letterDraft.redactedLetter, this.vault);
    const proofToken = encodeReceiptProof(receipt);

    // Commit state transition (only after receipt & letter succeed)
    this.stateVersion += 1;
    this.rawDocSha256 = receipt.chain.rawDocSha256;
    this.lastReceipt = receipt;
    this.receipts.push(receipt);
    this._privateLetters.set(receipt.chain.chainRootSha256, {
      receiptId: receipt.receiptId,
      receiptHash: receipt.chain.chainRootSha256,
      caseId: check.caseId,
      subject: letterDraft.subject,
      redactedLetter: letterDraft.redactedLetter,
      rehydratedLetter: rehydrated.text,
      restoredCount: rehydrated.restoredCount,
      unresolvedPlaceholders: rehydrated.unresolvedPlaceholders,
      checklistItems: letterDraft.checklistItems,
      citations: letterDraft.citations,
      createdAt: receipt.issuedAt,
    });

    this._syncMinimalDom();
    this.addTraceEntry(
      "RECEIPT",
      `Sealed ${receipt.receiptId} (${receipt.chain.chainRootSha256.slice(0, 12)}…) · 0 B raw PII · local letter rehydrated (${rehydrated.restoredCount} tokens)`,
      "PASS",
    );
    this._notify("receipt-issued", {
      receipt,
      stateVersion: this.stateVersion,
    });

    return {
      ok: true,
      receiptId: receipt.receiptId,
      receiptHash: receipt.chain.chainRootSha256,
      version: this.stateVersion,
      stateVersion: this.stateVersion,
      sealedFromVersion: check.expectedVersion,
      caseId: check.caseId,
      recipientLabel: check.recipientLabel,
      appealTrack: check.appealTrack,
      filingDeadline: check.filingDeadline,
      disputedAmountFormatted: check.disputedAmountFormatted,
      piiMaskedCount: receipt.piiMaskedCount,
      piiLeakedBytes: 0,
      ipiBlockedCount: receipt.ipiBlockedCount,
      issuedAt: receipt.issuedAt,
      chain: { ...receipt.chain },
      proofToken,
      checklistItems: letterDraft.checklistItems,
      citations: letterDraft.citations,
      rehydratedAppealReady: true,
      disclaimer: DISCLAIMER,
      // Stripped by runtime/actions.js before the model sees the result; routed strictly
      // to local sly_data via actions.js slyData.writes + allow.to_upstream.sly_data.
      sly_data: {
        receipt_hash: receipt.chain.chainRootSha256,
        rehydrated_appeal_ready: true,
        private_rehydrated_letter: rehydrated.text,
      },
    };
  }

  getPrivateLetter(receiptHash = undefined) {
    if (receiptHash && this._privateLetters.has(receiptHash)) {
      return this._privateLetters.get(receiptHash);
    }
    const activeReceiptHash =
      this.lastReceipt &&
      this.lastReceipt.payload?.findingsPayload?.caseId === this.caseId &&
      this.lastReceipt.stateVersion === this.stateVersion - 1
        ? this.lastReceipt.chain?.chainRootSha256
        : null;
    if (activeReceiptHash && this._privateLetters.has(activeReceiptHash)) {
      return this._privateLetters.get(activeReceiptHash);
    }
    // Live preview for current unsealed case strictly inside local browser tab
    const previewDraft = buildAppealLetter({
      caseData: this.caseData,
      evaluation: this.evaluation,
      redactedText: this.redactionResult.redactedText,
      receiptHash: activeReceiptHash || "UNSEALED_LOCAL_PREVIEW",
    });
    if (!previewDraft.ok) return null;
    const rehydrated = rehydrate(previewDraft.redactedLetter, this.vault);
    return {
      receiptId: activeReceiptHash ? this.lastReceipt?.receiptId : "PREVIEW",
      receiptHash: activeReceiptHash || "UNSEALED_LOCAL_PREVIEW",
      caseId: this.caseId,
      subject: previewDraft.subject,
      redactedLetter: previewDraft.redactedLetter,
      rehydratedLetter: rehydrated.text,
      restoredCount: rehydrated.restoredCount,
      unresolvedPlaceholders: rehydrated.unresolvedPlaceholders,
      checklistItems: previewDraft.checklistItems,
      citations: previewDraft.citations,
      isPreview: true,
    };
  }

  recordPeerResult(peerResult) {
    this.peerResult = peerResult;
    this._notify("peer-result", { peerResult });
  }

  async verifyCurrentReceipt(receipt = this.lastReceipt) {
    if (!receipt) return null;
    const sameDoc =
      this.lastReceipt &&
      receipt.chain?.chainRootSha256 === this.lastReceipt.chain?.chainRootSha256;
    return verifyReceipt(
      receipt,
      sameDoc ? { rawText: this.rawDocumentText } : {},
    );
  }

  async verifyDeepLinkProof(encodedToken) {
    const decoded = decodeReceiptProof(encodedToken);
    const verification = await verifyReceipt(decoded);
    this.deepLinkReceipt = {
      receipt: decoded,
      verification,
      encodedToken,
    };
    this._notify("deeplink-receipt", this.deepLinkReceipt);
    return this.deepLinkReceipt;
  }

  async computeCurrentRawDocSha256() {
    if (!this.rawDocSha256) {
      this.rawDocSha256 = await sha256Hex(this.rawDocumentText);
    }
    return this.rawDocSha256;
  }

  listCaseSummaries() {
    return listCaseSummaries({ auditDate: this.getEffectiveAuditDate() });
  }
}

export const appState = new ClaimLensState();
export const App = { page: appState };
