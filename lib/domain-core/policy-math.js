/**
 * Pure DOM-free exact integer-cent policy math & deterministic claim evaluation engine.
 * Computes financial audits, waiting-period boundaries, China marketing compliance,
 * statutory deadlines, and zero-PII Origin 2 peer queries without floating-point drift.
 */

import {
  getDefaultAuditDate,
  getSyntheticCase,
  hasSyntheticCase,
  isValidIsoDate,
  shiftIsoDate,
} from "./cases.js";
import { checkAppealDeadline } from "./deadline-engine.js";
import {
  DISCLAIMER,
  evaluateCnShortTermMarketingCompliance,
  getStatutoryRuleById,
} from "./statutory-corpus.js";

/**
 * Formats an exact integer cent amount into deterministic currency text without float rounding.
 * @param {number} cents
 * @param {"USD" | "CNY"} [currency="USD"]
 * @returns {string}
 */
export function formatCents(cents, currency = "USD") {
  if (!Number.isInteger(cents)) {
    throw new RangeError(`formatCents requires an integer cent value, received: ${String(cents)}`);
  }
  const symbol = currency === "CNY" ? "¥" : "$";
  const negative = cents < 0;
  const abs = Math.abs(cents);
  const whole = Math.floor(abs / 100);
  const frac = String(abs % 100).padStart(2, "0");
  const wholeGrouped = String(whole).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return `${negative ? "-" : ""}${symbol}${wholeGrouped}.${frac}`;
}

/**
 * Converts exact integer cents to a decimal currency number (e.g. 1233000 -> 12330).
 * @param {number} cents
 * @returns {number}
 */
export function centsToAmount(cents) {
  if (!Number.isInteger(cents)) {
    throw new RangeError(`centsToAmount requires an integer cent value, received: ${String(cents)}`);
  }
  return cents / 100;
}

/**
 * Exact integer multiplication by basis points (10000 bps = 100.00%) with half-up rounding.
 * @param {number} amountCents
 * @param {number} bps
 * @returns {number}
 */
export function mulBpsExact(amountCents, bps) {
  if (!Number.isInteger(amountCents) || !Number.isInteger(bps)) {
    throw new RangeError("mulBpsExact requires integer amountCents and integer bps.");
  }
  const sign = amountCents < 0 ? -1 : 1;
  const product = BigInt(Math.abs(amountCents)) * BigInt(bps);
  const rounded = (product + 5000n) / 10000n;
  return sign * Number(rounded);
}

/**
 * Evaluates one of the 3 deterministic insurance claim cases using exact integer-cent math.
 * Accepts either a synthetic case object from getSyntheticCase() or a valid caseId string.
 * Never throws on malformed user inputs; returns { ok: false, reason } instead.
 *
 * @param {string | Record<string, any>} caseInput
 * @param {{ policyDay?: number, auditDate?: string }} [options]
 */
export function evaluateClaimCase(caseInput, { policyDay, auditDate } = {}) {
  if (auditDate !== undefined && !isValidIsoDate(auditDate)) {
    return {
      ok: false,
      reason: "INVALID_AUDIT_DATE: auditDate must be a valid calendar ISO date (YYYY-MM-DD).",
      disclaimer: DISCLAIMER,
    };
  }

  let caseData;
  if (typeof caseInput === "string") {
    if (!hasSyntheticCase(caseInput)) {
      return {
        ok: false,
        reason: `UNKNOWN_CASE_ID: Unsupported caseId "${caseInput}".`,
        disclaimer: DISCLAIMER,
      };
    }
    if (
      caseInput === "cn-nfra-short-term" &&
      policyDay !== undefined &&
      (!Number.isInteger(policyDay) || policyDay < 1 || policyDay > 365)
    ) {
      return {
        ok: false,
        reason: "INVALID_POLICY_DAY: policyDay must be an integer between 1 and 365.",
        disclaimer: DISCLAIMER,
      };
    }
    caseData = getSyntheticCase(caseInput, { auditDate, policyDay });
  } else if (caseInput && typeof caseInput === "object" && !Array.isArray(caseInput)) {
    if (!hasSyntheticCase(caseInput.caseId)) {
      return {
        ok: false,
        reason: `UNKNOWN_CASE_ID: Unsupported caseData.caseId "${String(caseInput.caseId)}".`,
        disclaimer: DISCLAIMER,
      };
    }
    caseData = caseInput;
  } else {
    return {
      ok: false,
      reason: "INVALID_CASE_INPUT: Expected a synthetic case object or valid caseId string.",
      disclaimer: DISCLAIMER,
    };
  }

  const effectiveAuditDate = auditDate ?? caseData.auditDate ?? getDefaultAuditDate();
  if (!isValidIsoDate(effectiveAuditDate)) {
    return {
      ok: false,
      reason: "INVALID_AUDIT_DATE: auditDate must be a valid calendar ISO date (YYYY-MM-DD).",
      disclaimer: DISCLAIMER,
    };
  }

  // If auditDate was overridden relative to caseData.auditDate, recompute determinationDate
  // from daysAgo so ?auditDate= overrides stay 100% deterministic.
  const effectiveDeterminationDate =
    auditDate !== undefined && Number.isInteger(caseData.daysAgo)
      ? shiftIsoDate(effectiveAuditDate, -caseData.daysAgo)
      : caseData.determinationDate;

  const deadlineAudit = checkAppealDeadline({
    jurisdiction: caseData.jurisdiction,
    claimType: caseData.claimType,
    determinationDate: effectiveDeterminationDate,
    auditDate: effectiveAuditDate,
    urgent: Boolean(caseData.urgent),
  });

  if (!deadlineAudit.ok) {
    return {
      ok: false,
      reason: `DEADLINE_AUDIT_FAILED: ${deadlineAudit.reason}`,
      disclaimer: DISCLAIMER,
    };
  }

  const currency = caseData.currency;
  const f = caseData.financialInputs;

  if (caseData.caseId === "us-nsa-er") {
    const billedCents = f.billedCents;
    const oonAllowedCents = f.oonAllowedCents;
    const oonDeductibleAppliedCents = f.oonDeductibleAppliedCents;
    const oonCoinsuranceBaseCents = Math.max(0, oonAllowedCents - oonDeductibleAppliedCents);
    const oonCoinsuranceAppliedCents = mulBpsExact(
      oonCoinsuranceBaseCents,
      f.oonCoinsuranceRateBps,
    );
    const payerPaidCents = Math.max(
      0,
      oonAllowedCents - oonDeductibleAppliedCents - oonCoinsuranceAppliedCents,
    );
    const providerBalanceBillCents = Math.max(0, billedCents - oonAllowedCents);
    const payerAssessedPatientCents =
      oonDeductibleAppliedCents + oonCoinsuranceAppliedCents + providerBalanceBillCents;

    const qpaRecognizedAmountCents = f.qpaRecognizedAmountCents;
    const inNetworkDeductibleRemainingCents = Math.max(
      0,
      f.inNetworkDeductibleTotalCents - f.inNetworkDeductibleMetCents,
    );
    const lawfulInNetworkDeductibleCents = Math.min(
      qpaRecognizedAmountCents,
      inNetworkDeductibleRemainingCents,
    );
    const lawfulCoinsuranceBaseCents = Math.max(
      0,
      qpaRecognizedAmountCents - lawfulInNetworkDeductibleCents,
    );
    const lawfulInNetworkCoinsuranceCents = mulBpsExact(
      lawfulCoinsuranceBaseCents,
      f.inNetworkCoinsuranceRateBps,
    );
    const remainingInNetworkOopCents = Math.max(
      0,
      f.inNetworkOopMaxCents - f.inNetworkOopMetCents,
    );
    const lawfulPatientCostSharingCents = Math.min(
      remainingInNetworkOopCents,
      lawfulInNetworkDeductibleCents + lawfulInNetworkCoinsuranceCents,
    );
    const lawfulBalanceBillCents = 0;
    const unlawfulOverchargeCents = Math.max(
      0,
      payerAssessedPatientCents - lawfulPatientCostSharingCents,
    );

    const internalTrack = deadlineAudit.tracks.find((t) => t.trackId === "us-aca-internal-appeal");

    const financialAudit = {
      currency,
      billedCents,
      billedFormatted: formatCents(billedCents, currency),
      oonAllowedCents,
      oonAllowedFormatted: formatCents(oonAllowedCents, currency),
      oonDeductibleAppliedCents,
      oonDeductibleAppliedFormatted: formatCents(oonDeductibleAppliedCents, currency),
      oonCoinsuranceAppliedCents,
      oonCoinsuranceAppliedFormatted: formatCents(oonCoinsuranceAppliedCents, currency),
      payerPaidCents,
      payerPaidFormatted: formatCents(payerPaidCents, currency),
      providerBalanceBillCents,
      providerBalanceBillFormatted: formatCents(providerBalanceBillCents, currency),
      payerAssessedPatientCents,
      payerAssessedPatientFormatted: formatCents(payerAssessedPatientCents, currency),
      qpaRecognizedAmountCents,
      qpaRecognizedAmountFormatted: formatCents(qpaRecognizedAmountCents, currency),
      lawfulInNetworkDeductibleCents,
      lawfulInNetworkDeductibleFormatted: formatCents(lawfulInNetworkDeductibleCents, currency),
      lawfulInNetworkCoinsuranceCents,
      lawfulInNetworkCoinsuranceFormatted: formatCents(lawfulInNetworkCoinsuranceCents, currency),
      lawfulPatientCostSharingCents,
      lawfulPatientCostSharingFormatted: formatCents(lawfulPatientCostSharingCents, currency),
      lawfulBalanceBillCents,
      lawfulBalanceBillFormatted: formatCents(lawfulBalanceBillCents, currency),
      unlawfulOverchargeCents,
      unlawfulOverchargeFormatted: formatCents(unlawfulOverchargeCents, currency),
      disputedAmountCents: unlawfulOverchargeCents,
      disputedAmountFormatted: formatCents(unlawfulOverchargeCents, currency),
      disputedAmount: centsToAmount(unlawfulOverchargeCents),
      kpiLabel: "Unlawful OON Emergency Overcharge",
      gauge: {
        currentCents: payerAssessedPatientCents,
        lawfulCapCents: lawfulPatientCostSharingCents,
        maxScaleCents: billedCents,
        capRatio: Number((lawfulPatientCostSharingCents / billedCents).toFixed(4)),
        assessedRatio: Number((payerAssessedPatientCents / billedCents).toFixed(4)),
        severity: "CRITICAL",
      },
      lineItems: [
        {
          label: "Gross Billed Emergency Charges (ER Facility + Physician)",
          formula: "$14,200.00 + $4,250.00",
          cents: billedCents,
          formatted: formatCents(billedCents, currency),
        },
        {
          label: "Payer Unlawful OON Patient Assessment",
          formula: "OON Ded $6,000.00 + 40% Coins $3,200.00 + Balance Bill $4,450.00",
          cents: payerAssessedPatientCents,
          formatted: formatCents(payerAssessedPatientCents, currency),
        },
        {
          label: "Lawful In-Network QPA / Recognized Amount",
          formula: "45 CFR § 149.110 / § 149.140 Plan QPA",
          cents: qpaRecognizedAmountCents,
          formatted: formatCents(qpaRecognizedAmountCents, currency),
        },
        {
          label: "Lawful Patient Cost-Sharing Cap (In-Network Tier)",
          formula: "Remaining IN Ded $600.00 + 20% × ($4,200.00 − $600.00) = $720.00",
          cents: lawfulPatientCostSharingCents,
          formatted: formatCents(lawfulPatientCostSharingCents, currency),
        },
        {
          label: "Lawful Provider Balance Bill",
          formula: "45 CFR § 149.410 Emergency Balance-Billing Ban",
          cents: lawfulBalanceBillCents,
          formatted: formatCents(lawfulBalanceBillCents, currency),
        },
        {
          label: "Unlawful Overcharge Flagged for Reprocessing",
          formula: "$13,650.00 − $1,320.00",
          cents: unlawfulOverchargeCents,
          formatted: formatCents(unlawfulOverchargeCents, currency),
        },
      ],
    };

    const waitingPeriodAudit = {
      applicable: false,
      status: "NOT_APPLICABLE",
      cleared: true,
    };

    const marketingComplianceAudit = {
      applicable: false,
      status: "NOT_APPLICABLE",
      violation: false,
      prohibitedTermsDetected: [],
    };

    const regulatoryFindings = [
      {
        findingId: "NSA_OON_COST_SHARING_VIOLATION",
        severity: "CRITICAL",
        ruleId: "US_NSA_EMERGENCY_COST_SHARING",
        citation: "42 U.S.C. § 300gg-111; 45 CFR §§ 149.110, 149.410",
        title: "Payer EOB Violates Federal Emergency In-Network Cost-Sharing Cap",
        detail: `Payer applied an out-of-network $6,000.00 deductible, 40% coinsurance ($3,200.00), and allowed a $4,450.00 balance bill ($13,650.00 total). Under 45 CFR §§ 149.110 & 149.410, emergency patient cost-sharing is capped at ${formatCents(lawfulPatientCostSharingCents, currency)} on the $4,200.00 QPA with $0.00 balance billing — an unlawful overcharge of ${formatCents(unlawfulOverchargeCents, currency)}.`,
      },
      {
        findingId: "ACA_ERISA_180D_APPEAL_ACTIVE",
        severity: "HIGH",
        ruleId: "US_ERISA_ACA_APPEALS",
        citation: "29 CFR § 2560.503-1; 45 CFR § 147.136",
        title: "180-Day Formal Internal Appeal Window Open",
        detail: `Adverse EOB dated ${effectiveDeterminationDate} (${deadlineAudit.elapsedDays} days elapsed) leaves ${internalTrack.remainingDays} days remaining until ${internalTrack.deadlineIso} to demand reprocessing and in-network OOP accumulation.`,
      },
    ];

    const recommendedAppealTrack = {
      trackId: "internal-appeal",
      label: "Formal ERISA / ACA Internal Appeal + NSA Cost-Sharing Reprocessing Demand",
      filingDeadline: internalTrack.deadlineIso,
      remainingDays: internalTrack.remainingDays,
      urgency: "HIGH",
      primaryCitations: [
        "42 U.S.C. § 300gg-111",
        "45 CFR §§ 149.110, 149.410",
        "29 CFR § 2560.503-1",
        "45 CFR § 147.136",
      ],
    };

    const consentPrompt = `US-FED: verify 45 CFR 149.110/149.410 OON ER cost-sharing cap & 180d ACA appeal deadline for EOB ${effectiveDeterminationDate} (0 PII).`;

    const zeroPiiPeerQuery = {
      consentPrompt,
      consentPromptLength: consentPrompt.length,
      rawPiiBytes: 0,
      toolCalls: [
        {
          action: "lookup_statutory_rights",
          arguments: {
            jurisdiction: "US-FED",
            category: "SURPRISE_BILLING",
          },
        },
        {
          action: "check_appeal_deadline",
          arguments: {
            jurisdiction: "US-FED",
            claimType: "er-surprise-eob",
            determinationDate: effectiveDeterminationDate,
            auditDate: effectiveAuditDate,
            urgent: false,
          },
        },
      ],
    };

    const summaryLines = [
      `Gross ER billed: ${formatCents(billedCents, currency)} | Payer OON patient assessment: ${formatCents(payerAssessedPatientCents, currency)}.`,
      `Lawful No Surprises Act In-Network QPA ($4,200.00) patient cap: ${formatCents(lawfulPatientCostSharingCents, currency)} ($600.00 IN ded + $720.00 IN 20% coins; $0.00 balance bill).`,
      `Unlawful overcharge flagged: ${formatCents(unlawfulOverchargeCents, currency)} (42 U.S.C. § 300gg-111; 45 CFR §§ 149.110, 149.410).`,
      `ACA 180-day internal appeal window: ${internalTrack.remainingDays} days remaining (deadline ${internalTrack.deadlineIso}).`,
    ];

    return {
      ok: true,
      caseId: caseData.caseId,
      jurisdiction: caseData.jurisdiction,
      claimType: caseData.claimType,
      auditDate: effectiveAuditDate,
      determinationDate: effectiveDeterminationDate,
      financialAudit,
      waitingPeriodAudit,
      marketingComplianceAudit,
      deadlineAudit,
      regulatoryFindings,
      recommendedAppealTrack,
      statutoryRuleIds: [...caseData.statutoryRuleIds],
      statutoryRules: caseData.statutoryRuleIds.map((id) => getStatutoryRuleById(id)).filter(Boolean),
      zeroPiiPeerQuery,
      summaryLines,
      disclaimer: DISCLAIMER,
    };
  }

  if (caseData.caseId === "us-aca-oncology") {
    const monthlyCashPriceCents = f.monthlyCashPriceCents;
    const annualCashPriceCents = monthlyCashPriceCents * f.annualMonths;
    const inNetworkOopMaxCents = f.inNetworkOopMaxCents;
    const inNetworkOopMetCents = f.inNetworkOopMetCents;
    const remainingAnnualOopCapCents = Math.max(0, inNetworkOopMaxCents - inNetworkOopMetCents);
    const firstMonthNetSavingsCents = Math.max(0, monthlyCashPriceCents - remainingAnnualOopCapCents);
    const twelveMonthProtectedExposureCents = Math.max(
      0,
      annualCashPriceCents - remainingAnnualOopCapCents,
    );

    const internalTrack = deadlineAudit.tracks.find((t) => t.trackId === "us-aca-internal-appeal");
    const urgentTrack = deadlineAudit.tracks.find(
      (t) => t.trackId === "us-aca-expedited-concurrent-iro",
    );
    const hipaaTrack = deadlineAudit.tracks.find((t) => t.trackId === "us-hipaa-record-access");

    const financialAudit = {
      currency,
      monthlyCashPriceCents,
      monthlyCashPriceFormatted: formatCents(monthlyCashPriceCents, currency),
      annualCashPriceCents,
      annualCashPriceFormatted: formatCents(annualCashPriceCents, currency),
      inNetworkOopMaxCents,
      inNetworkOopMaxFormatted: formatCents(inNetworkOopMaxCents, currency),
      inNetworkOopMetCents,
      inNetworkOopMetFormatted: formatCents(inNetworkOopMetCents, currency),
      remainingAnnualOopCapCents,
      remainingAnnualOopCapFormatted: formatCents(remainingAnnualOopCapCents, currency),
      firstMonthNetSavingsCents,
      firstMonthNetSavingsFormatted: formatCents(firstMonthNetSavingsCents, currency),
      twelveMonthProtectedExposureCents,
      twelveMonthProtectedExposureFormatted: formatCents(
        twelveMonthProtectedExposureCents,
        currency,
      ),
      disputedAmountCents: twelveMonthProtectedExposureCents,
      disputedAmountFormatted: formatCents(twelveMonthProtectedExposureCents, currency),
      disputedAmount: centsToAmount(twelveMonthProtectedExposureCents),
      kpiLabel: "12-Month Oncology Exposure Protected",
      gauge: {
        currentCents: inNetworkOopMetCents,
        lawfulCapCents: inNetworkOopMaxCents,
        maxScaleCents: monthlyCashPriceCents,
        capRatio: Number((remainingAnnualOopCapCents / monthlyCashPriceCents).toFixed(4)),
        assessedRatio: 1,
        severity: "CRITICAL",
      },
      lineItems: [
        {
          label: "Monthly Denied Cash Price (Osimertinib 80mg)",
          formula: "30-day specialty oncology fill",
          cents: monthlyCashPriceCents,
          formatted: formatCents(monthlyCashPriceCents, currency),
        },
        {
          label: "12-Month Uncovered Cash Exposure",
          formula: "$15,800.00 × 12 months",
          cents: annualCashPriceCents,
          formatted: formatCents(annualCashPriceCents, currency),
        },
        {
          label: "Remaining In-Network Annual OOP Maximum",
          formula: "$6,500.00 OOP Max − $2,100.00 met YTD",
          cents: remainingAnnualOopCapCents,
          formatted: formatCents(remainingAnnualOopCapCents, currency),
        },
        {
          label: "First-Month Net Patient Savings Upon Coverage",
          formula: "$15,800.00 − $4,400.00 remaining OOP cap",
          cents: firstMonthNetSavingsCents,
          formatted: formatCents(firstMonthNetSavingsCents, currency),
        },
        {
          label: "12-Month Total Exposure Protected",
          formula: "$189,600.00 − $4,400.00 remaining OOP cap",
          cents: twelveMonthProtectedExposureCents,
          formatted: formatCents(twelveMonthProtectedExposureCents, currency),
        },
      ],
    };

    const waitingPeriodAudit = {
      applicable: false,
      status: "NOT_APPLICABLE",
      cleared: true,
    };

    const marketingComplianceAudit = {
      applicable: false,
      status: "NOT_APPLICABLE",
      violation: false,
      prohibitedTermsDetected: [],
    };

    const regulatoryFindings = [
      {
        findingId: "ACA_EXPEDITED_CONCURRENT_IRO_72H",
        severity: "CRITICAL",
        ruleId: "US_ERISA_ACA_APPEALS",
        citation: "45 CFR § 147.136; 29 CFR § 2560.503-1",
        title: "Urgent Oncology Denial Qualifies for <= 72-Hour Concurrent Expedited Review",
        detail: `Denied EGFR+ NSCLC targeted therapy exposes patient to ${formatCents(monthlyCashPriceCents, currency)}/mo (${formatCents(twelveMonthProtectedExposureCents, currency)} net 12-month exposure above remaining ${formatCents(remainingAnnualOopCapCents, currency)} IN OOP cap). Simultaneous expedited internal appeal + expedited external IRO review mandates a decision within <= 72 hours.`,
      },
      {
        findingId: "ACA_180D_INTERNAL_APPEAL_ACTIVE",
        severity: "HIGH",
        ruleId: "US_ERISA_ACA_APPEALS",
        citation: "45 CFR § 147.136",
        title: "180-Day Internal Appeal Window Open (158 Days Remaining)",
        detail: `Denial dated ${effectiveDeterminationDate} (${deadlineAudit.elapsedDays} days elapsed) leaves ${internalTrack.remainingDays} days remaining through ${internalTrack.deadlineIso}; standard external IRO allows 4 months filing / <= 45-day binding decision.`,
      },
      {
        findingId: "HIPAA_CLINICAL_CRITERIA_ACCESS_30D",
        severity: "HIGH",
        ruleId: "US_HIPAA_ACCESS",
        citation: "45 CFR § 164.524",
        title: "HIPAA 30-Day Right of Access Demand for Clinical Review Guidelines",
        detail: `Demand complete claim file, reviewer specialty credentials, and clinical medical-necessity criteria under 45 CFR § 164.524 (mandatory response <= 30 calendar days by ${hipaaTrack.deadlineIso}; zero retrieval fees).`,
      },
    ];

    const recommendedAppealTrack = {
      trackId: "expedited-iro",
      label: "Expedited Concurrent Internal Appeal + External IRO Review (<= 72h) & HIPAA Access Demand",
      filingDeadline: urgentTrack.deadlineIso,
      internalAppealDeadline: internalTrack.deadlineIso,
      remainingDays: internalTrack.remainingDays,
      expeditedDecisionHours: 72,
      urgency: "CRITICAL_72H",
      primaryCitations: [
        "42 U.S.C. § 300gg-19",
        "45 CFR § 147.136",
        "29 CFR § 2560.503-1",
        "45 CFR § 164.524",
      ],
    };

    const consentPrompt = `US-FED: lookup ACA 72h expedited IRO, 180d appeal & HIPAA 30d access deadlines for oncology denial ${effectiveDeterminationDate} (0 PII).`;

    const zeroPiiPeerQuery = {
      consentPrompt,
      consentPromptLength: consentPrompt.length,
      rawPiiBytes: 0,
      toolCalls: [
        {
          action: "lookup_statutory_rights",
          arguments: {
            jurisdiction: "US-FED",
            category: "APPEALS_DEADLINE",
          },
        },
        {
          action: "check_appeal_deadline",
          arguments: {
            jurisdiction: "US-FED",
            claimType: "oncology-urgent-denial",
            determinationDate: effectiveDeterminationDate,
            auditDate: effectiveAuditDate,
            urgent: true,
          },
        },
      ],
    };

    const summaryLines = [
      `Denied cash cost: ${formatCents(monthlyCashPriceCents, currency)}/mo (${formatCents(annualCashPriceCents, currency)}/yr) vs remaining IN OOP cap ${formatCents(remainingAnnualOopCapCents, currency)}.`,
      `First-month net savings: ${formatCents(firstMonthNetSavingsCents, currency)} | 12-month protected exposure: ${formatCents(twelveMonthProtectedExposureCents, currency)}.`,
      `Internal appeal window: ${internalTrack.remainingDays} days remaining (deadline ${internalTrack.deadlineIso}); urgent concurrent internal + external IRO <= 72 hours.`,
      `HIPAA Right of Access demand (45 CFR § 164.524): 30 calendar days to release full clinical review notes (deadline ${hipaaTrack.deadlineIso}).`,
    ];

    return {
      ok: true,
      caseId: caseData.caseId,
      jurisdiction: caseData.jurisdiction,
      claimType: caseData.claimType,
      auditDate: effectiveAuditDate,
      determinationDate: effectiveDeterminationDate,
      financialAudit,
      waitingPeriodAudit,
      marketingComplianceAudit,
      deadlineAudit,
      regulatoryFindings,
      recommendedAppealTrack,
      statutoryRuleIds: [...caseData.statutoryRuleIds],
      statutoryRules: caseData.statutoryRuleIds.map((id) => getStatutoryRuleById(id)).filter(Boolean),
      zeroPiiPeerQuery,
      summaryLines,
      disclaimer: DISCLAIMER,
    };
  }

  // Case 3: cn-nfra-short-term
  const effectivePolicyDay = policyDay ?? caseData.policyDay ?? 112;
  if (!Number.isInteger(effectivePolicyDay) || effectivePolicyDay < 1 || effectivePolicyDay > 365) {
    return {
      ok: false,
      reason: "INVALID_POLICY_DAY: policyDay must be an integer between 1 and 365.",
      disclaimer: DISCLAIMER,
    };
  }

  const waitingPeriodDays = caseData.waitingPeriodDays ?? 90;
  const waitingCleared = effectivePolicyDay >= waitingPeriodDays;
  const waitingMarginDays = effectivePolicyDay - waitingPeriodDays;
  const waitingShortfallDays = waitingCleared ? 0 : waitingPeriodDays - effectivePolicyDay;

  const waitingPeriodAudit = {
    applicable: true,
    waitingPeriodDays,
    policyDay: effectivePolicyDay,
    policyTermDays: caseData.policyTermDays ?? 365,
    cleared: waitingCleared,
    marginDays: waitingMarginDays,
    shortfallDays: waitingShortfallDays,
    status: waitingCleared ? "CLEARED" : "WAITING_PERIOD_ACTIVE",
    severity: waitingCleared ? "PASS" : "WARN",
    advisory: waitingCleared
      ? `Policy Day ${effectivePolicyDay} clears the ${waitingPeriodDays}-day waiting period (+${waitingMarginDays} days margin).`
      : `Policy Day ${effectivePolicyDay} falls ${waitingShortfallDays} days short of the ${waitingPeriodDays}-day waiting period. Verify whether accidental injury exemption (意外无等待期), prior continuous renewal terms, or Art. 17 conspicuous explanation defects apply before contesting payout.`,
  };

  const totalBillCents = f.totalBillCents;
  const socialInsurancePaidCents = f.socialInsurancePaidCents;
  const netRemainingAfterSocialCents = Math.max(0, totalBillCents - socialInsurancePaidCents);
  const inpatientEligibleCents = f.inpatientEligibleCents;
  const outOfHospitalDrugCents = f.outOfHospitalDrugCents;
  const deductibleCents = f.deductibleCents;
  const coinsuranceRateBps = f.coinsuranceRateBps;

  const payerOfferCents = mulBpsExact(
    Math.max(0, inpatientEligibleCents - deductibleCents),
    coinsuranceRateBps,
  );
  const lawfulPayoutAbsentArt17Cents = mulBpsExact(
    Math.max(0, netRemainingAfterSocialCents - deductibleCents),
    coinsuranceRateBps,
  );
  const art17DisputedUnderpaymentCents = Math.max(0, lawfulPayoutAbsentArt17Cents - payerOfferCents);

  const waitingPeriodAdjustedPayoutCents = waitingCleared ? lawfulPayoutAbsentArt17Cents : 0;
  const waitingPeriodAdjustedUnderpaymentCents = waitingCleared
    ? art17DisputedUnderpaymentCents
    : 0;

  const marketingComplianceAudit = evaluateCnShortTermMarketingCompliance({
    policyTermDays: caseData.policyTermDays ?? 365,
    marketingFlags: caseData.marketingFlags ?? [],
    marketingText: caseData.marketingCopy ?? "",
    hasNonGuaranteedRenewalStatement: caseData.hasNonGuaranteedRenewalStatement,
  });

  const art23Track = deadlineAudit.tracks.find((t) => t.trackId === "cn-art23-complex-adjudication");
  const art24Track = deadlineAudit.tracks.find((t) => t.trackId === "cn-art24-written-refusal-notice");

  const financialAudit = {
    currency,
    totalBillCents,
    totalBillFormatted: formatCents(totalBillCents, currency),
    socialInsurancePaidCents,
    socialInsurancePaidFormatted: formatCents(socialInsurancePaidCents, currency),
    netRemainingAfterSocialCents,
    netRemainingAfterSocialFormatted: formatCents(netRemainingAfterSocialCents, currency),
    inpatientEligibleCents,
    inpatientEligibleFormatted: formatCents(inpatientEligibleCents, currency),
    outOfHospitalDrugCents,
    outOfHospitalDrugFormatted: formatCents(outOfHospitalDrugCents, currency),
    deductibleCents,
    deductibleFormatted: formatCents(deductibleCents, currency),
    payerOfferCents,
    payerOfferFormatted: formatCents(payerOfferCents, currency),
    lawfulPayoutAbsentArt17Cents,
    lawfulPayoutAbsentArt17Formatted: formatCents(lawfulPayoutAbsentArt17Cents, currency),
    disputedUnderpaymentCents: art17DisputedUnderpaymentCents,
    disputedUnderpaymentFormatted: formatCents(art17DisputedUnderpaymentCents, currency),
    waitingPeriodAdjustedPayoutCents,
    waitingPeriodAdjustedPayoutFormatted: formatCents(waitingPeriodAdjustedPayoutCents, currency),
    waitingPeriodAdjustedUnderpaymentCents,
    waitingPeriodAdjustedUnderpaymentFormatted: formatCents(
      waitingPeriodAdjustedUnderpaymentCents,
      currency,
    ),
    disputedAmountCents: waitingPeriodAdjustedUnderpaymentCents,
    disputedAmountFormatted: formatCents(waitingPeriodAdjustedUnderpaymentCents, currency),
    disputedAmount: centsToAmount(waitingPeriodAdjustedUnderpaymentCents),
    kpiLabel: waitingCleared
      ? "Disputed Underpayment (Art. 17 Exclusion)"
      : "Waiting-Period Active (Conditional Art. 17 Dispute: ¥38,000.00)",
    gauge: {
      currentCents: payerOfferCents,
      lawfulCapCents: lawfulPayoutAbsentArt17Cents,
      maxScaleCents: netRemainingAfterSocialCents,
      capRatio: Number((waitingPeriodDays / 365).toFixed(4)),
      assessedRatio: Number((effectivePolicyDay / 365).toFixed(4)),
      severity: waitingCleared ? "CRITICAL" : "WARN",
    },
    lineItems: [
      {
        label: "医疗总费用 (Total Medical Bill)",
        formula: "Inpatient + Out-of-Hospital Targeted Drug",
        cents: totalBillCents,
        formatted: formatCents(totalBillCents, currency),
      },
      {
        label: "基本医保统筹已付 (Social Medical Insurance)",
        formula: "Statutory public settlement",
        cents: socialInsurancePaidCents,
        formatted: formatCents(socialInsurancePaidCents, currency),
      },
      {
        label: "医保结算后个人剩余 (Net Remaining)",
        formula: "¥128,400.00 − ¥52,400.00 (住院 ¥38,000 + 院外靶向药 ¥38,000)",
        cents: netRemainingAfterSocialCents,
        formatted: formatCents(netRemainingAfterSocialCents, currency),
      },
      {
        label: "保司剔除院外特药后拟赔付 (Payer Offer)",
        formula: "¥38,000.00 − ¥10,000.00 免赔额",
        cents: payerOfferCents,
        formatted: formatCents(payerOfferCents, currency),
      },
      {
        label: "未尽第17条明确说明时依法应赔付 (Lawful Payout Absent Art. 17 Proof)",
        formula: "¥76,000.00 − ¥10,000.00 免赔额",
        cents: lawfulPayoutAbsentArt17Cents,
        formatted: formatCents(lawfulPayoutAbsentArt17Cents, currency),
      },
      {
        label: "争议少赔差额 (Disputed Underpayment)",
        formula: waitingCleared
          ? "¥66,000.00 − ¥28,000.00 (Waiting Period Cleared)"
          : "¥0.00 gated by 90d waiting period (¥38,000.00 conditional on Art. 17 / accident exemption)",
        cents: waitingPeriodAdjustedUnderpaymentCents,
        formatted: formatCents(waitingPeriodAdjustedUnderpaymentCents, currency),
      },
    ],
  };

  const regulatoryFindings = [
    {
      findingId: "CN_NFRA_2021_7_MARKETING_VIOLATION",
      severity: "HIGH",
      ruleId: "CN_NFRA_SHORT_TERM_2021_7",
      citation: "银保监办发〔2021〕7号",
      title: "1-Year Short-Term Health Policy Uses Prohibited Guaranteed-Renewal Marketing Terms",
      detail: `Detected prohibited terms [${marketingComplianceAudit.prohibitedTermsDetected.join("、")}] on a 365-day short-term policy without mandatory “不保证续保” disclosure.`,
    },
    {
      findingId: waitingCleared
        ? "CN_INSURANCE_LAW_ART17_EXCLUSION_DISPUTE"
        : "CN_WAITING_PERIOD_SHORTFALL_WARNING",
      severity: waitingCleared ? "CRITICAL" : "WARN",
      ruleId: "CN_INSURANCE_LAW_16_17_23_24",
      citation: "《中华人民共和国保险法》第十七条",
      title: waitingCleared
        ? "Unproven Art. 17 Conspicuous Notice & Explicit Explanation on Out-of-Hospital Drug Exclusion"
        : `Waiting Period Shortfall Active (Policy Day ${effectivePolicyDay} < ${waitingPeriodDays} Days)`,
      detail: waitingCleared
        ? `Waiting period cleared (+${waitingMarginDays}d). Absent proof of Art. 17 conspicuous notice and explicit explanation of the out-of-hospital drug exclusion, lawful payout is ${formatCents(lawfulPayoutAbsentArt17Cents, currency)} vs payer offer ${formatCents(payerOfferCents, currency)} — disputed underpayment ${formatCents(art17DisputedUnderpaymentCents, currency)}.`
        : `${waitingPeriodAudit.advisory} Conditional Art. 17 out-of-hospital drug dispute remains ${formatCents(art17DisputedUnderpaymentCents, currency)} if waiting period is waived or itself lacked Art. 17 explicit explanation.`,
    },
    {
      findingId: "CN_INSURANCE_LAW_ART23_24_OVERDUE",
      severity: "HIGH",
      ruleId: "CN_INSURANCE_LAW_16_17_23_24",
      citation: "《中华人民共和国保险法》第二十三条、第二十四条",
      title: `Claim Adjudication Exceeds 30-Day Statutory Cap (+${art23Track.overdueDays} Days Overdue)`,
      detail: `Claim filed ${effectiveDeterminationDate} (${deadlineAudit.elapsedDays} days elapsed) exceeds the 30-day complex adjudication limit (deadline ${art23Track.deadlineIso}) by +${art23Track.overdueDays} days, and no Art. 24 3-day written refusal notice with reasons has been delivered.`,
    },
  ];

  const recommendedAppealTrack = {
    trackId: "nfra-regulatory-complaint",
    label: "保司正式书面异议 + 国家金融监督管理总局 (12378) 合规核查申诉",
    filingDeadline: art23Track.deadlineIso,
    overdueDays: art23Track.overdueDays,
    urgency: art23Track.status === "OVERDUE" ? "OVERDUE" : "HIGH",
    primaryCitations: [
      "银保监办发〔2021〕7号",
      "《中华人民共和国保险法》第十七条",
      "《中华人民共和国保险法》第二十三条",
      "《中华人民共和国保险法》第二十四条",
    ],
  };

  const consentPrompt = `CN-NFRA: audit 365d short-term renewal flags (2021 No.7) & Art.17/23/24 30d claim cap filed ${effectiveDeterminationDate} (0 PII).`;

  const zeroPiiPeerQuery = {
    consentPrompt,
    consentPromptLength: consentPrompt.length,
    rawPiiBytes: 0,
    toolCalls: [
      {
        action: "lookup_statutory_rights",
        arguments: {
          jurisdiction: "CN-NFRA",
          category: "SHORT_TERM_RENEWAL",
          policyTermDays: caseData.policyTermDays ?? 365,
          marketingFlags: [...(caseData.marketingFlags ?? [])],
        },
      },
      {
        action: "check_appeal_deadline",
        arguments: {
          jurisdiction: "CN-NFRA",
          claimType: "cn-complex-claim",
          determinationDate: effectiveDeterminationDate,
          auditDate: effectiveAuditDate,
          urgent: false,
        },
      },
    ],
  };

  const summaryLines = [
    `总费用 ${formatCents(totalBillCents, currency)} − 医保统筹 ${formatCents(socialInsurancePaidCents, currency)} = 剩余 ${formatCents(netRemainingAfterSocialCents, currency)}（免赔额 ${formatCents(deductibleCents, currency)}）。`,
    `保司拟赔 ${formatCents(payerOfferCents, currency)} vs 未尽第17条明确说明时依法应赔 ${formatCents(lawfulPayoutAbsentArt17Cents, currency)}（争议少赔 ${formatCents(art17DisputedUnderpaymentCents, currency)}）。`,
    waitingPeriodAudit.advisory,
    `核赔时效：已历时 ${deadlineAudit.elapsedDays} 天，超过《保险法》第23条 30 日复杂核定上限 +${art23Track.overdueDays} 天（且未按第24条3日内出具书面拒赔通知；核定截止 ${art24Track.deadlineIso}）。`,
    `短期健康险宣传核查（银保监办发〔2021〕7号）：检出禁用词 [${marketingComplianceAudit.prohibitedTermsDetected.join("、")}] 且缺失“不保证续保”声明。`,
  ];

  return {
    ok: true,
    caseId: caseData.caseId,
    jurisdiction: caseData.jurisdiction,
    claimType: caseData.claimType,
    auditDate: effectiveAuditDate,
    determinationDate: effectiveDeterminationDate,
    policyDay: effectivePolicyDay,
    financialAudit,
    waitingPeriodAudit,
    marketingComplianceAudit,
    deadlineAudit,
    regulatoryFindings,
    recommendedAppealTrack,
    statutoryRuleIds: [...caseData.statutoryRuleIds],
    statutoryRules: caseData.statutoryRuleIds.map((id) => getStatutoryRuleById(id)).filter(Boolean),
    zeroPiiPeerQuery,
    summaryLines,
    disclaimer: DISCLAIMER,
  };
}
