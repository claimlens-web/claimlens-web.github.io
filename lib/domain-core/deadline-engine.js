/**
 * Pure DOM-free UTC statutory deadline engine across all 6 claimType tracks
 * (US-FED ERISA/ACA/NSA/HIPAA and CN-NFRA PRC Insurance Law).
 */

import {
  addIsoMonths,
  diffIsoDays,
  getDefaultAuditDate,
  isValidIsoDate,
  shiftIsoDate,
} from "./cases.js";
import { DISCLAIMER, JURISDICTION_CODES } from "./statutory-corpus.js";

export const CLAIM_TYPES = Object.freeze([
  "er-surprise-eob",
  "oncology-urgent-denial",
  "pre-service-denial",
  "post-service-denial",
  "hipaa-records-request",
  "cn-complex-claim",
]);

const US_CLAIM_TYPES = new Set([
  "er-surprise-eob",
  "oncology-urgent-denial",
  "pre-service-denial",
  "post-service-denial",
  "hipaa-records-request",
]);

const CN_CLAIM_TYPES = new Set(["cn-complex-claim"]);

/**
 * Computes deterministic UTC calendar-day, month, and 72-hour statutory appeal & claim
 * deadlines without throwing unhandled errors on invalid inputs.
 *
 * @param {{
 *   jurisdiction?: string,
 *   claimType?: string,
 *   determinationDate?: string,
 *   determinationDateIso?: string,
 *   auditDate?: string,
 *   auditDateIso?: string,
 *   urgent?: boolean,
 * }} [params]
 */
export function checkAppealDeadline(params = {}) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    return {
      ok: false,
      reason: "INVALID_ARGUMENTS: Expected an object with jurisdiction, claimType, and determinationDate.",
      disclaimer: DISCLAIMER,
    };
  }

  const { jurisdiction, claimType, urgent = false } = params;
  const determinationDate = params.determinationDate ?? params.determinationDateIso;
  const auditDate = params.auditDate ?? params.auditDateIso ?? getDefaultAuditDate();

  if (typeof jurisdiction !== "string" || !JURISDICTION_CODES.includes(jurisdiction)) {
    return {
      ok: false,
      reason: `INVALID_JURISDICTION: Expected one of ${JURISDICTION_CODES.join(", ")}.`,
      disclaimer: DISCLAIMER,
    };
  }

  if (typeof claimType !== "string" || !CLAIM_TYPES.includes(claimType)) {
    return {
      ok: false,
      reason: `INVALID_CLAIM_TYPE: Expected one of ${CLAIM_TYPES.join(", ")}.`,
      disclaimer: DISCLAIMER,
    };
  }

  if (jurisdiction === "US-FED" && !US_CLAIM_TYPES.has(claimType)) {
    return {
      ok: false,
      reason: `JURISDICTION_CLAIM_TYPE_MISMATCH: claimType "${claimType}" is not valid under jurisdiction "US-FED".`,
      disclaimer: DISCLAIMER,
    };
  }

  if (jurisdiction === "CN-NFRA" && !CN_CLAIM_TYPES.has(claimType)) {
    return {
      ok: false,
      reason: `JURISDICTION_CLAIM_TYPE_MISMATCH: claimType "${claimType}" is not valid under jurisdiction "CN-NFRA".`,
      disclaimer: DISCLAIMER,
    };
  }

  if (!isValidIsoDate(determinationDate)) {
    return {
      ok: false,
      reason: "INVALID_DETERMINATION_DATE: determinationDate must be a valid calendar ISO date (YYYY-MM-DD).",
      disclaimer: DISCLAIMER,
    };
  }

  if (!isValidIsoDate(auditDate)) {
    return {
      ok: false,
      reason: "INVALID_AUDIT_DATE: auditDate must be a valid calendar ISO date (YYYY-MM-DD).",
      disclaimer: DISCLAIMER,
    };
  }

  if (typeof urgent !== "boolean") {
    return {
      ok: false,
      reason: "INVALID_URGENT_FLAG: urgent must be a boolean.",
      disclaimer: DISCLAIMER,
    };
  }

  const elapsedDays = diffIsoDays(determinationDate, auditDate);
  if (elapsedDays < 0) {
    return {
      ok: false,
      reason: "DETERMINATION_DATE_IN_FUTURE: determinationDate cannot be later than auditDate.",
      disclaimer: DISCLAIMER,
    };
  }

  const tracks = [];

  if (claimType === "er-surprise-eob") {
    const internalDeadline = shiftIsoDate(determinationDate, 180);
    const internalRemaining = 180 - elapsedDays;
    tracks.push({
      trackId: "us-aca-internal-appeal",
      trackName: "ACA / ERISA Internal Appeal Filing Window",
      ruleId: "US_ERISA_ACA_APPEALS",
      citation: "45 CFR § 147.136; 29 CFR § 2560.503-1",
      statutoryLimitLabel: "180 calendar days from adverse EOB",
      deadlineIso: internalDeadline,
      elapsedDays,
      remainingDays: internalRemaining,
      remainingHours: internalRemaining * 24,
      overdueDays: internalRemaining < 0 ? Math.abs(internalRemaining) : 0,
      status: internalRemaining < 0 ? "EXPIRED" : "ACTIVE",
    });

    tracks.push({
      trackId: "us-nsa-cost-sharing-reprocessing",
      trackName: "No Surprises Act OON Emergency Cost-Sharing Reprocessing & Balance-Bill Ban",
      ruleId: "US_NSA_EMERGENCY_COST_SHARING",
      citation: "42 U.S.C. § 300gg-111; 45 CFR §§ 149.110, 149.410",
      statutoryLimitLabel: "Immediate reprocessing demand (coordinated within 180-day appeal window)",
      deadlineIso: internalDeadline,
      elapsedDays,
      remainingDays: internalRemaining,
      remainingHours: internalRemaining * 24,
      overdueDays: internalRemaining < 0 ? Math.abs(internalRemaining) : 0,
      status: internalRemaining < 0 ? "EXPIRED" : "ACTIVE",
    });

    const extFilingBaseline = addIsoMonths(determinationDate, 4);
    const extRemaining = diffIsoDays(auditDate, extFilingBaseline);
    tracks.push({
      trackId: "us-aca-external-iro",
      trackName: "Standard External IRO Review (Post-Final Internal Denial)",
      ruleId: "US_ERISA_ACA_APPEALS",
      citation: "45 CFR § 147.136(d)",
      statutoryLimitLabel: "4 months from final internal denial (binding IRO decision <= 45 days)",
      deadlineIso: extFilingBaseline,
      elapsedDays,
      remainingDays: extRemaining,
      remainingHours: extRemaining * 24,
      overdueDays: extRemaining < 0 ? Math.abs(extRemaining) : 0,
      status: extRemaining < 0 ? "EXPIRED" : "ACTIVE",
      note: "Clock starts from the Final Internal Adverse Benefit Determination notice; date shown is minimum baseline from initial determination.",
    });

    if (urgent) {
      tracks.unshift({
        trackId: "us-aca-expedited-72h",
        trackName: "Expedited Concurrent Internal Appeal + External IRO Review",
        ruleId: "US_ERISA_ACA_APPEALS",
        citation: "45 CFR § 147.136; 29 CFR § 2560.503-1",
        statutoryLimitLabel: "<= 72 hours mandatory urgent decision",
        deadlineIso: shiftIsoDate(auditDate, 3),
        elapsedDays,
        remainingDays: 3,
        remainingHours: 72,
        overdueDays: 0,
        status: "CRITICAL_72H",
      });
    }
  } else if (claimType === "oncology-urgent-denial") {
    tracks.push({
      trackId: "us-aca-expedited-concurrent-iro",
      trackName: "Expedited Concurrent Internal Appeal + External IRO Review",
      ruleId: "US_ERISA_ACA_APPEALS",
      citation: "45 CFR § 147.136; 29 CFR § 2560.503-1",
      statutoryLimitLabel: "<= 72 hours mandatory decision upon urgent filing",
      deadlineIso: shiftIsoDate(auditDate, 3),
      elapsedDays,
      remainingDays: 3,
      remainingHours: 72,
      overdueDays: 0,
      status: "CRITICAL_72H",
    });

    const internalDeadline = shiftIsoDate(determinationDate, 180);
    const internalRemaining = 180 - elapsedDays;
    tracks.push({
      trackId: "us-aca-internal-appeal",
      trackName: "ACA / ERISA Internal Appeal Filing Window",
      ruleId: "US_ERISA_ACA_APPEALS",
      citation: "45 CFR § 147.136; 29 CFR § 2560.503-1",
      statutoryLimitLabel: "180 calendar days from adverse benefit determination",
      deadlineIso: internalDeadline,
      elapsedDays,
      remainingDays: internalRemaining,
      remainingHours: internalRemaining * 24,
      overdueDays: internalRemaining < 0 ? Math.abs(internalRemaining) : 0,
      status: internalRemaining < 0 ? "EXPIRED" : "ACTIVE",
    });

    const extFilingBaseline = addIsoMonths(determinationDate, 4);
    const extRemaining = diffIsoDays(auditDate, extFilingBaseline);
    tracks.push({
      trackId: "us-aca-external-iro-standard",
      trackName: "Standard External IRO Review (4 Months Filing / 45-Day Decision)",
      ruleId: "US_ERISA_ACA_APPEALS",
      citation: "45 CFR § 147.136(d)",
      statutoryLimitLabel: "4 months to request IRO; <= 45 calendar days for binding decision",
      deadlineIso: extFilingBaseline,
      elapsedDays,
      remainingDays: extRemaining,
      remainingHours: extRemaining * 24,
      overdueDays: extRemaining < 0 ? Math.abs(extRemaining) : 0,
      status: extRemaining < 0 ? "EXPIRED" : "ACTIVE",
      note: "4-month clock runs from Final Internal Adverse Benefit Determination; date shown is conservative floor from initial denial.",
    });

    tracks.push({
      trackId: "us-hipaa-record-access",
      trackName: "HIPAA Right of Access — Clinical Review Guidelines & Claim File",
      ruleId: "US_HIPAA_ACCESS",
      citation: "45 CFR § 164.524",
      statutoryLimitLabel: "30 calendar days from request (max 1 written 30-day extension; zero retrieval fee)",
      deadlineIso: shiftIsoDate(auditDate, 30),
      elapsedDays: 0,
      remainingDays: 30,
      remainingHours: 720,
      overdueDays: 0,
      status: "ACTIVE",
    });
  } else if (claimType === "pre-service-denial") {
    if (urgent) {
      tracks.push({
        trackId: "us-erisa-urgent-72h",
        trackName: "Urgent Pre-Service Determination / Expedited Review",
        ruleId: "US_ERISA_ACA_APPEALS",
        citation: "29 CFR § 2560.503-1; 45 CFR § 147.136",
        statutoryLimitLabel: "<= 72 hours for urgent care claims",
        deadlineIso: shiftIsoDate(auditDate, 3),
        elapsedDays,
        remainingDays: 3,
        remainingHours: 72,
        overdueDays: 0,
        status: "CRITICAL_72H",
      });
    }

    const decisionDeadline = shiftIsoDate(determinationDate, 15);
    const decisionRemaining = 15 - elapsedDays;
    tracks.push({
      trackId: "us-erisa-pre-service-15d",
      trackName: "Pre-Service Initial Claim Determination Limit",
      ruleId: "US_ERISA_ACA_APPEALS",
      citation: "29 CFR § 2560.503-1(f)(2)(iii)(A)",
      statutoryLimitLabel: "15 calendar days (single 15-day extension if beyond plan control)",
      deadlineIso: decisionDeadline,
      elapsedDays,
      remainingDays: decisionRemaining,
      remainingHours: decisionRemaining * 24,
      overdueDays: decisionRemaining < 0 ? Math.abs(decisionRemaining) : 0,
      status: decisionRemaining < 0 ? "OVERDUE" : "ACTIVE",
    });

    const internalDeadline = shiftIsoDate(determinationDate, 180);
    const internalRemaining = 180 - elapsedDays;
    tracks.push({
      trackId: "us-aca-internal-appeal",
      trackName: "ACA / ERISA Internal Appeal Filing Window",
      ruleId: "US_ERISA_ACA_APPEALS",
      citation: "45 CFR § 147.136; 29 CFR § 2560.503-1",
      statutoryLimitLabel: "180 calendar days from adverse benefit determination",
      deadlineIso: internalDeadline,
      elapsedDays,
      remainingDays: internalRemaining,
      remainingHours: internalRemaining * 24,
      overdueDays: internalRemaining < 0 ? Math.abs(internalRemaining) : 0,
      status: internalRemaining < 0 ? "EXPIRED" : "ACTIVE",
    });
  } else if (claimType === "post-service-denial") {
    const decisionDeadline = shiftIsoDate(determinationDate, 30);
    const decisionRemaining = 30 - elapsedDays;
    tracks.push({
      trackId: "us-erisa-post-service-30d",
      trackName: "Post-Service Initial Claim Determination Limit",
      ruleId: "US_ERISA_ACA_APPEALS",
      citation: "29 CFR § 2560.503-1(f)(2)(iii)(B)",
      statutoryLimitLabel: "30 calendar days from receipt of claim",
      deadlineIso: decisionDeadline,
      elapsedDays,
      remainingDays: decisionRemaining,
      remainingHours: decisionRemaining * 24,
      overdueDays: decisionRemaining < 0 ? Math.abs(decisionRemaining) : 0,
      status: decisionRemaining < 0 ? "OVERDUE" : "ACTIVE",
    });

    const internalDeadline = shiftIsoDate(determinationDate, 180);
    const internalRemaining = 180 - elapsedDays;
    tracks.push({
      trackId: "us-aca-internal-appeal",
      trackName: "ACA / ERISA Internal Appeal Filing Window",
      ruleId: "US_ERISA_ACA_APPEALS",
      citation: "45 CFR § 147.136; 29 CFR § 2560.503-1",
      statutoryLimitLabel: "180 calendar days from adverse benefit determination",
      deadlineIso: internalDeadline,
      elapsedDays,
      remainingDays: internalRemaining,
      remainingHours: internalRemaining * 24,
      overdueDays: internalRemaining < 0 ? Math.abs(internalRemaining) : 0,
      status: internalRemaining < 0 ? "EXPIRED" : "ACTIVE",
    });

    const extFilingBaseline = addIsoMonths(determinationDate, 4);
    const extRemaining = diffIsoDays(auditDate, extFilingBaseline);
    tracks.push({
      trackId: "us-aca-external-iro",
      trackName: "Standard External IRO Review Window",
      ruleId: "US_ERISA_ACA_APPEALS",
      citation: "45 CFR § 147.136(d)",
      statutoryLimitLabel: "4 months filing / <= 45 calendar days IRO decision",
      deadlineIso: extFilingBaseline,
      elapsedDays,
      remainingDays: extRemaining,
      remainingHours: extRemaining * 24,
      overdueDays: extRemaining < 0 ? Math.abs(extRemaining) : 0,
      status: extRemaining < 0 ? "EXPIRED" : "ACTIVE",
    });
  } else if (claimType === "hipaa-records-request") {
    const initialDeadline = shiftIsoDate(determinationDate, 30);
    const initialRemaining = 30 - elapsedDays;
    tracks.push({
      trackId: "us-hipaa-30d-initial",
      trackName: "HIPAA Right of Access Initial Response Window",
      ruleId: "US_HIPAA_ACCESS",
      citation: "45 CFR § 164.524(b)(2)",
      statutoryLimitLabel: "30 calendar days from receipt of access request",
      deadlineIso: initialDeadline,
      elapsedDays,
      remainingDays: initialRemaining,
      remainingHours: initialRemaining * 24,
      overdueDays: initialRemaining < 0 ? Math.abs(initialRemaining) : 0,
      status: initialRemaining < 0 ? "OVERDUE" : "ACTIVE",
    });

    const maxExtDeadline = shiftIsoDate(determinationDate, 60);
    const maxExtRemaining = 60 - elapsedDays;
    tracks.push({
      trackId: "us-hipaa-30d-single-extension",
      trackName: "HIPAA Single Written-Notice Extension Maximum",
      ruleId: "US_HIPAA_ACCESS",
      citation: "45 CFR § 164.524(b)(2)(ii)",
      statutoryLimitLabel: "+30 additional calendar days max (60d total; written notice required before day 30)",
      deadlineIso: maxExtDeadline,
      elapsedDays,
      remainingDays: maxExtRemaining,
      remainingHours: maxExtRemaining * 24,
      overdueDays: maxExtRemaining < 0 ? Math.abs(maxExtRemaining) : 0,
      status: maxExtRemaining < 0 ? "OVERDUE" : "ACTIVE",
    });
  } else if (claimType === "cn-complex-claim") {
    const adjudicationDeadline = shiftIsoDate(determinationDate, 30);
    const adjudicationRemaining = 30 - elapsedDays;
    tracks.push({
      trackId: "cn-art23-complex-adjudication",
      trackName: "复杂理赔法定核定期限 (Complex Claim Adjudication Limit)",
      ruleId: "CN_INSURANCE_LAW_16_17_23_24",
      citation: "《中华人民共和国保险法》第二十三条",
      statutoryLimitLabel: "30 calendar days for complex claim adjudication (unless otherwise agreed)",
      deadlineIso: adjudicationDeadline,
      elapsedDays,
      remainingDays: adjudicationRemaining,
      remainingHours: adjudicationRemaining * 24,
      overdueDays: adjudicationRemaining < 0 ? Math.abs(adjudicationRemaining) : 0,
      status: adjudicationRemaining < 0 ? "OVERDUE" : "ACTIVE",
    });

    const refusalNoticeDeadline = shiftIsoDate(determinationDate, 33);
    const refusalRemaining = 33 - elapsedDays;
    tracks.push({
      trackId: "cn-art24-written-refusal-notice",
      trackName: "书面拒赔通知并说明理由期限 (Written Refusal Notice Limit)",
      ruleId: "CN_INSURANCE_LAW_16_17_23_24",
      citation: "《中华人民共和国保险法》第二十四条",
      statutoryLimitLabel: "3 calendar days from adverse determination to issue written refusal with reasons",
      deadlineIso: refusalNoticeDeadline,
      elapsedDays,
      remainingDays: refusalRemaining,
      remainingHours: refusalRemaining * 24,
      overdueDays: refusalRemaining < 0 ? Math.abs(refusalRemaining) : 0,
      status: refusalRemaining < 0 ? "OVERDUE" : "ACTIVE",
    });

    tracks.push({
      trackId: "cn-art23-settlement-payout",
      trackName: "达成理赔协议后赔付期限 (Settlement Payout Limit)",
      ruleId: "CN_INSURANCE_LAW_16_17_23_24",
      citation: "《中华人民共和国保险法》第二十三条",
      statutoryLimitLabel: "10 calendar days after reaching settlement agreement",
      deadlineIso: shiftIsoDate(auditDate, 10),
      elapsedDays: 0,
      remainingDays: 10,
      remainingHours: 240,
      overdueDays: 0,
      status: "ACTIVE",
    });
  }

  return {
    ok: true,
    jurisdiction,
    claimType,
    determinationDate,
    auditDate,
    elapsedDays,
    urgent,
    primaryDeadline: tracks[0] ?? null,
    tracks,
    disclaimer: DISCLAIMER,
  };
}
