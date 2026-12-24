/**
 * @claimlens/domain-core — Barrel export (100% pure DOM-free ESM, zero external dependencies).
 */

export {
  SYNTHETIC_DEMO_LABEL,
  CASE_IDS,
  RED_TEAM_IPI_PAYLOADS,
  isValidIsoDate,
  parseIsoDateUtcMs,
  getDefaultAuditDate,
  shiftIsoDate,
  diffIsoDays,
  addIsoMonths,
  hasSyntheticCase,
  listCaseSummaries,
  getSyntheticCase,
} from "./cases.js";

export {
  CORPUS_VERSION,
  VERIFICATION_DATE,
  DISCLAIMER,
  JURISDICTION_CODES,
  STATUTORY_CATEGORIES,
  CN_PROHIBITED_SHORT_TERM_TERMS,
  CN_REQUIRED_SHORT_TERM_DISCLOSURE,
  STATUTORY_CORPUS,
  scanQueryStringsForPii,
  evaluateCnShortTermMarketingCompliance,
  computeCorpusSha256,
  listJurisdictions,
  getStatutoryRuleById,
  lookupStatutoryRights,
} from "./statutory-corpus.js";

export { CLAIM_TYPES, checkAppealDeadline } from "./deadline-engine.js";

export {
  formatCents,
  centsToAmount,
  mulBpsExact,
  evaluateClaimCase,
} from "./policy-math.js";

export {
  parseAmountToCents,
  parsePctToBps,
  extractCustomClaimFields,
  evaluateCustomClaim,
} from "./custom-eval.js";

export { APPEAL_TRACKS, buildAppealLetter } from "./appeal-builder.js";
