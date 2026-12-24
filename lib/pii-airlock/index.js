// @claimlens/pii-airlock — Zero-dependency pure ESM entry point (Browser + Node 22 + DOM-Free Bridge).

import {
  redact,
  rehydrate,
  detectRawPii,
  AirlockVault,
  isValidCnIdChecksum,
  PII_CATEGORIES,
  COVERAGE_MODE,
} from "./redact.js";
import { sanitizeIPI, IPI_RULE_IDS } from "./ipi.js";
import {
  canonicalJson,
  sha256Hex,
  createReceipt,
  verifyReceipt,
  encodeReceiptProof,
  decodeReceiptProof,
  RECEIPT_SCHEMA,
} from "./receipt.js";
import {
  wrapAgentFetch,
  DEFAULT_ALLOWED_API_HOSTS,
  AirlockKeyRelayError,
  AirlockPiiLeakError,
  AirlockLeakError,
} from "./wrap-fetch.js";

/**
 * Pure public read-only capability metadata (0 user data, safe for cross-origin bridge actions).
 */
export const AIRLOCK_CAPABILITIES = Object.freeze({
  packageName: "@claimlens/pii-airlock",
  version: "0.1.0",
  zeroDependencies: true,
  reversibleLocalVault: true,
  rawPiiEgressBytes: 0,
  coverageMode: COVERAGE_MODE,
  receiptSchema: RECEIPT_SCHEMA,
  hashAlgorithm: "SHA-256",
  piiCategories: Object.freeze([
    "US_SSN",
    "CN_ID",
    "MRN",
    "POLICY_ID",
    "EMAIL",
    "PHONE",
    "DOB",
    "PERSON_NAME",
    "FACILITY_NAME",
  ]),
  piiExtendedCategories: PII_CATEGORIES,
  piiPlaceholders: Object.freeze([
    "[SSN_n]",
    "[CN_ID_n]",
    "[MRN_n]",
    "[POLICY_ID_n]",
    "[EMAIL_n]",
    "[PHONE_n]",
    "[DOB_n]",
    "[PATIENT_n]",
    "[HOSPITAL_n]",
    "[ADDRESS_n]",
  ]),
  ipiRuleIds: IPI_RULE_IDS,
  supportedJurisdictions: Object.freeze(["US-FED", "CN-NFRA"]),
  runtimes: Object.freeze(["browser-esm", "node-22-esm", "dom-free-bridge"]),
});

/**
 * Creates a pre-configured Airlock instance with shared options for BYOK fetch wrapping,
 * redaction, local rehydration, bilingual IPI sanitization, and SHA-256 receipt signing.
 */
export function createAirlock(options = {}) {
  const defaultVault = options.sharedVault ? new AirlockVault() : null;

  return Object.freeze({
    capabilities: AIRLOCK_CAPABILITIES,
    vault: defaultVault,

    redact(input, callOptions = {}) {
      return redact(input, {
        ...(defaultVault ? { vault: defaultVault } : {}),
        knownNames: options.knownNames,
        knownHospitals: options.knownHospitals,
        knownAddresses: options.knownAddresses,
        knownEntities: options.knownEntities,
        strictCnIdChecksum: options.strictCnIdChecksum,
        ...callOptions,
      });
    },

    rehydrate(redactedText, vaultHandle = defaultVault) {
      return rehydrate(redactedText, vaultHandle);
    },

    detectRawPii(input, callOptions = {}) {
      return detectRawPii(input, {
        knownNames: options.knownNames,
        knownHospitals: options.knownHospitals,
        knownAddresses: options.knownAddresses,
        knownEntities: options.knownEntities,
        strictCnIdChecksum: options.strictCnIdChecksum,
        ...callOptions,
      });
    },

    sanitizeIPI(input, callOptions = {}) {
      return sanitizeIPI(input, callOptions);
    },

    canonicalJson,
    sha256Hex,
    createReceipt,
    verifyReceipt,
    encodeReceiptProof,
    decodeReceiptProof,

    wrapAgentFetch(fetchImpl = globalThis.fetch, callOptions = {}) {
      return wrapAgentFetch(fetchImpl, {
        allowedApiHosts: options.allowedApiHosts,
        extraAllowedHosts: options.extraAllowedHosts,
        allowSameOrigin: options.allowSameOrigin,
        origin: options.origin,
        mode: options.mode,
        sanitizeIpi: options.sanitizeIpi,
        policyVersion: options.policyVersion,
        knownNames: options.knownNames,
        knownHospitals: options.knownHospitals,
        knownAddresses: options.knownAddresses,
        knownEntities: options.knownEntities,
        strictCnIdChecksum: options.strictCnIdChecksum,
        ...(defaultVault ? { vault: defaultVault } : {}),
        onReceipt: options.onReceipt,
        ...callOptions,
      });
    },
  });
}

export {
  redact,
  rehydrate,
  detectRawPii,
  AirlockVault,
  isValidCnIdChecksum,
  PII_CATEGORIES,
  COVERAGE_MODE,
  sanitizeIPI,
  IPI_RULE_IDS,
  canonicalJson,
  sha256Hex,
  createReceipt,
  verifyReceipt,
  encodeReceiptProof,
  decodeReceiptProof,
  RECEIPT_SCHEMA,
  wrapAgentFetch,
  DEFAULT_ALLOWED_API_HOSTS,
  AirlockKeyRelayError,
  AirlockPiiLeakError,
  AirlockLeakError,
};
