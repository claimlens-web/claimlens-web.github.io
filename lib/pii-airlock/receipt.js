// Canonical deterministic JSON serializer + standard Web Crypto SHA-256 4-segment hash-chain
// receipt creation, tamper detection, and zero-PII URL-safe base64url deep-link encoding.

import { detectRawPii } from "./redact.js";

export const RECEIPT_SCHEMA = "claimlens.receipt.v1";

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder();
const HEX_64_RE = /^[0-9a-f]{64}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

/**
 * Deterministic canonical JSON serializer with lexicographically sorted object keys.
 * Honors custom toJSON() methods (e.g., AirlockVault serializes without raw PII).
 */
export function canonicalJson(value) {
  return serializeCanonical(value, new WeakSet());
}

function serializeCanonical(value, seen) {
  if (value === null || value === undefined) {
    return "null";
  }
  if (typeof value === "object" && typeof value.toJSON === "function") {
    value = value.toJSON();
    if (value === null || value === undefined) {
      return "null";
    }
  }
  const type = typeof value;
  if (type === "boolean") {
    return value ? "true" : "false";
  }
  if (type === "number") {
    if (!Number.isFinite(value)) return "null";
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (type === "string") {
    return JSON.stringify(value);
  }
  if (type === "bigint") {
    throw new TypeError("canonicalJson does not support BigInt values");
  }
  if (type !== "object") {
    return "null";
  }
  if (seen.has(value)) {
    throw new TypeError("Circular reference detected in canonicalJson");
  }
  seen.add(value);
  if (Array.isArray(value)) {
    const parts = value.map((item) =>
      item === undefined || typeof item === "function" || typeof item === "symbol"
        ? "null"
        : serializeCanonical(item, seen)
    );
    seen.delete(value);
    return `[${parts.join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  const pairs = [];
  for (const key of keys) {
    const v = value[key];
    if (v === undefined || typeof v === "function" || typeof v === "symbol") {
      continue;
    }
    pairs.push(`${JSON.stringify(key)}:${serializeCanonical(v, seen)}`);
  }
  seen.delete(value);
  return `{${pairs.join(",")}}`;
}

/**
 * Computes lowercase 64-char SHA-256 hex digest via standard Web Crypto API
 * (works identically in Chrome and Node 22+ with zero dependencies).
 */
export async function sha256Hex(input) {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle || typeof subtle.digest !== "function") {
    throw new Error("Web Crypto subtle.digest('SHA-256') is unavailable in this runtime");
  }
  const text = typeof input === "string" ? input : canonicalJson(input);
  const bytes = UTF8_ENCODER.encode(text);
  const digest = await subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesToBase64Url(bytes) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out +=
      alphabet[(n >>> 18) & 63] +
      alphabet[(n >>> 12) & 63] +
      alphabet[(n >>> 6) & 63] +
      alphabet[n & 63];
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i] << 16;
    out += alphabet[(n >>> 18) & 63] + alphabet[(n >>> 12) & 63];
  } else if (rem === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += alphabet[(n >>> 18) & 63] + alphabet[(n >>> 12) & 63] + alphabet[(n >>> 6) & 63];
  }
  return out;
}

function base64UrlToBytes(encoded) {
  if (typeof encoded !== "string" || encoded.length === 0 || !BASE64URL_RE.test(encoded)) {
    throw new Error("Invalid base64url receipt proof encoding");
  }
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const lut = new Int16Array(128).fill(-1);
  for (let i = 0; i < alphabet.length; i += 1) {
    lut[alphabet.charCodeAt(i)] = i;
  }
  const len = encoded.length;
  const rem = len % 4;
  if (rem === 1) {
    throw new Error("Malformed base64url receipt proof length");
  }
  const byteLen = Math.floor((len * 3) / 4);
  const out = new Uint8Array(byteLen);
  let outIdx = 0;
  for (let i = 0; i < len; i += 4) {
    const c0 = lut[encoded.charCodeAt(i)];
    const c1 = lut[encoded.charCodeAt(i + 1)];
    const c2 = i + 2 < len ? lut[encoded.charCodeAt(i + 2)] : 0;
    const c3 = i + 3 < len ? lut[encoded.charCodeAt(i + 3)] : 0;
    const n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[outIdx++] = (n >>> 16) & 255;
    if (i + 2 < len) out[outIdx++] = (n >>> 8) & 255;
    if (i + 3 < len) out[outIdx++] = n & 255;
  }
  return out;
}

function extractIpiRuleIds(ipiFindings) {
  if (!Array.isArray(ipiFindings)) return [];
  return ipiFindings
    .map((item) => (typeof item === "string" ? item : item && item.ruleId))
    .filter((id) => typeof id === "string" && id.length > 0);
}

/**
 * Creates a verifiable 4-segment SHA-256 hash-chain receipt with 0 B raw PII stored.
 *
 * Segments:
 *   1. rawDocSha256         = SHA-256(rawText) — commitment without storing raw PII
 *   2. redactedPayloadSha256 = SHA-256(rawDocSha256 + "|" + canonicalJson(redactedPayload))
 *   3. findingsSha256       = SHA-256(redactedPayloadSha256 + "|" + canonicalJson({ findingsPayload, ipiRuleIds, ipiBlockedCount }))
 *   4. chainRootSha256      = SHA-256(prevChain + "|" + rawDocSha256 + "|" + redactedPayloadSha256 + "|" + findingsSha256 + "|" + canonicalJson(metadata))
 */
export async function createReceipt(params = {}) {
  const rawInput = params.rawText !== undefined ? params.rawText : (params.rawInput ?? "");
  const redactedPayload =
    params.redactedText !== undefined ? params.redactedText : (params.redactedPayload ?? "");

  const ipiFindingsList = Array.isArray(params.ipiFindings)
    ? params.ipiFindings
    : Array.isArray(params.ipiResult?.findings)
      ? params.ipiResult.findings
      : [];
  const ipiRuleIds = extractIpiRuleIds(ipiFindingsList);
  const ipiBlockedCount =
    typeof params.ipiBlockedCount === "number"
      ? params.ipiBlockedCount
      : typeof params.ipiResult?.blockedCount === "number"
        ? params.ipiResult.blockedCount
        : ipiRuleIds.length;

  const findingsPayload =
    params.findingsPayload !== undefined
      ? params.findingsPayload
      : {
          deterministicFindings: params.deterministicFindings ?? null,
          statutoryRefs: Array.isArray(params.statutoryRefs) ? params.statutoryRefs : [],
        };

  const policyVersion = String(params.policyVersion ?? "1.0.0");
  const stateVersion = Number.isInteger(params.stateVersion) && params.stateVersion >= 1 ? params.stateVersion : 1;
  const issuedAt = String(params.issuedAt ?? params.issuedAtIso ?? new Date().toISOString());
  const peerOrigin = params.peerOrigin ? String(params.peerOrigin) : null;
  const piiMaskedCount = Number.isInteger(params.piiMaskedCount) && params.piiMaskedCount >= 0 ? params.piiMaskedCount : 0;
  const prevChain = String(params.prevChain ?? "GENESIS");

  // Enforce zero raw PII in stored receipt payloads
  const redactedScan = detectRawPii(redactedPayload);
  const findingsScan = detectRawPii(findingsPayload);
  if (redactedScan.hasPii || findingsScan.hasPii) {
    const categories = Array.from(new Set([...redactedScan.categories, ...findingsScan.categories]));
    const err = new Error(`Refused to seal receipt: raw PII detected in outbound payload (${categories.join(", ")})`);
    err.name = "AirlockPiiLeakError";
    err.code = "AIRLOCK_PII_LEAK_BLOCKED";
    err.categories = categories;
    throw err;
  }

  const rawDocSha256 = await sha256Hex(rawInput);
  const redactedPayloadSha256 = await sha256Hex(
    `${rawDocSha256}|${canonicalJson(redactedPayload)}`
  );
  const findingsCommitment = {
    findingsPayload,
    ipiRuleIds,
    ipiBlockedCount,
  };
  const findingsSha256 = await sha256Hex(
    `${redactedPayloadSha256}|${canonicalJson(findingsCommitment)}`
  );

  const metaCommitment = {
    schema: RECEIPT_SCHEMA,
    policyVersion,
    stateVersion,
    issuedAt,
    peerOrigin,
    piiMaskedCount,
    piiLeakedBytes: 0,
  };
  const chainRootSha256 = await sha256Hex(
    `${prevChain}|${rawDocSha256}|${redactedPayloadSha256}|${findingsSha256}|${canonicalJson(metaCommitment)}`
  );
  const receiptId = `CL-${chainRootSha256.slice(0, 12).toUpperCase()}`;

  return {
    schema: RECEIPT_SCHEMA,
    receiptId,
    policyVersion,
    stateVersion,
    issuedAt,
    peerOrigin,
    piiMaskedCount,
    piiLeakedBytes: 0,
    ipiBlockedCount,
    prevChain,
    payload: {
      redactedPayload,
      findingsPayload,
      ipiRuleIds,
    },
    chain: {
      rawDocSha256,
      redactedPayloadSha256,
      findingsSha256,
      chainRootSha256,
    },
  };
}

/**
 * Deterministically recomputes all 4 SHA-256 hash-chain segments and detects any 1-byte tamper.
 */
export async function verifyReceipt(receipt, verificationInputs = {}) {
  const mismatchedSegments = [];
  const checks = {
    schemaOk: false,
    zeroLeakFlagOk: false,
    rawPiiAbsentOk: false,
    rawDocOk: false,
    redactedPayloadOk: false,
    findingsOk: false,
    chainRootOk: false,
    receiptIdOk: false,
  };

  if (!receipt || typeof receipt !== "object" || !receipt.chain || !receipt.payload) {
    return {
      valid: false,
      mismatchedSegments: ["schema"],
      expectedRoot: null,
      actualRoot: null,
      checks,
    };
  }

  checks.schemaOk = receipt.schema === RECEIPT_SCHEMA;
  if (!checks.schemaOk) mismatchedSegments.push("schema");

  checks.zeroLeakFlagOk = receipt.piiLeakedBytes === 0;
  if (!checks.zeroLeakFlagOk) mismatchedSegments.push("piiLeakedBytes");

  const payloadScan = detectRawPii(receipt.payload);
  checks.rawPiiAbsentOk = !payloadScan.hasPii;
  if (!checks.rawPiiAbsentOk) mismatchedSegments.push("rawPiiLeak");

  const actualRawDoc = receipt.chain.rawDocSha256;
  const actualRedacted = receipt.chain.redactedPayloadSha256;
  const actualFindings = receipt.chain.findingsSha256;
  const actualRoot = receipt.chain.chainRootSha256;

  // Segment 1: rawDocSha256
  let rawDocOk = typeof actualRawDoc === "string" && HEX_64_RE.test(actualRawDoc);
  const suppliedRaw =
    verificationInputs && (verificationInputs.rawText !== undefined ? verificationInputs.rawText : verificationInputs.rawInput);
  if (rawDocOk && suppliedRaw !== undefined) {
    const expectedRaw = await sha256Hex(suppliedRaw);
    if (expectedRaw !== actualRawDoc) {
      rawDocOk = false;
    }
  }
  checks.rawDocOk = rawDocOk;
  if (!rawDocOk) mismatchedSegments.push("rawDocSha256");

  // Segment 2: redactedPayloadSha256
  const expectedRedacted = await sha256Hex(
    `${String(actualRawDoc ?? "")}|${canonicalJson(receipt.payload.redactedPayload)}`
  );
  let redactedOk = typeof actualRedacted === "string" && expectedRedacted === actualRedacted;
  const suppliedRedacted =
    verificationInputs &&
    (verificationInputs.redactedText !== undefined
      ? verificationInputs.redactedText
      : verificationInputs.redactedPayload);
  if (redactedOk && suppliedRedacted !== undefined) {
    if (canonicalJson(suppliedRedacted) !== canonicalJson(receipt.payload.redactedPayload)) {
      redactedOk = false;
    }
  }
  checks.redactedPayloadOk = redactedOk;
  if (!redactedOk) mismatchedSegments.push("redactedPayloadSha256");

  // Segment 3: findingsSha256
  const findingsCommitment = {
    findingsPayload: receipt.payload.findingsPayload,
    ipiRuleIds: Array.isArray(receipt.payload.ipiRuleIds) ? receipt.payload.ipiRuleIds : [],
    ipiBlockedCount: receipt.ipiBlockedCount,
  };
  const expectedFindings = await sha256Hex(
    `${expectedRedacted}|${canonicalJson(findingsCommitment)}`
  );
  const findingsOk = typeof actualFindings === "string" && expectedFindings === actualFindings;
  checks.findingsOk = findingsOk;
  if (!findingsOk) mismatchedSegments.push("findingsSha256");

  // Segment 4: chainRootSha256
  const metaCommitment = {
    schema: receipt.schema,
    policyVersion: receipt.policyVersion,
    stateVersion: receipt.stateVersion,
    issuedAt: receipt.issuedAt,
    peerOrigin: receipt.peerOrigin,
    piiMaskedCount: receipt.piiMaskedCount,
    piiLeakedBytes: receipt.piiLeakedBytes,
  };
  const expectedRoot = await sha256Hex(
    `${String(receipt.prevChain ?? "GENESIS")}|${String(actualRawDoc ?? "")}|${expectedRedacted}|${expectedFindings}|${canonicalJson(metaCommitment)}`
  );
  const chainRootOk = typeof actualRoot === "string" && expectedRoot === actualRoot;
  checks.chainRootOk = chainRootOk;
  if (!chainRootOk) mismatchedSegments.push("chainRootSha256");

  const expectedReceiptId = `CL-${expectedRoot.slice(0, 12).toUpperCase()}`;
  checks.receiptIdOk = receipt.receiptId === expectedReceiptId;
  if (!checks.receiptIdOk) mismatchedSegments.push("receiptId");

  return {
    valid: mismatchedSegments.length === 0,
    mismatchedSegments,
    expectedRoot,
    actualRoot: typeof actualRoot === "string" ? actualRoot : null,
    checks,
  };
}

/**
 * Encodes a receipt into a URL-safe base64url deep-link proof (`?receipt=...`)
 * after asserting 0 B raw PII is present.
 */
export function encodeReceiptProof(receipt) {
  if (!receipt || typeof receipt !== "object" || receipt.schema !== RECEIPT_SCHEMA) {
    throw new TypeError("encodeReceiptProof() requires a valid ClaimLens receipt object");
  }
  const scan = detectRawPii(receipt);
  if (scan.hasPii) {
    const err = new Error(`Refused to encode receipt proof: raw PII detected (${scan.categories.join(", ")})`);
    err.name = "AirlockPiiLeakError";
    err.code = "AIRLOCK_PII_LEAK_BLOCKED";
    err.categories = scan.categories;
    throw err;
  }
  const json = canonicalJson(receipt);
  return bytesToBase64Url(UTF8_ENCODER.encode(json));
}

/**
 * Decodes a URL-safe base64url deep-link receipt proof (`?receipt=...`).
 */
export function decodeReceiptProof(encoded) {
  const bytes = base64UrlToBytes(encoded);
  const text = UTF8_DECODER.decode(bytes);
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("Decoded receipt proof is not valid JSON");
  }
  if (!parsed || typeof parsed !== "object" || parsed.schema !== RECEIPT_SCHEMA || !parsed.chain) {
    throw new Error("Decoded receipt proof failed ClaimLens receipt schema validation");
  }
  return parsed;
}
