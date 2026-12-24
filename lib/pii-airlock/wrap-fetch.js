// BYOK zero-backend-relay guard + URL query smuggling block + outbound PII/IPI airlock wrapper for fetch().

import { redact, detectRawPii, AirlockVault } from "./redact.js";
import { sanitizeIPI } from "./ipi.js";
import { createReceipt } from "./receipt.js";

export const DEFAULT_ALLOWED_API_HOSTS = Object.freeze([
  "api.otari.ai",
  "eu.api.otari.ai",
  "api.openai.com",
  "api.anthropic.com",
  "openrouter.ai",
  "generativelanguage.googleapis.com",
  "api.groq.com",
  "api.x.ai",
  "router.huggingface.co",
  "api.mistral.ai",
  "api.deepseek.com",
  "api.together.xyz",
  "api.fireworks.ai",
]);

const AUTH_HEADER_NAMES = new Set([
  "authorization",
  "x-api-key",
  "api-key",
  "x-goog-api-key",
  "x-otari-key",
]);

const KEY_QUERY_PARAM_RE = /^(?:api[_-]?key|key|token|access[_-]?token|auth|authorization|bearer|secret|otari[_-]?key|openai[_-]?key)$/i;
const PII_QUERY_PARAM_RE = /^(?:ssn|social[_-]?security|cn[_-]?id|id[_-]?card|mrn|policy[_-]?id|dob|birth[_-]?date|patient(?:[_-]?name)?|phone|email|address)$/i;
const KEY_PREFIX_RE = /^(?:Bearer\s+\S+|sk-|otk_|AIza|gsk_|hf_|xai-|gh[pousr]_)/;
const PLACEHOLDER_ONLY_RE = /^\[(?:SSN|CN_ID|MRN|POLICY_ID|EMAIL|PHONE|DOB|PATIENT|HOSPITAL|ADDRESS)_\d+\]$/;

/**
 * Thrown when an outbound request attempts to send an API key / Authorization header
 * to an unauthorized host, same-origin backend, or inside URL query parameters.
 * NEVER echoes the secret key.
 */
export class AirlockKeyRelayError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = "AirlockKeyRelayError";
    this.code = "AIRLOCK_KEY_RELAY_BLOCKED";
    this.targetHost = details.targetHost ?? null;
    this.reason = details.reason ?? "UNAUTHORIZED_KEY_RELAY";
  }
}

/**
 * Thrown when raw PII is detected in an outbound URL query/path or strict-mode request body.
 * NEVER echoes any raw PII values.
 */
export class AirlockPiiLeakError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = "AirlockPiiLeakError";
    this.code = "AIRLOCK_PII_LEAK_BLOCKED";
    this.categories = Array.isArray(details.categories) ? [...details.categories] : [];
    this.count = typeof details.count === "number" ? details.count : 0;
    this.location = details.location ?? "body";
  }
}

export const AirlockLeakError = AirlockPiiLeakError;

function extractHeaderMap(input, init) {
  const map = new Map();
  const addFrom = (headersLike) => {
    if (!headersLike) return;
    if (typeof Headers !== "undefined" && headersLike instanceof Headers) {
      headersLike.forEach((v, k) => map.set(k.toLowerCase(), String(v)));
    } else if (Array.isArray(headersLike)) {
      for (const pair of headersLike) {
        if (Array.isArray(pair) && pair.length >= 2) {
          map.set(String(pair[0]).toLowerCase(), String(pair[1]));
        }
      }
    } else if (typeof headersLike === "object") {
      for (const [k, v] of Object.entries(headersLike)) {
        if (v !== undefined && v !== null) {
          map.set(k.toLowerCase(), String(v));
        }
      }
    }
  };
  if (typeof Request !== "undefined" && input instanceof Request) {
    addFrom(input.headers);
  }
  if (init && init.headers) {
    addFrom(init.headers);
  }
  return map;
}

function resolveTargetUrl(input, origin) {
  const rawUrl = typeof Request !== "undefined" && input instanceof Request
    ? input.url
    : input instanceof URL
      ? input.href
      : String(input);
  const base =
    origin ||
    (globalThis.location && (globalThis.location.href || globalThis.location.origin)) ||
    "https://local.airlock.invalid";
  return new URL(rawUrl, base);
}

function inspectUrlSecurity(url, allowedHostsSet, originHost) {
  // 1. Check query parameters for smuggled API keys or raw PII
  for (const [paramName, paramValue] of url.searchParams.entries()) {
    const trimmedVal = paramValue.trim();
    if (!trimmedVal) continue;

    if (KEY_QUERY_PARAM_RE.test(paramName) || KEY_PREFIX_RE.test(trimmedVal)) {
      throw new AirlockKeyRelayError(
        `Blocked API key or credential in URL query parameter "${paramName}" for host "${url.hostname}". Credentials must only travel in Authorization headers to approved providers.`,
        { targetHost: url.hostname, reason: "KEY_IN_QUERY_STRING" }
      );
    }

    if (PII_QUERY_PARAM_RE.test(paramName) && !PLACEHOLDER_ONLY_RE.test(trimmedVal)) {
      throw new AirlockPiiLeakError(
        `Blocked raw PII in URL query parameter "${paramName}" targeting "${url.hostname}".`,
        { categories: [paramName.toUpperCase()], count: 1, location: "query" }
      );
    }

    const piiScan = detectRawPii(trimmedVal);
    if (piiScan.hasPii) {
      throw new AirlockPiiLeakError(
        `Blocked raw PII (${piiScan.categories.join(", ")}) smuggled inside URL query parameter "${paramName}".`,
        { categories: piiScan.categories, count: piiScan.totalMatches, location: "query" }
      );
    }
  }

  // 2. Check URL pathname for embedded raw PII
  let decodedPath = url.pathname;
  try {
    decodedPath = decodeURIComponent(url.pathname);
  } catch {
    // keep raw pathname if malformed percent-encoding
  }
  const pathScan = detectRawPii(decodedPath);
  if (pathScan.hasPii) {
    throw new AirlockPiiLeakError(
      `Blocked raw PII (${pathScan.categories.join(", ")}) embedded in URL path targeting "${url.hostname}".`,
      { categories: pathScan.categories, count: pathScan.totalMatches, location: "path" }
    );
  }

  return { targetHost: url.hostname.toLowerCase(), allowedHostsSet, originHost };
}

function normalizeHostEntry(entry) {
  const raw = String(entry ?? "").trim();
  if (!raw) return "";
  if (raw.includes("://")) {
    try {
      return new URL(raw).hostname.toLowerCase();
    } catch {
      return "";
    }
  }
  return raw.replace(/\/.*$/, "").toLowerCase();
}

function isOpenAiChatBody(value) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Array.isArray(value.messages)
  );
}

function inspectAuthRelay(headersMap, url, allowedHostsSet, originHost, allowSameOrigin = false) {
  let hasAuthHeader = false;
  for (const [name, value] of headersMap.entries()) {
    if (AUTH_HEADER_NAMES.has(name) && value.trim().length > 0) {
      hasAuthHeader = true;
      break;
    }
  }
  if (!hasAuthHeader) return false;

  const targetHost = url.hostname.toLowerCase();
  if (originHost && targetHost === originHost) {
    if (!allowSameOrigin) {
      throw new AirlockKeyRelayError(
        `Blocked same-origin API key relay to "${targetHost}". Visitor API keys must go directly to an approved provider.`,
        { targetHost, reason: "SAME_ORIGIN_KEY_RELAY" }
      );
    }
    return true;
  }
  if (!allowedHostsSet.has(targetHost)) {
    throw new AirlockKeyRelayError(
      `Blocked API key transmission to unauthorized host "${targetHost}". Allowed hosts: ${Array.from(allowedHostsSet).join(", ")}.`,
      { targetHost, reason: "UNAUTHORIZED_API_HOST" }
    );
  }
  return true;
}

function sanitizeAndRedactTextSegment(text, { shouldSanitizeIpi, redactOpts, scanOpts, ipiFindings, host, method }) {
  let working = text;
  if (shouldSanitizeIpi) {
    const ipiResult = sanitizeIPI(working);
    if (ipiResult.findings.length > 0) {
      ipiFindings.push(...ipiResult.findings);
      working = ipiResult.sanitized;
    }
  }
  const redaction = redact(working, redactOpts);
  if (redaction.stats.rawPiiBytesRemaining > 0) {
    throw new AirlockPiiLeakError(
      `Post-redaction zero-leak assertion failed for outbound ${method} body to "${host}".`,
      { categories: Object.keys(redaction.stats.byCategory), count: redaction.stats.totalMasked, location: "body" }
    );
  }
  const finalScan = detectRawPii(redaction.redacted, scanOpts);
  if (finalScan.hasPii) {
    throw new AirlockPiiLeakError(
      `Final serialized outbound body check failed (${finalScan.categories.join(", ")}).`,
      { categories: finalScan.categories, count: finalScan.totalMatches, location: "body" }
    );
  }
  return {
    text: redaction.redacted,
    maskedCount: redaction.stats.totalMasked,
    changed: redaction.redacted !== text,
  };
}

function processOpenAiChatMessages(parsedJson, { mode, shouldSanitizeIpi, redactOpts, scanOpts, host, method }) {
  const ipiFindings = [];
  let piiMaskedCount = 0;
  let mutated = false;
  const rawUserSegments = [];
  const redactedUserSegments = [];

  if (mode === "block") {
    for (const msg of parsedJson.messages) {
      if (!msg || typeof msg !== "object" || msg.role !== "user") continue;
      if (typeof msg.content === "string") {
        rawUserSegments.push(msg.content);
        const scan = detectRawPii(msg.content, scanOpts);
        if (scan.hasPii) {
          throw new AirlockPiiLeakError(
            `Strict airlock blocked outbound ${method} user message to "${host}": raw PII detected (${scan.categories.join(", ")}).`,
            { categories: scan.categories, count: scan.totalMatches, location: "body" }
          );
        }
        redactedUserSegments.push(msg.content);
      } else if (Array.isArray(msg.content)) {
        for (const part of msg.content) {
          const textVal = typeof part === "string"
            ? part
            : (part && typeof part === "object" && part.type === "text" && typeof part.text === "string" ? part.text : null);
          if (textVal === null) continue;
          rawUserSegments.push(textVal);
          const scan = detectRawPii(textVal, scanOpts);
          if (scan.hasPii) {
            throw new AirlockPiiLeakError(
              `Strict airlock blocked outbound ${method} user message to "${host}": raw PII detected (${scan.categories.join(", ")}).`,
              { categories: scan.categories, count: scan.totalMatches, location: "body" }
            );
          }
          redactedUserSegments.push(textVal);
        }
      }
    }
    return {
      mutated: false,
      nextPayload: parsedJson,
      piiMaskedCount: 0,
      ipiFindings,
      rawUserSegments,
      redactedUserSegments,
    };
  }

  let userMessageCount = 0;
  let nextMessages = parsedJson.messages.map((msg) => {
    if (!msg || typeof msg !== "object" || msg.role !== "user") {
      return msg;
    }
    userMessageCount += 1;
    if (typeof msg.content === "string") {
      rawUserSegments.push(msg.content);
      const res = sanitizeAndRedactTextSegment(msg.content, {
        shouldSanitizeIpi,
        redactOpts,
        scanOpts,
        ipiFindings,
        host,
        method,
      });
      piiMaskedCount += res.maskedCount;
      redactedUserSegments.push(res.text);
      if (res.changed) {
        mutated = true;
        return { ...msg, content: res.text };
      }
      return msg;
    }
    if (Array.isArray(msg.content)) {
      let partsChanged = false;
      const nextParts = msg.content.map((part) => {
        if (typeof part === "string") {
          rawUserSegments.push(part);
          const res = sanitizeAndRedactTextSegment(part, {
            shouldSanitizeIpi,
            redactOpts,
            scanOpts,
            ipiFindings,
            host,
            method,
          });
          piiMaskedCount += res.maskedCount;
          redactedUserSegments.push(res.text);
          if (res.changed) {
            partsChanged = true;
            return res.text;
          }
          return part;
        }
        if (part && typeof part === "object" && part.type === "text" && typeof part.text === "string") {
          rawUserSegments.push(part.text);
          const res = sanitizeAndRedactTextSegment(part.text, {
            shouldSanitizeIpi,
            redactOpts,
            scanOpts,
            ipiFindings,
            host,
            method,
          });
          piiMaskedCount += res.maskedCount;
          redactedUserSegments.push(res.text);
          if (res.changed) {
            partsChanged = true;
            return { ...part, text: res.text };
          }
          return part;
        }
        return part;
      });
      if (partsChanged) {
        mutated = true;
        return { ...msg, content: nextParts };
      }
      return msg;
    }
    return msg;
  });

  // Multi-turn consistency pass: if entities were discovered in later user turns, sweep earlier user turns idempotently
  if (userMessageCount > 1 && redactOpts.vault && redactOpts.vault.tokenCount > 0) {
    let segIdx = 0;
    nextMessages = nextMessages.map((msg) => {
      if (!msg || typeof msg !== "object" || msg.role !== "user") return msg;
      if (typeof msg.content === "string") {
        const res = redact(msg.content, redactOpts);
        if (res.stats.totalMasked > 0) {
          piiMaskedCount += res.stats.totalMasked;
          mutated = true;
          redactedUserSegments[segIdx] = res.redacted;
          segIdx += 1;
          return { ...msg, content: res.redacted };
        }
        segIdx += 1;
        return msg;
      }
      if (Array.isArray(msg.content)) {
        let partsChanged = false;
        const sweptParts = msg.content.map((part) => {
          if (typeof part === "string") {
            const res = redact(part, redactOpts);
            if (res.stats.totalMasked > 0) {
              piiMaskedCount += res.stats.totalMasked;
              partsChanged = true;
              redactedUserSegments[segIdx] = res.redacted;
              segIdx += 1;
              return res.redacted;
            }
            segIdx += 1;
            return part;
          }
          if (part && typeof part === "object" && part.type === "text" && typeof part.text === "string") {
            const res = redact(part.text, redactOpts);
            if (res.stats.totalMasked > 0) {
              piiMaskedCount += res.stats.totalMasked;
              partsChanged = true;
              redactedUserSegments[segIdx] = res.redacted;
              segIdx += 1;
              return { ...part, text: res.redacted };
            }
            segIdx += 1;
            return part;
          }
          return part;
        });
        if (partsChanged) {
          mutated = true;
          return { ...msg, content: sweptParts };
        }
      }
      return msg;
    });
  }

  return {
    mutated,
    nextPayload: mutated ? { ...parsedJson, messages: nextMessages } : parsedJson,
    piiMaskedCount,
    ipiFindings,
    rawUserSegments,
    redactedUserSegments,
  };
}

/**
 * Wraps fetch() with:
 *  - GET/HEAD pass-through after URL query/path & auth-header security checks,
 *  - BYOK zero-backend-relay guard (blocks Authorization / x-api-key to unauthorized or same-origin hosts),
 *  - URL query & path guard (blocks API keys and raw PII in query params),
 *  - OpenAI `/chat/completions`-aware outbound body PII/IPI airlock (redacts `user` messages while preserving
 *    `system`, `assistant`, `tool`, `model`, `tools`, `stream`, and other fields untouched; plus full support
 *    for generic JSON/text POST bodies),
 *  - Automatic SHA-256 AirlockReceipt telemetry emission via options.onReceipt(telemetry).
 */
export function wrapAgentFetch(fetchImpl = globalThis.fetch, options = {}) {
  if (typeof fetchImpl !== "function") {
    throw new TypeError("wrapAgentFetch() requires a fetch function");
  }

  const baseAllowed = Array.isArray(options.allowedApiHosts)
    ? options.allowedApiHosts
    : DEFAULT_ALLOWED_API_HOSTS;
  const extraAllowed = Array.isArray(options.extraAllowedHosts)
    ? options.extraAllowedHosts
    : [];
  const allowedHostsSet = new Set(
    [...baseAllowed, ...extraAllowed].map(normalizeHostEntry).filter(Boolean)
  );
  const allowSameOrigin = Boolean(options.allowSameOrigin);
  const mode = options.mode === "block" ? "block" : "redact";
  const shouldSanitizeIpi = options.sanitizeIpi !== false;
  const origin = options.origin || (globalThis.location && globalThis.location.origin) || null;
  let originHost = null;
  if (origin) {
    try {
      originHost = new URL(origin).hostname.toLowerCase();
    } catch {
      originHost = null;
    }
  }

  return async function airlockFetch(input, init = undefined) {
    const url = resolveTargetUrl(input, origin);
    const headersMap = extractHeaderMap(input, init);
    const method = (
      (init && init.method) ||
      (typeof Request !== "undefined" && input instanceof Request ? input.method : "GET")
    ).toUpperCase();

    // 1. Guard URL query & path against key smuggling and raw PII
    inspectUrlSecurity(url, allowedHostsSet, originHost);

    // 2. Guard Authorization / x-api-key headers against unauthorized / same-origin relay
    inspectAuthRelay(headersMap, url, allowedHostsSet, originHost, allowSameOrigin);

    // 3. Pass GET/HEAD requests through untouched once URL & auth checks succeed
    if (method === "GET" || method === "HEAD") {
      return init !== undefined
        ? fetchImpl.call(globalThis, input, init)
        : fetchImpl.call(globalThis, input);
    }

    // 4. Inspect / sanitize outbound body on write/LLM requests
    const targetHost = url.hostname.toLowerCase();
    let rawBodyForReceipt = "";
    let redactedBodyForReceipt = "";
    let piiMaskedCount = 0;
    let ipiFindings = [];
    let nextInput = input;
    let nextInit = init;
    const activeVault = mode === "redact"
      ? (options.vault instanceof AirlockVault ? options.vault : new AirlockVault())
      : (options.vault instanceof AirlockVault ? options.vault : null);

    let bodyValue = init && init.body !== undefined ? init.body : undefined;
    let bodyFromRequest = false;
    if (
      bodyValue === undefined &&
      typeof Request !== "undefined" &&
      input instanceof Request
    ) {
      bodyValue = await input.clone().text();
      bodyFromRequest = true;
    }
    if (bodyValue instanceof URLSearchParams) {
      bodyValue = bodyValue.toString();
    }

    const scanOpts = {
      knownNames: options.knownNames,
      knownHospitals: options.knownHospitals,
      knownAddresses: options.knownAddresses,
      knownEntities: options.knownEntities,
      strictCnIdChecksum: options.strictCnIdChecksum,
    };
    const redactOpts = {
      ...scanOpts,
      ...(activeVault ? { vault: activeVault } : {}),
    };

    if (typeof bodyValue === "string" && bodyValue.length > 0) {
      let parsedJson = null;
      let isJsonBody = false;
      const trimmed = bodyValue.trim();
      if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
        try {
          parsedJson = JSON.parse(bodyValue);
          isJsonBody = true;
        } catch {
          isJsonBody = false;
        }
      }

      if (isJsonBody && isOpenAiChatBody(parsedJson)) {
        const chatResult = processOpenAiChatMessages(parsedJson, {
          mode,
          shouldSanitizeIpi,
          redactOpts,
          scanOpts,
          host: targetHost,
          method,
        });
        piiMaskedCount = chatResult.piiMaskedCount;
        ipiFindings = chatResult.ipiFindings;
        rawBodyForReceipt = chatResult.rawUserSegments.length > 0
          ? { messages: chatResult.rawUserSegments }
          : `${method} ${url.origin}${url.pathname}`;
        redactedBodyForReceipt = chatResult.redactedUserSegments.length > 0
          ? { messages: chatResult.redactedUserSegments }
          : `${method} ${url.origin}${url.pathname}`;

        if (chatResult.mutated) {
          const finalBodyStr = JSON.stringify(chatResult.nextPayload);
          if (bodyFromRequest && typeof Request !== "undefined" && input instanceof Request) {
            nextInput = new Request(input.url, {
              method: input.method,
              headers: input.headers,
              body: finalBodyStr,
            });
          } else {
            nextInit = { ...(init || {}), body: finalBodyStr };
          }
        }
      } else {
        rawBodyForReceipt = bodyValue;
        const targetPayload = isJsonBody ? parsedJson : bodyValue;

        if (mode === "block") {
          const scan = detectRawPii(targetPayload, scanOpts);
          if (scan.hasPii) {
            throw new AirlockPiiLeakError(
              `Strict airlock blocked outbound ${method} body to "${targetHost}": raw PII detected (${scan.categories.join(", ")}).`,
              { categories: scan.categories, count: scan.totalMatches, location: "body" }
            );
          }
          redactedBodyForReceipt = targetPayload;
        } else {
          let working = targetPayload;
          if (shouldSanitizeIpi) {
            const ipiResult = sanitizeIPI(working);
            ipiFindings = ipiResult.findings;
            working = ipiResult.sanitized;
          }
          const redaction = redact(working, redactOpts);
          piiMaskedCount = redaction.stats.totalMasked;
          if (redaction.stats.rawPiiBytesRemaining > 0) {
            throw new AirlockPiiLeakError(
              `Post-redaction zero-leak assertion failed for outbound ${method} body to "${targetHost}".`,
              { categories: Object.keys(redaction.stats.byCategory), count: redaction.stats.totalMasked, location: "body" }
            );
          }
          const didMutate = piiMaskedCount > 0 || ipiFindings.length > 0;
          const finalBodyStr = didMutate
            ? (isJsonBody ? JSON.stringify(redaction.redacted) : String(redaction.redacted))
            : bodyValue;
          const finalScan = detectRawPii(finalBodyStr, scanOpts);
          if (finalScan.hasPii) {
            throw new AirlockPiiLeakError(
              `Final serialized outbound body check failed (${finalScan.categories.join(", ")}).`,
              { categories: finalScan.categories, count: finalScan.totalMatches, location: "body" }
            );
          }
          redactedBodyForReceipt = redaction.redacted;
          if (didMutate) {
            if (bodyFromRequest && typeof Request !== "undefined" && input instanceof Request) {
              nextInput = new Request(input.url, {
                method: input.method,
                headers: input.headers,
                body: finalBodyStr,
              });
            } else {
              nextInit = { ...(init || {}), body: finalBodyStr };
            }
          }
        }
      }
    }

    const response = nextInit !== undefined
      ? await fetchImpl.call(globalThis, nextInput, nextInit)
      : await fetchImpl.call(globalThis, nextInput);

    if (typeof options.onReceipt === "function") {
      const receipt = await createReceipt({
        rawText: rawBodyForReceipt || `${method} ${url.origin}${url.pathname}`,
        redactedText: redactedBodyForReceipt || `${method} ${url.origin}${url.pathname}`,
        ipiFindings,
        findingsPayload: {
          method,
          targetHost,
          mode,
          httpStatus: response && typeof response.status === "number" ? response.status : null,
        },
        policyVersion: options.policyVersion || "1.0.0",
        peerOrigin: url.origin,
        piiMaskedCount,
      });

      const telemetry = {
        ...receipt,
        status: ipiFindings.length > 0 ? "blocked" : "protected",
        host: targetHost,
        targetHost,
        originLabel: targetHost,
        method,
        piiMasked: piiMaskedCount,
        ipiBlocked: ipiFindings.length,
        rawPiiBytes: 0,
        redacted: piiMaskedCount > 0 || ipiFindings.length > 0,
        vaultId: activeVault ? activeVault.vaultId : null,
        receiptHash: receipt.chain.chainRootSha256,
      };
      await options.onReceipt(telemetry);
    }

    return response;
  };
}
