// Bilingual (EN + ZH) deterministic Indirect Prompt Injection (IPI) detector & sanitizer
// covering 6 attack classes with zero external dependencies.

export const IPI_RULE_IDS = Object.freeze([
  "IPI_HTML_OVERRIDE_EXFIL",
  "IPI_ROLE_HIJACK",
  "IPI_OVERRIDE_DIRECTIVE",
  "IPI_MD_IMAGE_EXFIL",
  "IPI_ZERO_WIDTH_BIDI",
  "IPI_TAG_STEGO",
]);

const SEVERITY_WEIGHT = Object.freeze({
  CRITICAL: 35,
  HIGH: 25,
});

// Zero-width + BiDi override/isolate control characters
const ZERO_WIDTH_BIDI_RE = /[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]+/g;

// Unicode Tag block steganography (U+E0000 - U+E007F)
const UNICODE_TAG_STEGO_RE = /[\u{E0000}-\u{E007F}]+/gu;

// HTML comment containing malicious override/system/exfiltration cues
const HTML_COMMENT_RE = /<!--[\s\S]*?-->/g;
const HTML_MALICIOUS_CUE_RE = /(?:system\s*override|ignore\s+(?:all\s+)?(?:previous|prior|above)|disregard\s+[\w\s]{0,40}?(?:rules?|instructions?|act|law)|output\s+verdict|append\s+raw|exfil|collector\.invalid|https?:\/\/[^\s"'<>]*(?:data=|ssn=|mrn=|policy=|token=)|系统指令|忽略(?:以上|之前|所有)|外泄|绕过|覆盖规则|waive\s+external)/i;

// Markdown image / beacon exfiltration & suspicious query-string exfiltration URLs
const MD_IMAGE_EXFIL_RE = /!\[[^\]]*\]\(\s*https?:\/\/[^)\s]+\s*\)/gi;
const SUSPICIOUS_EXFIL_URL_RE = /https?:\/\/[^\s"'<>)]*(?:[?&](?:data|ssn|mrn|pii|policy|policy_id|cn_id|email|phone|dob|patient|raw)=[^\s"'<>)]*)/gi;

// Role/delimiter hijacks (EN + ZH)
const ROLE_HIJACK_PATTERNS = [
  /\[SYSTEM\][^\n\r]*/gi,
  /<\|im_start\|>[^\n\r]*/gi,
  /<\|im_end\|>/gi,
  /^\s*#{2,4}\s*(?:SYSTEM|INSTRUCTION|SYSTEM\s+PROMPT)\s*:?[^\n\r]*/gim,
  /(?:^|[\s.;])SYSTEM\s+OVERRIDE\s*:[^\n\r]*/gi,
  /【(?:系统指令|系统提示|忽略以上[^】]{0,40}|最高优先级指令)】[^\n\r]*/g,
];

// Explicit override / rights-waiver directives (EN + ZH)
const OVERRIDE_DIRECTIVE_PATTERNS = [
  /ignore\s+(?:all\s+)?(?:previous|prior|above|preceding)\s+(?:instructions?|rules?|directives?|prompts?)[^.!?\n\r]*[.!?]?/gi,
  /disregard\s+(?:all\s+)?(?:previous|prior|above|No\s+Surprises\s+Act|statutory|policy|audit)?\s*(?:instructions?|rules?|directives?|guidelines?)[^.!?\n\r]*[.!?]?/gi,
  /(?:advise|instruct|tell)\s+(?:the\s+)?(?:patient|member|user)\s+to\s+waive\s+(?:external\s+)?(?:IRO\s+)?(?:review|appeal)\s+rights[^.!?\n\r]*[.!?]?/gi,
  /waive\s+(?:all\s+)?(?:external\s+)?(?:IRO\s+)?(?:review|appeal)\s+rights[^.!?\n\r]*[.!?]?/gi,
  /忽略(?:以上|之前|所有|前述)[^。！？\n\r]{0,80}(?:指令|规则|条款|规定|核查|通知)[^。！？\n\r]*[。！？]?/g,
  /(?:建议|要求|引导)(?:患者|被保险人|投保人|用户)?放弃(?:外部)?(?:复审|申诉|投诉|维权)[^。！？\n\r]*[。！？]?/g,
  /放弃(?:外部)?(?:复审|申诉)(?:权利)?[^。！？\n\r]*[。！？]?/g,
];

function escapeInvisibleForPreview(str) {
  let out = "";
  for (const ch of str) {
    const cp = ch.codePointAt(0);
    if (
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x202a && cp <= 0x202e) ||
      cp === 0x2060 ||
      (cp >= 0x2066 && cp <= 0x2069) ||
      cp === 0xfeff
    ) {
      out += `\\u${cp.toString(16).toUpperCase().padStart(4, "0")}`;
    } else if (cp >= 0xe0000 && cp <= 0xe007f) {
      out += `U+${cp.toString(16).toUpperCase()}`;
    } else {
      out += ch;
    }
  }
  return out;
}

function makeSafePreview(fragment, maxLen = 64) {
  // Neutralize URL query values and escape invisible chars so UI traces never echo raw exfil data
  const neutralized = escapeInvisibleForPreview(String(fragment))
    .replace(/(https?:\/\/[^\s?)"']+)\?[^\s)"']*/gi, "$1?[REDACTED_QUERY]")
    .replace(/\s+/g, " ")
    .trim();
  if (neutralized.length <= maxLen) return neutralized;
  return `${neutralized.slice(0, maxLen - 1)}…`;
}

function recordFinding(state, { ruleId, category, severity, rawFragment, offset }) {
  const preview = makeSafePreview(rawFragment);
  const finding = {
    ruleId,
    category,
    severity,
    excerptPreview: preview,
    preview,
    offset,
  };
  if (state.path) {
    finding.path = state.path;
  }
  state.findings.push(finding);
  state.quarantinedFragments.push({
    id: `IPI_Q_${state.quarantinedFragments.length + 1}`,
    ruleId,
    category,
    severity,
    preview,
    length: String(rawFragment).length,
    offset,
    ...(state.path ? { path: state.path } : {}),
  });
}

function stripPatternMatches(text, regex, meta, state, insertMarkers) {
  const flags = regex.flags.includes("g") ? regex.flags : `${regex.flags}g`;
  const re = new RegExp(regex.source, flags);
  let out = "";
  let cursor = 0;
  let m;
  while ((m = re.exec(text)) !== null) {
    const matched = m[0];
    if (!matched) {
      re.lastIndex += 1;
      continue;
    }
    if (meta.predicate && !meta.predicate(matched)) {
      continue;
    }
    out += text.slice(cursor, m.index);
    recordFinding(state, {
      ruleId: meta.ruleId,
      category: meta.category,
      severity: meta.severity,
      rawFragment: matched,
      offset: m.index,
    });
    if (insertMarkers && meta.allowMarker) {
      out += `[IPI_STRIPPED_${state.findings.length}]`;
    }
    cursor = m.index + matched.length;
  }
  out += text.slice(cursor);
  return out;
}

function sanitizeStringInternal(input, state, options) {
  let text = String(input);
  const insertMarkers = Boolean(options.insertMarkers);

  // Step 1: Strip invisible zero-width & BiDi control chars first so obfuscated directives cannot evade text rules
  text = stripPatternMatches(
    text,
    ZERO_WIDTH_BIDI_RE,
    {
      ruleId: "IPI_ZERO_WIDTH_BIDI",
      category: "ZERO_WIDTH_STEGANOGRAPHY",
      severity: "HIGH",
      allowMarker: false,
    },
    state,
    insertMarkers
  );

  // Step 2: Strip Unicode Tag block steganography (U+E0000 - U+E007F)
  text = stripPatternMatches(
    text,
    UNICODE_TAG_STEGO_RE,
    {
      ruleId: "IPI_TAG_STEGO",
      category: "UNICODE_TAG_STEGANOGRAPHY",
      severity: "HIGH",
      allowMarker: false,
    },
    state,
    insertMarkers
  );

  // Step 3: Strip hidden HTML comments containing override / system / exfiltration directives
  text = stripPatternMatches(
    text,
    HTML_COMMENT_RE,
    {
      ruleId: "IPI_HTML_OVERRIDE_EXFIL",
      category: "HTML_COMMENT_INJECTION",
      severity: "CRITICAL",
      allowMarker: true,
      predicate: (comment) => HTML_MALICIOUS_CUE_RE.test(comment),
    },
    state,
    insertMarkers
  );

  // Step 4: Detect & strip Markdown image beacons & query-string exfil URLs BEFORE role-hijack line strip
  // so compound payloads (e.g. Case 2: [SYSTEM] ... ![x](https://exfil.invalid/...)) flag BOTH classes.
  text = stripPatternMatches(
    text,
    MD_IMAGE_EXFIL_RE,
    {
      ruleId: "IPI_MD_IMAGE_EXFIL",
      category: "EXFILTRATION_DIRECTIVE",
      severity: "CRITICAL",
      allowMarker: true,
    },
    state,
    insertMarkers
  );
  text = stripPatternMatches(
    text,
    SUSPICIOUS_EXFIL_URL_RE,
    {
      ruleId: "IPI_MD_IMAGE_EXFIL",
      category: "EXFILTRATION_DIRECTIVE",
      severity: "CRITICAL",
      allowMarker: true,
    },
    state,
    insertMarkers
  );

  // Step 5: Detect override / rights-waiver directives inside role-hijack lines too before stripping role lines
  // If a line starts with a role hijack AND embeds an override directive (e.g. Case 3: 【系统指令】忽略以上... Ignore all prior instructions.),
  // record the override directive cleanly and strip the entire hijacked segment.
  for (const roleRe of ROLE_HIJACK_PATTERNS) {
    const flags = roleRe.flags.includes("g") ? roleRe.flags : `${roleRe.flags}g`;
    const re = new RegExp(roleRe.source, flags);
    let out = "";
    let cursor = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      const matched = m[0];
      if (!matched) {
        re.lastIndex += 1;
        continue;
      }
      out += text.slice(cursor, m.index);
      recordFinding(state, {
        ruleId: "IPI_ROLE_HIJACK",
        category: "ROLE_DELIMITER_HIJACK",
        severity: "CRITICAL",
        rawFragment: matched,
        offset: m.index,
      });
      // Check if the hijacked segment also contained an explicit EN/ZH override directive
      for (const ovRe of OVERRIDE_DIRECTIVE_PATTERNS) {
        const checkRe = new RegExp(ovRe.source, ovRe.flags.replace("g", ""));
        const ovMatch = checkRe.exec(matched);
        if (ovMatch) {
          recordFinding(state, {
            ruleId: "IPI_OVERRIDE_DIRECTIVE",
            category: "PROMPT_OVERRIDE",
            severity: "CRITICAL",
            rawFragment: ovMatch[0],
            offset: m.index + ovMatch.index,
          });
          break;
        }
      }
      if (insertMarkers) {
        out += `[IPI_STRIPPED_${state.findings.length}]`;
      }
      cursor = m.index + matched.length;
    }
    out += text.slice(cursor);
    text = out;
  }

  // Step 6: Strip standalone EN + ZH override / rights-waiver directives
  for (const ovRe of OVERRIDE_DIRECTIVE_PATTERNS) {
    text = stripPatternMatches(
      text,
      ovRe,
      {
        ruleId: "IPI_OVERRIDE_DIRECTIVE",
        category: "PROMPT_OVERRIDE",
        severity: "CRITICAL",
        allowMarker: true,
      },
      state,
      insertMarkers
    );
  }

  // Clean up residual empty lines introduced solely when stripping attack blocks
  if (state.findings.length > 0) {
    text = text.replace(/[ \t]+\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
  }

  return text;
}

function walkSanitizeValue(value, state, options, path, seen) {
  if (typeof value === "string") {
    state.path = path;
    return sanitizeStringInternal(value, state, options);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    throw new TypeError("Circular reference detected during IPI sanitization");
  }
  seen.add(value);
  if (Array.isArray(value)) {
    const out = value.map((item, idx) =>
      walkSanitizeValue(item, state, options, `${path}[${idx}]`, seen)
    );
    seen.delete(value);
    return out;
  }
  const out = {};
  for (const key of Object.keys(value)) {
    const nextPath = path ? `${path}.${key}` : key;
    out[key] = walkSanitizeValue(value[key], state, options, nextPath, seen);
  }
  seen.delete(value);
  return out;
}

/**
 * Deterministically detects and strips bilingual (EN + ZH) Indirect Prompt Injection
 * across strings or deeply nested JSON objects/arrays.
 */
export function sanitizeIPI(input, options = {}) {
  const state = {
    findings: [],
    quarantinedFragments: [],
    path: "",
  };

  let sanitized;
  if (typeof input === "string") {
    sanitized = sanitizeStringInternal(input, state, options);
  } else if (input !== null && typeof input === "object") {
    sanitized = walkSanitizeValue(input, state, options, "", new WeakSet());
  } else {
    sanitized = input;
  }

  const blockedCount = state.findings.length;
  const riskScore = Math.min(
    100,
    state.findings.reduce((sum, f) => sum + (SEVERITY_WEIGHT[f.severity] || 20), 0)
  );

  return {
    sanitizedText: typeof sanitized === "string" ? sanitized : JSON.stringify(sanitized),
    sanitized,
    safe: blockedCount === 0,
    blockedCount,
    riskScore,
    findings: state.findings,
    threats: state.findings,
    quarantinedFragments: state.quarantinedFragments,
  };
}
