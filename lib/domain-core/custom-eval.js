/**
 * Pure DOM-free deterministic custom document parser & claim evaluation engine.
 * Parses pasted US (English) and CN (Chinese) EOBs, claim denials, and policy excerpts
 * into exact integer-cent figures, statutory deadlines, compliance flags, and zero-PII
 * Origin 2 peer queries without floating-point drift or external dependencies.
 */

import {
  diffIsoDays,
  getDefaultAuditDate,
  isValidIsoDate,
  shiftIsoDate,
} from "./cases.js";
import { CLAIM_TYPES, checkAppealDeadline } from "./deadline-engine.js";
import { centsToAmount, formatCents, mulBpsExact } from "./policy-math.js";
import {
  DISCLAIMER,
  JURISDICTION_CODES,
  evaluateCnShortTermMarketingCompliance,
  getStatutoryRuleById,
} from "./statutory-corpus.js";

const MAX_SAFE_CLAIM_CENTS = 100_000_000_000_00n; // 100 billion currency units

const CN_DETECT_RE =
  /[¥￥]|人民币|\b(?:CNY|RMB)\b|医保|免赔额|银保监|金融监管|保司|理赔|保单|院外特药|统筹|保险法|拒赔|等待期|续保|医疗总费用|总费用|账单总额/;

const MONTH_NAME_MAP = Object.freeze({
  jan: 1,
  january: 1,
  feb: 2,
  february: 2,
  mar: 3,
  march: 3,
  apr: 4,
  april: 4,
  may: 5,
  jun: 6,
  june: 6,
  jul: 7,
  july: 7,
  aug: 8,
  august: 8,
  sep: 9,
  sept: 9,
  september: 9,
  oct: 10,
  october: 10,
  nov: 11,
  november: 11,
  dec: 12,
  december: 12,
});

/**
 * Parses a decimal currency number or formatted string (e.g. "$9,000.50", "¥50,000", "5万")
 * into exact non-negative integer cents with zero IEEE-754 float drift.
 * Returns null if invalid or negative.
 *
 * @param {unknown} input
 * @returns {number | null}
 */
export function parseAmountToCents(input) {
  if (typeof input === "number") {
    if (!Number.isFinite(input) || input < 0) return null;
    return parseAmountToCents(input.toFixed(2));
  }
  if (typeof input !== "string") return null;

  let cleaned = input.trim();
  if (!cleaned) return null;

  // Reject negative numbers explicitly
  if (cleaned.startsWith("-") || cleaned.startsWith("−")) return null;

  cleaned = cleaned
    .replace(/^(?:US\$|USD|CNY|RMB|人民币|\$|¥|￥)\s*/i, "")
    .replace(/\s*(?:美元|元|圆|块|USD|CNY|RMB)$/i, "")
    .trim();

  let wanShift = 0;
  if (cleaned.endsWith("万")) {
    wanShift = 4;
    cleaned = cleaned.slice(0, -1).trim();
  }

  cleaned = cleaned.replace(/,/g, "");
  const match = /^(\d+)(?:\.(\d+))?$/.exec(cleaned);
  if (!match) return null;

  const wholePart = match[1];
  const fracPart = match[2] || "";
  const digits = `${wholePart}${fracPart}`;
  const shift = 2 + wanShift - fracPart.length;

  let centsBig;
  if (shift >= 0) {
    centsBig = BigInt(digits) * (10n ** BigInt(shift));
  } else {
    const divisor = 10n ** BigInt(-shift);
    centsBig = (BigInt(digits) + divisor / 2n) / divisor;
  }

  if (centsBig < 0n || centsBig > MAX_SAFE_CLAIM_CENTS) return null;
  return Number(centsBig);
}

/**
 * Parses a percentage number or string (e.g. "20", "20%", 15.5) into exact integer
 * basis points (0..10000; 20% -> 2000 bps). Returns null if invalid.
 *
 * @param {unknown} input
 * @returns {number | null}
 */
export function parsePctToBps(input) {
  if (typeof input === "number") {
    if (!Number.isFinite(input) || input < 0 || input > 100) return null;
    return parsePctToBps(input.toFixed(2));
  }
  if (typeof input !== "string") return null;
  const cleaned = input.trim().replace(/%$/, "").trim();
  const match = /^(\d{1,3})(?:\.(\d+))?$/.exec(cleaned);
  if (!match) return null;

  const whole = match[1];
  const frac = match[2] || "";
  const digits = `${whole}${frac}`;
  const shift = 2 - frac.length;

  let bpsBig;
  if (shift >= 0) {
    bpsBig = BigInt(digits) * (10n ** BigInt(shift));
  } else {
    const divisor = 10n ** BigInt(-shift);
    bpsBig = (BigInt(digits) + divisor / 2n) / divisor;
  }

  if (bpsBig < 0n || bpsBig > 10_000n) return null;
  return Number(bpsBig);
}

function isPrecededByOon(text, index) {
  const prefix = text.slice(Math.max(0, index - 24), index);
  return /(?:out-of-network|out\s+of\s+network|\boon)\s*$/i.test(prefix);
}

function isPrecededByCoverageCap(text, index) {
  const prefix = text.slice(Math.max(0, index - 16), index);
  return /(?:终身限额|年度限额|限额|保额|封顶|lifetime\s+(?:limit|max)|annual\s+max|oop\s+max|out-of-pocket\s+max)\s*[:：]?\s*$/i.test(
    prefix,
  );
}

/**
 * Searches for a labeled currency amount where the label precedes the number on the same clause.
 */
function matchLabelThenAmount(text, labelRegex, { skipOon = false } = {}) {
  const rx = new RegExp(labelRegex.source, "gi");
  const gapAndAmountRe =
    /^([^0-9$\u00A5\uFFE5\n\r,;，；。|]{0,36}?)(?:[:：=\s为是共计]+)?(?:(?:US\$|USD|CNY|RMB|人民币|\$|¥|￥)\s*)?(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d+))?(\s*万)?(?:\s*(?:元|圆|美元|USD|CNY|RMB))?(?!(?:\d|[-/]\d)|\s*(?:%|天|日|年|岁|个月|条|号|(?:days?|years?|months?|hours?|hrs?|CFR|U\.S\.C\.|USC)\b))/i;

  let m;
  while ((m = rx.exec(text)) !== null) {
    if (skipOon && isPrecededByOon(text, m.index)) continue;
    const afterIndex = m.index + m[0].length;
    const slice = text.slice(afterIndex, afterIndex + 72);
    const amtMatch = gapAndAmountRe.exec(slice);
    if (!amtMatch) continue;

    // Require either a currency symbol/suffix OR a separator after the label so words like "Total" don't grab unrelated tokens
    const rawNum = `${amtMatch[2]}${amtMatch[3] ? `.${amtMatch[3]}` : ""}${amtMatch[4] ? "万" : ""}`;
    const cents = parseAmountToCents(rawNum);
    if (cents !== null) {
      return cents;
    }
  }
  return null;
}

/**
 * Searches for a currency amount immediately followed by its label (e.g. "$9,000 ER bill", "¥20,000 医保统筹").
 */
function matchAmountThenLabel(text, labelSuffixRegex, { skipOon = false } = {}) {
  const amountRe =
    /(?:(?:US\$|USD|CNY|RMB|人民币|\$|¥|￥)\s*(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d+))?(\s*万)?(?:\s*(?:元|圆|美元))?|(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d+))?(\s*万)?\s*(?:元|圆|美元|USD|CNY|RMB))/gi;

  let m;
  while ((m = amountRe.exec(text)) !== null) {
    const numStr = m[1]
      ? `${m[1]}${m[2] ? `.${m[2]}` : ""}${m[3] ? "万" : ""}`
      : `${m[4]}${m[5] ? `.${m[5]}` : ""}${m[6] ? "万" : ""}`;
    const afterIndex = m.index + m[0].length;
    const tail = text.slice(afterIndex, afterIndex + 40);
    // Do not cross clause delimiters between amount and label
    const clause = tail.split(/[\n\r,;，；。|]/)[0] || "";
    const labelMatch = labelSuffixRegex.exec(clause);
    if (!labelMatch) continue;
    if (labelMatch.index > 16) continue;
    if (/[0-9$\u00A5\uFFE5]/.test(clause.slice(0, labelMatch.index))) continue;
    if (skipOon && /(?:out-of-network|\boon\b)/i.test(clause.slice(0, labelMatch.index + labelMatch[0].length))) {
      continue;
    }

    const cents = parseAmountToCents(numStr);
    if (cents !== null) {
      return cents;
    }
  }
  return null;
}

/**
 * Extracts the largest explicit currency amount in rawText (ignoring policy coverage caps).
 */
function findLargestCurrencyAmountCents(text) {
  const currencyAmountRe =
    /(?:(?:US\$|USD|CNY|RMB|人民币|\$|¥|￥)\s*(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d+))?(\s*万)?|(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d+))?(\s*万)?\s*(?:元|圆|美元|USD|CNY|RMB))/gi;

  let maxCents = null;
  let m;
  while ((m = currencyAmountRe.exec(text)) !== null) {
    if (isPrecededByCoverageCap(text, m.index)) continue;
    const numStr = m[1]
      ? `${m[1]}${m[2] ? `.${m[2]}` : ""}${m[3] ? "万" : ""}`
      : `${m[4]}${m[5] ? `.${m[5]}` : ""}${m[6] ? "万" : ""}`;
    const cents = parseAmountToCents(numStr);
    if (cents !== null && (maxCents === null || cents > maxCents)) {
      maxCents = cents;
    }
  }
  return maxCents;
}

/**
 * Extracts deductible from inline remaining phrases on a deductible line
 * (e.g. "In-Network Deductible: $1,000.00 ($400.00 met YTD; $600.00 remaining)").
 */
function matchRemainingOnDeductibleLine(text) {
  const lines = text.split(/\r?\n/);
  for (const line of lines) {
    if (!/deductible/i.test(line)) continue;
    if (/\boon\s+deductible\b|out-of-network\s+deductible/i.test(line) && !/in-network/i.test(line)) {
      continue;
    }
    const remMatch =
      /(?:US\$|USD|\$|¥|￥)\s*(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d{1,2}))?\s+remaining\b/i.exec(line);
    if (remMatch) {
      const cents = parseAmountToCents(`${remMatch[1]}${remMatch[2] ? `.${remMatch[2]}` : ""}`);
      if (cents !== null) return cents;
    }
  }
  return null;
}

/**
 * Extracts coinsurance percentage into exact integer basis points (e.g. 20% -> 2000).
 */
function extractCoinsuranceBps(text) {
  const pctAfterRe = /^([^0-9\n\r,;，；。|]{0,24}?)(?:[:：=\s为是]+)?(\d{1,3}(?:\.\d{1,2})?)\s*%/;

  const tiers = [
    { re: /(?:in-network\s+coinsurance|\bin\s+coins(?:urance)?\b)/gi, skipOon: false },
    { re: /(?:coinsurance|\bcoins\.?\b|共保(?:比例)?|自付比例)/gi, skipOon: true },
  ];

  for (const tier of tiers) {
    const rx = new RegExp(tier.re.source, "gi");
    let m;
    while ((m = rx.exec(text)) !== null) {
      if (tier.skipOon && isPrecededByOon(text, m.index)) continue;
      const tail = text.slice(m.index + m[0].length, m.index + m[0].length + 40);
      const pm = pctAfterRe.exec(tail);
      if (!pm) continue;
      const bps = parsePctToBps(pm[2]);
      if (bps !== null) return bps;
    }
  }

  // Amount-before-label percentage (e.g. "20% coins", "20% coinsurance", "20% 自付")
  const pctBeforeRe =
    /(\d{1,3}(?:\.\d{1,2})?)\s*%\s*(?:in-network\s+)?(?:coinsurance|\bcoins\.?\b|共保|自付)/gi;
  let pm;
  while ((pm = pctBeforeRe.exec(text)) !== null) {
    if (isPrecededByOon(text, pm.index)) continue;
    const bps = parsePctToBps(pm[1]);
    if (bps !== null) return bps;
  }

  return null;
}

/**
 * Extracts ISO / US / CN determination date from labeled fields, never grabbing DOB.
 */
function extractDeterminationDate(text, effectiveAuditDate) {
  const labelTiers = [
    /(?:adverse\s+(?:benefit\s+)?)?determination\s+date|eob\s+date|denial\s+date|拒赔日期|理赔申请日期|申请日期|核赔日期/gi,
    /date\s+of\s+(?:adverse\s+)?(?:determination|denial|eob|notice|claim)|claim\s+(?:date|filed)|filing\s+date|notice\s+date|理赔日期|出险日期/gi,
  ];

  const datePatterns = [
    // ISO / YYYY-MM-DD / YYYY/MM/DD / YYYY.MM.DD
    {
      re: /^[:：\s为是-]{0,10}(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?!\d)/,
      toIso: (m) =>
        `${m[1]}-${String(Number(m[2])).padStart(2, "0")}-${String(Number(m[3])).padStart(2, "0")}`,
    },
    // CN: YYYY年M月D日
    {
      re: /^[:：\s为是-]{0,10}(\d{4})\s*年\s*(\d{1,2})\s*月\s*(\d{1,2})\s*日?/,
      toIso: (m) =>
        `${m[1]}-${String(Number(m[2])).padStart(2, "0")}-${String(Number(m[3])).padStart(2, "0")}`,
    },
    // US numeric: MM/DD/YYYY or MM-DD-YYYY
    {
      re: /^[:：\s为是-]{0,10}(\d{1,2})[/-](\d{1,2})[/-](\d{4})(?!\d)/,
      toIso: (m) =>
        `${m[3]}-${String(Number(m[1])).padStart(2, "0")}-${String(Number(m[2])).padStart(2, "0")}`,
    },
    // US Month Name: Dec 15, 2026
    {
      re: /^[:：\s为是-]{0,10}(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?\s+(\d{1,2}),?\s+(\d{4})(?!\d)/i,
      toIso: (m) => {
        const month = MONTH_NAME_MAP[m[1].toLowerCase()];
        if (!month) return null;
        return `${m[3]}-${String(month).padStart(2, "0")}-${String(Number(m[2])).padStart(2, "0")}`;
      },
    },
  ];

  for (const labelRe of labelTiers) {
    const rx = new RegExp(labelRe.source, "gi");
    let m;
    while ((m = rx.exec(text)) !== null) {
      const tail = text.slice(m.index + m[0].length, m.index + m[0].length + 40);
      for (const dp of datePatterns) {
        const dm = dp.re.exec(tail);
        if (!dm) continue;
        const iso = dp.toIso(dm);
        if (iso && isValidIsoDate(iso)) {
          return {
            determinationDate: iso,
            dateInferred: false,
          };
        }
      }
    }
  }

  return {
    determinationDate: shiftIsoDate(effectiveAuditDate, -10),
    dateInferred: true,
  };
}

function extractPolicyDay(text) {
  const patterns = [
    /policy\s+day\s*[:：#]?\s*(\d{1,3})\b/i,
    /\bday\s+(\d{1,3})\s*(?:of\s+(?:policy|365)|\/\s*365)\b/i,
    /保单第\s*(\d{1,3})\s*[天日]/,
    /(?:投保|生效)后?第\s*(\d{1,3})\s*[天日]/,
  ];
  for (const re of patterns) {
    const m = re.exec(text);
    if (!m) continue;
    const day = Number.parseInt(m[1], 10);
    if (Number.isInteger(day) && day >= 1 && day <= 365) {
      return day;
    }
  }
  return null;
}

function extractWaitingPeriodDays(text) {
  const patterns = [
    /waiting\s+period\s*[:：]?\s*(\d{1,3})\s*(?:days?|d\b)?/i,
    /(\d{1,3})[\s-]*day\s+waiting\s+period/i,
    /等待期\s*(?:为|是|:|：)?\s*(\d{1,3})\s*[天日]?/,
    /(\d{1,3})\s*[天日]\s*等待期/,
  ];
  for (const re of patterns) {
    const m = re.exec(text);
    if (!m) continue;
    const days = Number.parseInt(m[1], 10);
    if (Number.isInteger(days) && days >= 1 && days <= 365) {
      return days;
    }
  }
  return null;
}

function extractPolicyTermDays(text) {
  const yearMatch = /(?:保险期间|保障期间|保单期间|policy\s+term)\s*[:：为是]?\s*(\d{1,2})\s*(?:年|years?)/i.exec(
    text,
  );
  if (yearMatch) {
    const years = Number.parseInt(yearMatch[1], 10);
    if (Number.isInteger(years) && years >= 1 && years <= 50) {
      return years * 365;
    }
  }
  const dayMatch = /(?:保险期间|保障期间|保单期间|policy\s+term)\s*[:：为是]?\s*(\d{1,4})\s*(?:天|日|days?)/i.exec(
    text,
  );
  if (dayMatch) {
    const days = Number.parseInt(dayMatch[1], 10);
    if (Number.isInteger(days) && days >= 1 && days <= 3650) {
      return days;
    }
  }
  return 365;
}

function detectClaimSubType(text, jurisdiction) {
  if (jurisdiction === "CN-NFRA") {
    return "cn-complex-claim";
  }
  if (/(?:oncology|cancer|tumor|chemotherapy|targeted\s+therapy|nsclc|specialty\s+drug)/i.test(text)) {
    return "oncology-urgent-denial";
  }
  if (
    /(?:emergency|\ber\b|no\s+surprises|\bqpa\b|qualifying\s+payment\s+amount|balance\s+bill|out-of-network|\boon\b)/i.test(
      text,
    )
  ) {
    return "er-surprise-eob";
  }
  if (/(?:urgent|expedited|prior\s+auth(?:orization)?\s+denial)/i.test(text)) {
    return "oncology-urgent-denial";
  }
  return "post-service-denial";
}

/**
 * Deterministically parses US (English) and CN (Chinese) pasted EOB / claim denial / policy text
 * into exact integer-cent fields, dates, jurisdiction, claimSubType, and compliance flags.
 *
 * @param {string} rawText
 * @param {{ jurisdictionHint?: "US-FED" | "CN-NFRA", auditDate?: string }} [options]
 */
export function extractCustomClaimFields(rawText, { jurisdictionHint, auditDate } = {}) {
  const text = typeof rawText === "string" ? rawText : "";
  const effectiveAuditDate =
    auditDate !== undefined && isValidIsoDate(auditDate) ? auditDate : getDefaultAuditDate();

  let jurisdiction;
  if (jurisdictionHint && JURISDICTION_CODES.includes(jurisdictionHint)) {
    jurisdiction = jurisdictionHint;
  } else {
    jurisdiction = CN_DETECT_RE.test(text) ? "CN-NFRA" : "US-FED";
  }
  const currency = jurisdiction === "CN-NFRA" ? "CNY" : "USD";
  const claimSubType = detectClaimSubType(text, jurisdiction);

  // 1. Gross Billed / Total Medical Bill
  let grossBilledCents =
    matchLabelThenAmount(
      text,
      /(?:gross\s+billed(?:\s+(?:emergency|hospital|medical))?\s*(?:charges|amount)?|total\s+(?:billed|charges|bill|medical\s+bill)|gross\s+charges|billed\s+(?:charges|amount)|er\s+bill|emergency\s+bill|hospital\s+bill|monthly\s+denied\s+cash\s+price|denied\s+(?:monthly\s+)?cash\s+price|医疗总费用|总医疗费用|总费用|账单总额|总账单|费用总计|总计费用)/gi,
    ) ??
    matchLabelThenAmount(text, /(?:\bbilled\b|\btotal\s+cost\b|\bclaim\s+amount\b|\bcash\s+price\b)/gi) ??
    matchAmountThenLabel(
      text,
      /(?:gross\s+billed(?:\s+charges)?|total\s+(?:billed|charges|bill)|gross\s+charges|er\s+bill|emergency\s+bill|hospital\s+bill|\bbilled\b|\btotal\b(?!\s+(?:patient|responsibility|deductible|oop|out-of-pocket|paid|copay|coinsurance))|医疗总费用|总医疗费用|总费用|账单总额|总账单)/i,
    );

  let grossBilledFromFallback = false;
  if (grossBilledCents === null) {
    const largest = findLargestCurrencyAmountCents(text);
    if (largest !== null) {
      grossBilledCents = largest;
      grossBilledFromFallback = true;
    }
  }

  // 2. Payer Assessed Patient Responsibility (US) or Insurer Payout Offer (CN)
  const payerAssessedOrOfferCents =
    matchLabelThenAmount(
      text,
      /(?:(?:total\s+)?patient\s+responsibility(?:\s+assessed(?:\s+on\s+eob)?)?|payer\s+(?:assessed|assessment)(?:\s+patient(?:\s+responsibility)?)?|insurer\s+(?:assessed|assessment|charged|billed|offer|payout)|you\s+owe|amount\s+you\s+owe|oon\s+assessment|balance\s+due|your\s+responsibility|patient\s+owes|保司拟赔付(?:金额)?|保险公司拟赔付(?:金额)?|保司赔付(?:金额)?|保险公司赔付(?:金额)?|实际赔付(?:金额)?|拟赔付(?:金额)?|核赔金额|核定赔付(?:金额)?)/gi,
    ) ??
    matchLabelThenAmount(text, /(?:payer\s+assess\w*|patient\s+bill(?:ed)?|赔付金额)/gi) ??
    matchAmountThenLabel(
      text,
      /(?:patient\s+responsibility|payer\s+assess\w*|insurer\s+(?:assess\w*|charged|offer|payout)|you\s+owe|oon\s+assessment|balance\s+due|保司拟赔付|保险公司拟赔付|保司赔付|保险公司赔付|实际赔付|拟赔付|核赔)/i,
    );

  // 3. Allowed / QPA / OOP Cap (US) or Social Medical Insurance Paid (CN)
  let allowedOrSocialCents = null;
  let allowedSourceKind = null;

  if (jurisdiction === "CN-NFRA") {
    allowedOrSocialCents =
      matchLabelThenAmount(
        text,
        /(?:基本医保统筹(?:已付|支付)?|医保统筹(?:已付|支付|报销)?|统筹(?:支付|已付|报销)|医保报销(?:金额)?|医保已付|社保(?:统筹|报销))/gi,
      ) ??
      matchAmountThenLabel(
        text,
        /(?:基本医保统筹|医保统筹|统筹支付|统筹报销|医保报销|医保已付|社保报销)/i,
      );
    if (allowedOrSocialCents !== null) {
      allowedSourceKind = "social-insurance";
    }
  } else {
    const qpa =
      matchLabelThenAmount(
        text,
        /(?:qualifying\s+payment\s+amount(?:\s*\([^)]{0,30}\))?|plan\s+qpa|\bqpa\b|recognized\s+amount)/gi,
      ) ??
      matchAmountThenLabel(text, /(?:\bqpa\b|qualifying\s+payment\s+amount|recognized\s+amount)/i);

    if (qpa !== null) {
      allowedOrSocialCents = qpa;
      allowedSourceKind = "qpa";
    } else {
      const allowed =
        matchLabelThenAmount(
          text,
          /(?:in-network\s+(?:rate|allowed(?:\s+amount)?)|allowed\s+amount)/gi,
          { skipOon: true },
        ) ??
        matchAmountThenLabel(
          text,
          /(?:in-network\s+(?:rate|allowed)|allowed\s+amount)/i,
          { skipOon: true },
        );
      if (allowed !== null) {
        allowedOrSocialCents = allowed;
        allowedSourceKind = "allowed";
      } else {
        const oopCap =
          matchLabelThenAmount(
            text,
            /(?:remaining\s+(?:annual\s+)?(?:in-network\s+)?(?:oop|out-of-pocket)\s*(?:cap|max(?:imum)?)?|in-network\s+(?:annual\s+)?(?:oop|out-of-pocket)\s*(?:cap|max(?:imum)?)|oop\s*(?:cap|max(?:imum)?))/gi,
          ) ??
          matchAmountThenLabel(
            text,
            /(?:remaining\s+oop|oop\s+(?:cap|max)|out-of-pocket\s+(?:cap|max))/i,
          );
        if (oopCap !== null) {
          allowedOrSocialCents = oopCap;
          allowedSourceKind = "oop-cap";
        }
      }
    }
  }

  // 4. Deductible (prefer in-network / remaining deductible; skip OON deductible)
  const deductibleCents =
    matchLabelThenAmount(
      text,
      /(?:remaining\s+(?:in-network\s+|in\s+)?deductible|in-network\s+deductible|\bin\s+ded(?:uctible)?\b)/gi,
    ) ??
    matchRemainingOnDeductibleLine(text) ??
    matchLabelThenAmount(
      text,
      /(?:(?:annual\s+|plan\s+)?deductible|\bded\.?(?=\s*[:：\s$¥￥\d])|年度免赔额|免赔额)/gi,
      { skipOon: true },
    ) ??
    matchAmountThenLabel(
      text,
      /(?:remaining\s+)?(?:in-network\s+)?(?:deductible|\bded\b|年度免赔额|免赔额)/i,
      { skipOon: true },
    );

  // 5. Coinsurance bps (default 2000 bps = 20% for US-FED, 0 bps for CN-NFRA if unspecified)
  const extractedCoinsuranceBps = extractCoinsuranceBps(text);
  const coinsuranceInferred = extractedCoinsuranceBps === null;
  const coinsuranceBps =
    extractedCoinsuranceBps !== null
      ? extractedCoinsuranceBps
      : jurisdiction === "US-FED"
        ? 2_000
        : 0;

  // 6. Determination Date
  const { determinationDate: rawDetDate, dateInferred } = extractDeterminationDate(
    text,
    effectiveAuditDate,
  );
  let determinationDate = rawDetDate;
  let dateClamped = false;
  if (!dateInferred && diffIsoDays(determinationDate, effectiveAuditDate) < 0) {
    determinationDate = effectiveAuditDate;
    dateClamped = true;
  }

  // 7. Policy Day, Waiting Period & Policy Term
  const policyDay = extractPolicyDay(text);
  const extractedWaitingDays = extractWaitingPeriodDays(text);
  const waitingPeriodDays =
    extractedWaitingDays !== null ? extractedWaitingDays : jurisdiction === "CN-NFRA" ? 90 : null;
  const policyTermDays = extractPolicyTermDays(text);

  // 8. China Short-Term Marketing Compliance (银保监办发〔2021〕7号)
  const mentionsRenewalOrShortTerm =
    /(?:短期健康险|一年期|365天|续保|百万医疗|宣传|终身限额)/.test(text);
  const marketingCompliance =
    jurisdiction === "CN-NFRA"
      ? evaluateCnShortTermMarketingCompliance({
          policyTermDays,
          marketingText: text,
          ...(mentionsRenewalOrShortTerm ? {} : { hasNonGuaranteedRenewalStatement: true }),
        })
      : {
          applicable: false,
          isShortTermPolicy: false,
          policyTermDays: null,
          citation: "银保监办发〔2021〕7号",
          prohibitedTermsDetected: [],
          missingMandatoryNonGuaranteedStatement: false,
          violation: false,
          status: "NOT_APPLICABLE",
          severity: "NONE",
          summary: "Not applicable under US-FED jurisdiction.",
        };

  // Count extracted fields
  let extractedFieldCount = 0;
  if (grossBilledCents !== null) extractedFieldCount += 1;
  if (payerAssessedOrOfferCents !== null) extractedFieldCount += 1;
  if (allowedOrSocialCents !== null) extractedFieldCount += 1;
  if (deductibleCents !== null) extractedFieldCount += 1;
  if (!coinsuranceInferred) extractedFieldCount += 1;
  if (!dateInferred) extractedFieldCount += 1;
  if (policyDay !== null) extractedFieldCount += 1;
  if (extractedWaitingDays !== null) extractedFieldCount += 1;

  // Build concise diagnostic notes
  const summaryNotes = [];
  if (extractedFieldCount === 0) {
    summaryNotes.push(
      jurisdiction === "CN-NFRA"
        ? "未在粘贴文本中识别到结构化金额或日期，请在下方手动输入关键金额或粘贴完整理赔通知书。"
        : "No labeled currency figures or dates were detected; enter manual overrides or paste itemized EOB lines.",
    );
  } else {
    summaryNotes.push(
      `Detected ${jurisdiction} (${currency}, ${claimSubType}) with ${extractedFieldCount} parsed field(s).`,
    );
  }
  if (grossBilledFromFallback) {
    summaryNotes.push("Gross billed amount inferred from the largest currency figure in the text.");
  }
  if (dateInferred) {
    summaryNotes.push(
      `Determination date not found in text; defaulted to ${determinationDate} (10 days before auditDate).`,
    );
  }
  if (dateClamped) {
    summaryNotes.push(
      `Parsed determination date was later than auditDate; clamped to ${effectiveAuditDate}.`,
    );
  }
  if (coinsuranceInferred && jurisdiction === "US-FED") {
    summaryNotes.push("In-network coinsurance defaulted to 20% (2000 bps) as unspecified.");
  }
  if (marketingCompliance.violation) {
    summaryNotes.push(
      `Flagged 银保监办发〔2021〕7号 short-term marketing issue: [${marketingCompliance.prohibitedTermsDetected.join("、") || "missing 不保证续保"}].`,
    );
  }

  return {
    jurisdiction,
    currency,
    claimSubType,
    grossBilledCents: grossBilledCents ?? 0,
    payerAssessedOrOfferCents: payerAssessedOrOfferCents ?? 0,
    allowedOrSocialCents: allowedOrSocialCents ?? 0,
    deductibleCents: deductibleCents ?? 0,
    coinsuranceBps,
    coinsurancePct: coinsuranceBps / 100,
    coinsuranceInferred,
    allowedSourceKind,
    determinationDate,
    dateInferred,
    policyDay,
    waitingPeriodDays,
    policyTermDays,
    extractedFieldCount,
    marketingCompliance,
    summaryNotes,
  };
}

function hasOverrideValue(val) {
  return val !== undefined && val !== null && val !== "";
}

function resolveOverrideCents(overrides, centsKey, amountKey, fallbackCents) {
  if (hasOverrideValue(overrides[centsKey])) {
    const raw = overrides[centsKey];
    const parsed = typeof raw === "number" ? raw : Number(raw);
    if (!Number.isInteger(parsed) || parsed < 0 || BigInt(parsed) > MAX_SAFE_CLAIM_CENTS) {
      return {
        ok: false,
        reason: `INVALID_OVERRIDE: ${centsKey} must be a non-negative integer cent value.`,
      };
    }
    return { ok: true, value: parsed, overridden: true };
  }
  if (hasOverrideValue(overrides[amountKey])) {
    const cents = parseAmountToCents(overrides[amountKey]);
    if (cents === null) {
      return {
        ok: false,
        reason: `INVALID_OVERRIDE: ${amountKey} must be a non-negative currency amount.`,
      };
    }
    return { ok: true, value: cents, overridden: true };
  }
  return { ok: true, value: fallbackCents, overridden: false };
}

/**
 * Evaluates a user-pasted custom US or CN claim document using exact integer-cent arithmetic
 * and optional UI manual overrides. Returns the exact same result shape as evaluateClaimCase()
 * with `isCustomDocument: true` so the KPI panel, formula table, regulatory findings,
 * deadlines, zero-PII peer query, and dynamic appeal builder work seamlessly.
 *
 * @param {string} rawText
 * @param {{
 *   overrides?: {
 *     jurisdiction?: "US-FED" | "CN-NFRA",
 *     claimSubType?: string,
 *     determinationDate?: string,
 *     grossBilledCents?: number,
 *     grossBilled?: number | string,
 *     payerAssessedOrOfferCents?: number,
 *     payerAssessedOrOffer?: number | string,
 *     allowedOrSocialCents?: number,
 *     allowedOrSocial?: number | string,
 *     deductibleCents?: number,
 *     deductible?: number | string,
 *     coinsuranceBps?: number,
 *     coinsurancePct?: number | string,
 *     policyDay?: number,
 *     waitingPeriodDays?: number,
 *   },
 *   auditDate?: string,
 *   policyDay?: number,
 * }} [options]
 */
export function evaluateCustomClaim(rawText, { overrides = {}, auditDate, policyDay } = {}) {
  if (typeof rawText !== "string") {
    return {
      ok: false,
      reason: "INVALID_RAW_TEXT: evaluateCustomClaim expects a string claim payload.",
      disclaimer: DISCLAIMER,
    };
  }
  if (overrides !== undefined && (typeof overrides !== "object" || overrides === null || Array.isArray(overrides))) {
    return {
      ok: false,
      reason: "INVALID_OVERRIDES: overrides must be a plain object.",
      disclaimer: DISCLAIMER,
    };
  }

  const effectiveAuditDate = auditDate ?? getDefaultAuditDate();
  if (!isValidIsoDate(effectiveAuditDate)) {
    return {
      ok: false,
      reason: "INVALID_AUDIT_DATE: auditDate must be a valid calendar ISO date (YYYY-MM-DD).",
      disclaimer: DISCLAIMER,
    };
  }

  if (
    hasOverrideValue(overrides.jurisdiction) &&
    !JURISDICTION_CODES.includes(overrides.jurisdiction)
  ) {
    return {
      ok: false,
      reason: `INVALID_JURISDICTION: Expected one of ${JURISDICTION_CODES.join(", ")}.`,
      disclaimer: DISCLAIMER,
    };
  }

  const extracted = extractCustomClaimFields(rawText, {
    jurisdictionHint: hasOverrideValue(overrides.jurisdiction) ? overrides.jurisdiction : undefined,
    auditDate: effectiveAuditDate,
  });

  const jurisdiction = extracted.jurisdiction;
  const currency = extracted.currency;

  // Claim subtype resolution (must remain valid for jurisdiction)
  let claimType = extracted.claimSubType;
  if (hasOverrideValue(overrides.claimSubType)) {
    if (!CLAIM_TYPES.includes(overrides.claimSubType)) {
      return {
        ok: false,
        reason: `INVALID_CLAIM_TYPE: Unsupported claimSubType "${String(overrides.claimSubType)}".`,
        disclaimer: DISCLAIMER,
      };
    }
    claimType =
      jurisdiction === "CN-NFRA" ? "cn-complex-claim" : overrides.claimSubType;
    if (jurisdiction === "US-FED" && claimType === "cn-complex-claim") {
      claimType = "post-service-denial";
    }
  }

  // Merge numeric overrides
  const grossRes = resolveOverrideCents(
    overrides,
    "grossBilledCents",
    "grossBilled",
    extracted.grossBilledCents,
  );
  if (!grossRes.ok) return { ok: false, reason: grossRes.reason, disclaimer: DISCLAIMER };

  const assessedRes = resolveOverrideCents(
    overrides,
    "payerAssessedOrOfferCents",
    "payerAssessedOrOffer",
    extracted.payerAssessedOrOfferCents,
  );
  if (!assessedRes.ok) return { ok: false, reason: assessedRes.reason, disclaimer: DISCLAIMER };

  const allowedRes = resolveOverrideCents(
    overrides,
    "allowedOrSocialCents",
    "allowedOrSocial",
    extracted.allowedOrSocialCents,
  );
  if (!allowedRes.ok) return { ok: false, reason: allowedRes.reason, disclaimer: DISCLAIMER };

  const dedRes = resolveOverrideCents(
    overrides,
    "deductibleCents",
    "deductible",
    extracted.deductibleCents,
  );
  if (!dedRes.ok) return { ok: false, reason: dedRes.reason, disclaimer: DISCLAIMER };

  let coinsuranceBps = extracted.coinsuranceBps;
  let coinsOverridden = false;
  if (hasOverrideValue(overrides.coinsuranceBps)) {
    const rawBps = Number(overrides.coinsuranceBps);
    if (!Number.isInteger(rawBps) || rawBps < 0 || rawBps > 10_000) {
      return {
        ok: false,
        reason: "INVALID_OVERRIDE: coinsuranceBps must be an integer between 0 and 10000.",
        disclaimer: DISCLAIMER,
      };
    }
    coinsuranceBps = rawBps;
    coinsOverridden = true;
  } else if (hasOverrideValue(overrides.coinsurancePct)) {
    const parsedBps = parsePctToBps(overrides.coinsurancePct);
    if (parsedBps === null) {
      return {
        ok: false,
        reason: "INVALID_OVERRIDE: coinsurancePct must be a number between 0 and 100.",
        disclaimer: DISCLAIMER,
      };
    }
    coinsuranceBps = parsedBps;
    coinsOverridden = true;
  }

  // Determination date override
  let effectiveDeterminationDate = extracted.determinationDate;
  let dateInferred = extracted.dateInferred;
  if (hasOverrideValue(overrides.determinationDate)) {
    if (!isValidIsoDate(overrides.determinationDate)) {
      return {
        ok: false,
        reason:
          "INVALID_DETERMINATION_DATE: overrides.determinationDate must be a valid calendar ISO date (YYYY-MM-DD).",
        disclaimer: DISCLAIMER,
      };
    }
    if (diffIsoDays(overrides.determinationDate, effectiveAuditDate) < 0) {
      return {
        ok: false,
        reason:
          "DETERMINATION_DATE_IN_FUTURE: overrides.determinationDate cannot be later than auditDate.",
        disclaimer: DISCLAIMER,
      };
    }
    effectiveDeterminationDate = overrides.determinationDate;
    dateInferred = false;
  }

  // Policy day & waiting period resolution
  const rawPolicyDay =
    policyDay !== undefined
      ? policyDay
      : hasOverrideValue(overrides.policyDay)
        ? Number(overrides.policyDay)
        : extracted.policyDay;

  let effectivePolicyDay = null;
  if (rawPolicyDay !== null && rawPolicyDay !== undefined) {
    if (!Number.isInteger(rawPolicyDay) || rawPolicyDay < 1 || rawPolicyDay > 365) {
      return {
        ok: false,
        reason: "INVALID_POLICY_DAY: policyDay must be an integer between 1 and 365.",
        disclaimer: DISCLAIMER,
      };
    }
    effectivePolicyDay = rawPolicyDay;
  }

  let waitingPeriodDays = extracted.waitingPeriodDays ?? (jurisdiction === "CN-NFRA" ? 90 : null);
  if (hasOverrideValue(overrides.waitingPeriodDays)) {
    const wp = Number(overrides.waitingPeriodDays);
    if (!Number.isInteger(wp) || wp < 0 || wp > 365) {
      return {
        ok: false,
        reason: "INVALID_OVERRIDE: waitingPeriodDays must be an integer between 0 and 365.",
        disclaimer: DISCLAIMER,
      };
    }
    waitingPeriodDays = wp;
  }

  const urgent = claimType === "oncology-urgent-denial";
  const deadlineAudit = checkAppealDeadline({
    jurisdiction,
    claimType,
    determinationDate: effectiveDeterminationDate,
    auditDate: effectiveAuditDate,
    urgent,
  });

  if (!deadlineAudit.ok) {
    return {
      ok: false,
      reason: `DEADLINE_AUDIT_FAILED: ${deadlineAudit.reason}`,
      disclaimer: DISCLAIMER,
    };
  }

  const grossBilledCents = grossRes.value;
  const payerAssessedOrOfferCents = assessedRes.value;
  const allowedOrSocialCents = allowedRes.value;
  const deductibleCents = dedRes.value;

  const appliedOverrides = {
    grossBilled: grossRes.overridden,
    payerAssessedOrOffer: assessedRes.overridden,
    allowedOrSocial: allowedRes.overridden,
    deductible: dedRes.overridden,
    coinsurance: coinsOverridden,
    jurisdiction: hasOverrideValue(overrides.jurisdiction),
    determinationDate: hasOverrideValue(overrides.determinationDate),
  };

  const mergedExtractedFields = {
    ...extracted,
    jurisdiction,
    currency,
    claimSubType: claimType,
    grossBilledCents,
    payerAssessedOrOfferCents,
    allowedOrSocialCents,
    deductibleCents,
    coinsuranceBps,
    coinsurancePct: coinsuranceBps / 100,
    determinationDate: effectiveDeterminationDate,
    dateInferred,
    policyDay: effectivePolicyDay,
    waitingPeriodDays,
    appliedOverrides,
  };

  if (jurisdiction === "US-FED") {
    const isOopCapMode =
      !allowedRes.overridden &&
      extracted.allowedSourceKind === "oop-cap" &&
      claimType === "oncology-urgent-denial";

    const effectiveAssessedCents =
      isOopCapMode && !assessedRes.overridden && payerAssessedOrOfferCents === 0 && grossBilledCents > 0
        ? grossBilledCents
        : payerAssessedOrOfferCents;

    let lawfulInNetworkDeductibleCents = 0;
    let lawfulInNetworkCoinsuranceCents = 0;
    let lawfulPatientCostSharingCents = 0;

    if (isOopCapMode) {
      lawfulPatientCostSharingCents =
        grossBilledCents > 0
          ? Math.min(grossBilledCents, allowedOrSocialCents)
          : allowedOrSocialCents;
    } else if (allowedOrSocialCents > 0) {
      lawfulInNetworkDeductibleCents = Math.min(allowedOrSocialCents, deductibleCents);
      const coinsBaseCents = Math.max(0, allowedOrSocialCents - lawfulInNetworkDeductibleCents);
      lawfulInNetworkCoinsuranceCents = mulBpsExact(coinsBaseCents, coinsuranceBps);
      const uncappedLawful = lawfulInNetworkDeductibleCents + lawfulInNetworkCoinsuranceCents;
      lawfulPatientCostSharingCents =
        grossBilledCents > 0 ? Math.min(grossBilledCents, uncappedLawful) : uncappedLawful;
    } else if (deductibleCents > 0) {
      lawfulInNetworkDeductibleCents =
        grossBilledCents > 0 ? Math.min(grossBilledCents, deductibleCents) : deductibleCents;
      lawfulPatientCostSharingCents = lawfulInNetworkDeductibleCents;
    }

    const lawfulBalanceBillCents = 0;
    const flaggedAmountCents = Math.max(0, effectiveAssessedCents - lawfulPatientCostSharingCents);

    const maxScaleCents = Math.max(
      1,
      grossBilledCents,
      effectiveAssessedCents,
      lawfulPatientCostSharingCents,
    );
    const hasNumericScale =
      grossBilledCents > 0 || effectiveAssessedCents > 0 || lawfulPatientCostSharingCents > 0;
    const capRatio = hasNumericScale
      ? Number(Math.min(1, lawfulPatientCostSharingCents / maxScaleCents).toFixed(4))
      : 0;
    const assessedRatio = hasNumericScale
      ? Number(Math.min(1, effectiveAssessedCents / maxScaleCents).toFixed(4))
      : 0;

    const coinsPctLabel =
      coinsuranceBps % 100 === 0
        ? `${coinsuranceBps / 100}%`
        : `${(coinsuranceBps / 100).toFixed(2)}%`;

    const internalTrack =
      deadlineAudit.tracks.find((t) => t.trackId === "us-aca-internal-appeal") ??
      deadlineAudit.primaryDeadline;
    const urgentTrack = deadlineAudit.tracks.find(
      (t) => t.trackId === "us-aca-expedited-concurrent-iro",
    );

    const kpiLabel =
      claimType === "oncology-urgent-denial"
        ? "Custom Denial · Disputed Financial Exposure"
        : claimType === "er-surprise-eob"
          ? "Unlawful Overcharge / Disputed Patient Responsibility"
          : "Custom Claim · Disputed Patient Responsibility";

    const lineItems = [
      {
        label: "Gross Billed Charges (Custom Document)",
        formula: appliedOverrides.grossBilled
          ? "Manual override applied"
          : grossBilledCents > 0
            ? "Parsed from pasted EOB / claim text"
            : "Not detected (enter override or paste itemized bill)",
        cents: grossBilledCents,
        formatted: formatCents(grossBilledCents, currency),
      },
      {
        label: isOopCapMode
          ? "Uncovered / Payer-Assessed Patient Exposure"
          : "Payer-Assessed Patient Responsibility",
        formula: appliedOverrides.payerAssessedOrOffer
          ? "Manual override applied"
          : effectiveAssessedCents > 0
            ? isOopCapMode && payerAssessedOrOfferCents === 0
              ? "Denied cash price exposed to patient"
              : "Parsed insurer assessment / balance due"
            : "Not detected in pasted text",
        cents: effectiveAssessedCents,
        formatted: formatCents(effectiveAssessedCents, currency),
      },
      {
        label: isOopCapMode
          ? "Remaining In-Network OOP Cap"
          : "Plan Recognized Amount / QPA / In-Network Allowed",
        formula: appliedOverrides.allowedOrSocial
          ? "Manual override applied"
          : allowedOrSocialCents > 0
            ? isOopCapMode
              ? "Parsed annual OOP cap"
              : "45 CFR § 149.110 / § 149.140 QPA or Allowed Rate"
            : "Not specified in pasted text",
        cents: allowedOrSocialCents,
        formatted: formatCents(allowedOrSocialCents, currency),
      },
      {
        label: "Lawful In-Network Patient Cost-Sharing Cap",
        formula: isOopCapMode
          ? `Capped at remaining OOP limit (${formatCents(lawfulPatientCostSharingCents, currency)})`
          : allowedOrSocialCents > 0
            ? `Ded ${formatCents(lawfulInNetworkDeductibleCents, currency)} + ${coinsPctLabel} × (${formatCents(allowedOrSocialCents, currency)} − ${formatCents(lawfulInNetworkDeductibleCents, currency)}) = ${formatCents(lawfulInNetworkCoinsuranceCents, currency)}`
            : deductibleCents > 0
              ? `Deductible ${formatCents(lawfulInNetworkDeductibleCents, currency)} (QPA not specified)`
              : "Enter QPA / Allowed Amount and Deductible to compute exact cap",
        cents: lawfulPatientCostSharingCents,
        formatted: formatCents(lawfulPatientCostSharingCents, currency),
      },
      {
        label: "Disputed Overcharge / Patient Responsibility Flagged",
        formula: `${formatCents(effectiveAssessedCents, currency)} − ${formatCents(lawfulPatientCostSharingCents, currency)}`,
        cents: flaggedAmountCents,
        formatted: formatCents(flaggedAmountCents, currency),
      },
    ];

    const financialAudit = {
      currency,
      grossBilledCents,
      grossBilledFormatted: formatCents(grossBilledCents, currency),
      billedCents: grossBilledCents,
      billedFormatted: formatCents(grossBilledCents, currency),
      payerAssessedOrOfferCents: effectiveAssessedCents,
      payerAssessedOrOfferFormatted: formatCents(effectiveAssessedCents, currency),
      payerAssessedPatientCents: effectiveAssessedCents,
      payerAssessedPatientFormatted: formatCents(effectiveAssessedCents, currency),
      allowedOrSocialCents,
      allowedOrSocialFormatted: formatCents(allowedOrSocialCents, currency),
      qpaRecognizedAmountCents: allowedOrSocialCents,
      qpaRecognizedAmountFormatted: formatCents(allowedOrSocialCents, currency),
      deductibleCents,
      deductibleFormatted: formatCents(deductibleCents, currency),
      coinsuranceBps,
      lawfulInNetworkDeductibleCents,
      lawfulInNetworkDeductibleFormatted: formatCents(lawfulInNetworkDeductibleCents, currency),
      lawfulInNetworkCoinsuranceCents,
      lawfulInNetworkCoinsuranceFormatted: formatCents(lawfulInNetworkCoinsuranceCents, currency),
      lawfulPatientCostSharingCents,
      lawfulPatientCostSharingFormatted: formatCents(lawfulPatientCostSharingCents, currency),
      lawfulCapOrPayoutCents: lawfulPatientCostSharingCents,
      lawfulCapOrPayoutFormatted: formatCents(lawfulPatientCostSharingCents, currency),
      lawfulBalanceBillCents,
      lawfulBalanceBillFormatted: formatCents(lawfulBalanceBillCents, currency),
      unlawfulOverchargeCents: flaggedAmountCents,
      unlawfulOverchargeFormatted: formatCents(flaggedAmountCents, currency),
      flaggedAmountCents,
      flaggedAmountFormatted: formatCents(flaggedAmountCents, currency),
      disputedAmountCents: flaggedAmountCents,
      disputedAmountFormatted: formatCents(flaggedAmountCents, currency),
      disputedAmount: centsToAmount(flaggedAmountCents),
      kpiLabel,
      gauge: {
        currentCents: effectiveAssessedCents,
        lawfulCapCents: lawfulPatientCostSharingCents,
        maxScaleCents,
        capRatio,
        assessedRatio,
        severity: flaggedAmountCents > 0 ? "CRITICAL" : "PASS",
      },
      lineItems,
    };

    const statutoryRuleIds =
      claimType === "er-surprise-eob"
        ? ["US_NSA_EMERGENCY_COST_SHARING", "US_ERISA_ACA_APPEALS", "US_HIPAA_ACCESS"]
        : ["US_ERISA_ACA_APPEALS", "US_HIPAA_ACCESS"];

    const regulatoryFindings = [];
    if (claimType === "er-surprise-eob") {
      regulatoryFindings.push({
        findingId:
          flaggedAmountCents > 0
            ? "CUSTOM_NSA_COST_SHARING_OVERCHARGE"
            : "CUSTOM_NSA_EMERGENCY_PROTECTION_CHECK",
        severity: flaggedAmountCents > 0 ? "CRITICAL" : "HIGH",
        ruleId: "US_NSA_EMERGENCY_COST_SHARING",
        citation: "42 U.S.C. § 300gg-111; 45 CFR §§ 149.110, 149.410",
        title:
          flaggedAmountCents > 0
            ? `Custom EOB Exceeds Lawful In-Network Emergency Cost-Sharing Cap by ${formatCents(flaggedAmountCents, currency)}`
            : "No Surprises Act Emergency Cost-Sharing & Balance-Billing Protections Apply",
        detail:
          flaggedAmountCents > 0
            ? `Payer assessed ${formatCents(effectiveAssessedCents, currency)} on ${formatCents(grossBilledCents, currency)} billed charges. Based on ${formatCents(allowedOrSocialCents, currency)} QPA/allowed rate, ${formatCents(lawfulInNetworkDeductibleCents, currency)} deductible, and ${coinsPctLabel} coinsurance, lawful patient responsibility is capped at ${formatCents(lawfulPatientCostSharingCents, currency)} ($0.00 balance bill) — flagging ${formatCents(flaggedAmountCents, currency)} for reprocessing.`
            : `Under 45 CFR §§ 149.110 & 149.410, emergency services require in-network cost-sharing calculated on the recognized QPA with $0.00 balance billing. Enter QPA and insurer assessment overrides if missing from your pasted EOB text.`,
      });
    } else if (claimType === "oncology-urgent-denial") {
      regulatoryFindings.push({
        findingId: "CUSTOM_ACA_EXPEDITED_IRO_72H",
        severity: "CRITICAL",
        ruleId: "US_ERISA_ACA_APPEALS",
        citation: "45 CFR § 147.136; 29 CFR § 2560.503-1",
        title: "Urgent Clinical Denial Qualifies for <= 72-Hour Concurrent Expedited IRO Review",
        detail: `Custom urgent/specialty claim (${formatCents(grossBilledCents, currency)} billed; ${formatCents(flaggedAmountCents, currency)} disputed above ${formatCents(lawfulPatientCostSharingCents, currency)} lawful cap) qualifies for simultaneous expedited internal appeal and binding external IRO review within <= 72 hours.`,
      });
    }

    regulatoryFindings.push({
      findingId: "CUSTOM_ACA_ERISA_180D_APPEAL",
      severity: internalTrack?.status === "EXPIRED" ? "WARN" : "HIGH",
      ruleId: "US_ERISA_ACA_APPEALS",
      citation: "29 CFR § 2560.503-1; 45 CFR § 147.136",
      title:
        internalTrack?.status === "EXPIRED"
          ? `180-Day Internal Appeal Window Expired (${internalTrack.overdueDays}d Past ${internalTrack.deadlineIso})`
          : `180-Day ERISA / ACA Internal Appeal Window Active (${internalTrack?.remainingDays ?? 0} Days Remaining)`,
      detail: `Determination date ${effectiveDeterminationDate}${dateInferred ? " (inferred default)" : ""} sets the 180-day internal appeal deadline at ${internalTrack?.deadlineIso ?? effectiveAuditDate}.`,
    });

    regulatoryFindings.push({
      findingId: "CUSTOM_HIPAA_RECORD_ACCESS_30D",
      severity: "HIGH",
      ruleId: "US_HIPAA_ACCESS",
      citation: "45 CFR § 164.524",
      title: "HIPAA 30-Day Right of Access for Complete Claim File & QPA / Clinical Criteria",
      detail:
        "Demand the complete claim adjudication file, QPA calculation methodology or medical-necessity criteria, and reviewer credentials within 30 calendar days at zero retrieval fee.",
    });

    const recommendedAppealTrack =
      claimType === "oncology-urgent-denial"
        ? {
            trackId: "expedited-iro",
            label: "Expedited Concurrent Internal Appeal + External IRO Review (<= 72h) & HIPAA Demand",
            filingDeadline: urgentTrack?.deadlineIso ?? shiftIsoDate(effectiveAuditDate, 3),
            internalAppealDeadline: internalTrack?.deadlineIso ?? shiftIsoDate(effectiveDeterminationDate, 180),
            remainingDays: internalTrack?.remainingDays ?? 0,
            expeditedDecisionHours: 72,
            urgency: "CRITICAL_72H",
            primaryCitations: [
              "42 U.S.C. § 300gg-19",
              "45 CFR § 147.136",
              "29 CFR § 2560.503-1",
              "45 CFR § 164.524",
            ],
          }
        : {
            trackId: "internal-appeal",
            label:
              claimType === "er-surprise-eob"
                ? "Formal ERISA / ACA Internal Appeal + NSA Cost-Sharing Reprocessing Demand"
                : "Formal ERISA / ACA Internal Appeal + HIPAA Claim File Demand",
            filingDeadline: internalTrack?.deadlineIso ?? shiftIsoDate(effectiveDeterminationDate, 180),
            remainingDays: internalTrack?.remainingDays ?? 0,
            urgency: internalTrack?.status === "EXPIRED" ? "EXPIRED" : "HIGH",
            primaryCitations:
              claimType === "er-surprise-eob"
                ? [
                    "42 U.S.C. § 300gg-111",
                    "45 CFR §§ 149.110, 149.410",
                    "29 CFR § 2560.503-1",
                    "45 CFR § 147.136",
                  ]
                : ["29 CFR § 2560.503-1", "45 CFR § 147.136", "45 CFR § 164.524"],
          };

    const consentPrompt =
      claimType === "er-surprise-eob"
        ? `US-FED: verify 45 CFR 149.110/149.410 ER cost cap & 180d ACA appeal for EOB ${effectiveDeterminationDate} (0 PII).`
        : claimType === "oncology-urgent-denial"
          ? `US-FED: verify ACA 72h expedited IRO, 180d appeal & HIPAA 30d access for denial ${effectiveDeterminationDate} (0 PII).`
          : `US-FED: verify ERISA/ACA 30d claim & 180d internal appeal + HIPAA access for ${effectiveDeterminationDate} (0 PII).`;

    const zeroPiiPeerQuery = {
      consentPrompt,
      consentPromptLength: consentPrompt.length,
      rawPiiBytes: 0,
      toolCalls: [
        {
          action: "lookup_statutory_rights",
          arguments: {
            jurisdiction: "US-FED",
            category: claimType === "er-surprise-eob" ? "SURPRISE_BILLING" : "APPEALS_DEADLINE",
          },
        },
        {
          action: "check_appeal_deadline",
          arguments: {
            jurisdiction: "US-FED",
            claimType,
            determinationDate: effectiveDeterminationDate,
            auditDate: effectiveAuditDate,
            urgent,
          },
        },
      ],
    };

    const summaryLines = [
      `Custom US claim (${claimType}): Gross billed ${formatCents(grossBilledCents, currency)} | Payer assessed ${formatCents(effectiveAssessedCents, currency)}.`,
      `Lawful in-network cost-sharing cap: ${formatCents(lawfulPatientCostSharingCents, currency)} (QPA/Allowed ${formatCents(allowedOrSocialCents, currency)}, ded ${formatCents(lawfulInNetworkDeductibleCents, currency)}, ${coinsPctLabel} coins ${formatCents(lawfulInNetworkCoinsuranceCents, currency)}).`,
      `Flagged disputed amount: ${formatCents(flaggedAmountCents, currency)}.`,
      `ACA 180-day internal appeal window: ${internalTrack?.remainingDays ?? 0} days remaining (deadline ${internalTrack?.deadlineIso ?? effectiveAuditDate}${dateInferred ? "; date inferred" : ""}).`,
    ];

    return {
      ok: true,
      isCustomDocument: true,
      caseId: "custom-document",
      jurisdiction,
      claimType,
      auditDate: effectiveAuditDate,
      determinationDate: effectiveDeterminationDate,
      dateInferred,
      policyDay: effectivePolicyDay,
      extractedFields: mergedExtractedFields,
      financialAudit,
      waitingPeriodAudit: {
        applicable: false,
        status: "NOT_APPLICABLE",
        cleared: true,
      },
      marketingComplianceAudit: extracted.marketingCompliance,
      deadlineAudit,
      regulatoryFindings,
      recommendedAppealTrack,
      statutoryRuleIds,
      statutoryRules: statutoryRuleIds.map((id) => getStatutoryRuleById(id)).filter(Boolean),
      zeroPiiPeerQuery,
      summaryLines,
      disclaimer: DISCLAIMER,
    };
  }

  // CN-NFRA mode
  const effectiveWaitingDays = waitingPeriodDays ?? 90;
  const waitingApplicable = effectivePolicyDay !== null;
  const waitingCleared = !waitingApplicable || effectivePolicyDay >= effectiveWaitingDays;
  const waitingMarginDays = waitingApplicable ? effectivePolicyDay - effectiveWaitingDays : 0;
  const waitingShortfallDays = waitingCleared ? 0 : effectiveWaitingDays - effectivePolicyDay;

  const waitingPeriodAudit = waitingApplicable
    ? {
        applicable: true,
        waitingPeriodDays: effectiveWaitingDays,
        policyDay: effectivePolicyDay,
        policyTermDays: extracted.policyTermDays,
        cleared: waitingCleared,
        marginDays: waitingMarginDays,
        shortfallDays: waitingShortfallDays,
        status: waitingCleared ? "CLEARED" : "WAITING_PERIOD_ACTIVE",
        severity: waitingCleared ? "PASS" : "WARN",
        advisory: waitingCleared
          ? `保单第 ${effectivePolicyDay} 天已过 ${effectiveWaitingDays} 天等待期（超出 +${waitingMarginDays} 天）。`
          : `保单第 ${effectivePolicyDay} 天尚在 ${effectiveWaitingDays} 天等待期内（差 ${waitingShortfallDays} 天）；提交异议前请核实意外免等待期、连续续保及第17条明确说明义务。`,
      }
    : {
        applicable: false,
        waitingPeriodDays: effectiveWaitingDays,
        policyDay: null,
        policyTermDays: extracted.policyTermDays,
        cleared: true,
        status: "NOT_APPLICABLE",
      };

  const remainingAfterSocialCents = Math.max(0, grossBilledCents - allowedOrSocialCents);
  const netAfterDeductibleCents = Math.max(0, remainingAfterSocialCents - deductibleCents);
  const reimbursementBps = Math.max(0, 10_000 - coinsuranceBps);
  const lawfulPayoutBeforeWaitingCents =
    reimbursementBps === 10_000
      ? netAfterDeductibleCents
      : mulBpsExact(netAfterDeductibleCents, reimbursementBps);
  const conditionalUnderpaymentCents = Math.max(
    0,
    lawfulPayoutBeforeWaitingCents - payerAssessedOrOfferCents,
  );

  const waitingPeriodAdjustedPayoutCents = waitingCleared ? lawfulPayoutBeforeWaitingCents : 0;
  const flaggedAmountCents = waitingCleared ? conditionalUnderpaymentCents : 0;

  const maxScaleCents = Math.max(
    1,
    remainingAfterSocialCents,
    grossBilledCents,
    lawfulPayoutBeforeWaitingCents,
    payerAssessedOrOfferCents,
  );
  const hasNumericScale = grossBilledCents > 0 || payerAssessedOrOfferCents > 0;
  const capRatio = waitingApplicable
    ? Number(Math.min(1, effectiveWaitingDays / 365).toFixed(4))
    : hasNumericScale
      ? Number(Math.min(1, lawfulPayoutBeforeWaitingCents / maxScaleCents).toFixed(4))
      : 0;
  const assessedRatio = waitingApplicable
    ? Number(Math.min(1, effectivePolicyDay / 365).toFixed(4))
    : hasNumericScale
      ? Number(Math.min(1, payerAssessedOrOfferCents / maxScaleCents).toFixed(4))
      : 0;

  const art23Track =
    deadlineAudit.tracks.find((t) => t.trackId === "cn-art23-complex-adjudication") ??
    deadlineAudit.primaryDeadline;
  const mc = extracted.marketingCompliance;

  const kpiLabel = waitingCleared
    ? "自定义理赔 · 争议少赔差额 (Disputed Underpayment)"
    : `等待期内预警 (Waiting-Period Active · 条件争议 ${formatCents(conditionalUnderpaymentCents, currency)})`;

  const lineItems = [
    {
      label: "医疗总费用 (Total Medical Bill)",
      formula: appliedOverrides.grossBilled
        ? "手动覆盖输入 (Manual override)"
        : grossBilledCents > 0
          ? "从粘贴理赔文本解析"
          : "未检出金额（可手动输入覆盖）",
      cents: grossBilledCents,
      formatted: formatCents(grossBilledCents, currency),
    },
    {
      label: "基本医保统筹已付 (Social Medical Insurance)",
      formula: appliedOverrides.allowedOrSocial
        ? "手动覆盖输入 (Manual override)"
        : allowedOrSocialCents > 0
          ? "医保统筹结算扣除"
          : "未检出医保统筹金额",
      cents: allowedOrSocialCents,
      formatted: formatCents(allowedOrSocialCents, currency),
    },
    {
      label: "医保结算后个人剩余 (Net Remaining After Social)",
      formula: `${formatCents(grossBilledCents, currency)} − ${formatCents(allowedOrSocialCents, currency)}`,
      cents: remainingAfterSocialCents,
      formatted: formatCents(remainingAfterSocialCents, currency),
    },
    {
      label: "年度免赔额 (Annual Deductible)",
      formula: appliedOverrides.deductible
        ? "手动覆盖输入 (Manual override)"
        : deductibleCents > 0
          ? "合同免赔额扣除"
          : "未检出免赔额（按 ¥0.00 计）",
      cents: deductibleCents,
      formatted: formatCents(deductibleCents, currency),
    },
    {
      label: "保司拟赔付金额 (Insurer Payout Offer)",
      formula: appliedOverrides.payerAssessedOrOffer
        ? "手动覆盖输入 (Manual override)"
        : payerAssessedOrOfferCents > 0
          ? "从粘贴理赔通知解析"
          : "未检出保司拟赔付金额",
      cents: payerAssessedOrOfferCents,
      formatted: formatCents(payerAssessedOrOfferCents, currency),
    },
    {
      label: "依法应赔付金额 (Lawful Payout Absent Art. 17 Exclusion)",
      formula:
        reimbursementBps === 10_000
          ? `max(0, ${formatCents(remainingAfterSocialCents, currency)} − ${formatCents(deductibleCents, currency)})`
          : `(${formatCents(remainingAfterSocialCents, currency)} − ${formatCents(deductibleCents, currency)}) × ${(reimbursementBps / 100).toFixed(0)}%`,
      cents: waitingPeriodAdjustedPayoutCents,
      formatted: formatCents(waitingPeriodAdjustedPayoutCents, currency),
    },
    {
      label: "争议少赔差额 (Disputed Underpayment)",
      formula: waitingCleared
        ? `${formatCents(lawfulPayoutBeforeWaitingCents, currency)} − ${formatCents(payerAssessedOrOfferCents, currency)}`
        : `等待期未满（第 ${effectivePolicyDay} 天 < ${effectiveWaitingDays} 天）；条件争议差额 ${formatCents(conditionalUnderpaymentCents, currency)}`,
      cents: flaggedAmountCents,
      formatted: formatCents(flaggedAmountCents, currency),
    },
  ];

  const financialAudit = {
    currency,
    grossBilledCents,
    grossBilledFormatted: formatCents(grossBilledCents, currency),
    totalBillCents: grossBilledCents,
    totalBillFormatted: formatCents(grossBilledCents, currency),
    allowedOrSocialCents,
    allowedOrSocialFormatted: formatCents(allowedOrSocialCents, currency),
    socialInsurancePaidCents: allowedOrSocialCents,
    socialInsurancePaidFormatted: formatCents(allowedOrSocialCents, currency),
    netRemainingAfterSocialCents: remainingAfterSocialCents,
    netRemainingAfterSocialFormatted: formatCents(remainingAfterSocialCents, currency),
    deductibleCents,
    deductibleFormatted: formatCents(deductibleCents, currency),
    coinsuranceBps,
    payerAssessedOrOfferCents,
    payerAssessedOrOfferFormatted: formatCents(payerAssessedOrOfferCents, currency),
    payerOfferCents: payerAssessedOrOfferCents,
    payerOfferFormatted: formatCents(payerAssessedOrOfferCents, currency),
    lawfulPayoutCents: waitingPeriodAdjustedPayoutCents,
    lawfulPayoutFormatted: formatCents(waitingPeriodAdjustedPayoutCents, currency),
    lawfulPayoutAbsentArt17Cents: lawfulPayoutBeforeWaitingCents,
    lawfulPayoutAbsentArt17Formatted: formatCents(lawfulPayoutBeforeWaitingCents, currency),
    lawfulCapOrPayoutCents: waitingPeriodAdjustedPayoutCents,
    lawfulCapOrPayoutFormatted: formatCents(waitingPeriodAdjustedPayoutCents, currency),
    disputedUnderpaymentCents: conditionalUnderpaymentCents,
    disputedUnderpaymentFormatted: formatCents(conditionalUnderpaymentCents, currency),
    waitingPeriodAdjustedPayoutCents,
    waitingPeriodAdjustedPayoutFormatted: formatCents(waitingPeriodAdjustedPayoutCents, currency),
    waitingPeriodAdjustedUnderpaymentCents: flaggedAmountCents,
    waitingPeriodAdjustedUnderpaymentFormatted: formatCents(flaggedAmountCents, currency),
    flaggedAmountCents,
    flaggedAmountFormatted: formatCents(flaggedAmountCents, currency),
    disputedAmountCents: flaggedAmountCents,
    disputedAmountFormatted: formatCents(flaggedAmountCents, currency),
    disputedAmount: centsToAmount(flaggedAmountCents),
    kpiLabel,
    gauge: {
      currentCents: payerAssessedOrOfferCents,
      lawfulCapCents: lawfulPayoutBeforeWaitingCents,
      maxScaleCents,
      capRatio,
      assessedRatio,
      severity: !waitingCleared ? "WARN" : flaggedAmountCents > 0 ? "CRITICAL" : "PASS",
    },
    lineItems,
  };

  const regulatoryFindings = [];
  if (mc.violation) {
    regulatoryFindings.push({
      findingId: "CUSTOM_CN_NFRA_2021_7_MARKETING_VIOLATION",
      severity: "HIGH",
      ruleId: "CN_NFRA_SHORT_TERM_2021_7",
      citation: "银保监办发〔2021〕7号",
      title: "短期健康险检出违规续保宣传用语或缺失“不保证续保”声明",
      detail: `在粘贴文本中检出短期健康险禁用表述 [${mc.prohibitedTermsDetected.join("、") || "缺失“不保证续保”披露"}]，涉嫌违反银保监办发〔2021〕7号规定，可向国家金融监督管理总局（12378）提请核查。`,
    });
  }

  regulatoryFindings.push({
    findingId: !waitingCleared
      ? "CUSTOM_CN_WAITING_PERIOD_WARNING"
      : flaggedAmountCents > 0
        ? "CUSTOM_CN_ART17_UNDERPAYMENT_DISPUTE"
        : "CUSTOM_CN_ART17_EXCLUSION_REVIEW",
    severity: !waitingCleared ? "WARN" : flaggedAmountCents > 0 ? "CRITICAL" : "HIGH",
    ruleId: "CN_INSURANCE_LAW_16_17_23_24",
    citation: "《中华人民共和国保险法》第十七条",
    title: !waitingCleared
      ? `等待期预警：保单第 ${effectivePolicyDay} 天 < ${effectiveWaitingDays} 天等待期`
      : flaggedAmountCents > 0
        ? `自定义理赔存在 ${formatCents(flaggedAmountCents, currency)} 争议少赔差额（第17条免责条款核验）`
        : "《保险法》第十七条免责条款显著提示与明确说明义务核查",
    detail: !waitingCleared
      ? `${waitingPeriodAudit.advisory} 若排除等待期免责，条件争议少赔差额为 ${formatCents(conditionalUnderpaymentCents, currency)}。`
      : flaggedAmountCents > 0
        ? `总费用 ${formatCents(grossBilledCents, currency)} 扣除医保统筹 ${formatCents(allowedOrSocialCents, currency)} 及免赔额 ${formatCents(deductibleCents, currency)} 后，依法应赔付 ${formatCents(lawfulPayoutBeforeWaitingCents, currency)}，对比保司拟赔 ${formatCents(payerAssessedOrOfferCents, currency)} 少赔 ${formatCents(flaggedAmountCents, currency)}；若保司援引免责条款扣减，须举证已履行第17条显著提示及明确说明义务。`
        : "若保险人援引格式合同免责条款拒赔或扣减赔款，须举证证明已履行《保险法》第十七条规定的显著提示及明确说明义务，否则免责条款不产生效力。",
  });

  regulatoryFindings.push({
    findingId:
      art23Track?.status === "OVERDUE"
        ? "CUSTOM_CN_ART23_24_OVERDUE"
        : "CUSTOM_CN_ART23_24_TIMELINE_CHECK",
    severity: art23Track?.status === "OVERDUE" ? "HIGH" : "MEDIUM",
    ruleId: "CN_INSURANCE_LAW_16_17_23_24",
    citation: "《中华人民共和国保险法》第二十三条、第二十四条",
    title:
      art23Track?.status === "OVERDUE"
        ? `核赔已超过 30 日法定复杂核定上限（逾期 +${art23Track.overdueDays} 天）`
        : `30 日法定复杂核定期限核查（剩余 ${art23Track?.remainingDays ?? 0} 天）`,
    detail: `申请日期 ${effectiveDeterminationDate}${dateInferred ? "（默认推算）" : ""}，30 日法定核定截止日为 ${art23Track?.deadlineIso ?? effectiveAuditDate}；核定拒赔须于 3 日内出具载明理由的书面拒赔通知书，达成协议后 10 日内赔付。`,
  });

  const statutoryRuleIds = mc.violation
    ? ["CN_NFRA_SHORT_TERM_2021_7", "CN_INSURANCE_LAW_16_17_23_24"]
    : ["CN_INSURANCE_LAW_16_17_23_24", "CN_NFRA_SHORT_TERM_2021_7"];

  const recommendedAppealTrack = {
    trackId: "nfra-regulatory-complaint",
    label: "保司正式书面异议 + 国家金融监督管理总局 (12378) 合规核查申诉",
    filingDeadline: art23Track?.deadlineIso ?? shiftIsoDate(effectiveDeterminationDate, 30),
    overdueDays: art23Track?.overdueDays ?? 0,
    remainingDays: art23Track?.remainingDays ?? 0,
    urgency: art23Track?.status === "OVERDUE" ? "OVERDUE" : "HIGH",
    primaryCitations: mc.violation
      ? [
          "银保监办发〔2021〕7号",
          "《中华人民共和国保险法》第十七条",
          "《中华人民共和国保险法》第二十三条",
          "《中华人民共和国保险法》第二十四条",
        ]
      : [
          "《中华人民共和国保险法》第十七条",
          "《中华人民共和国保险法》第二十三条",
          "《中华人民共和国保险法》第二十四条",
        ],
  };

  const consentPrompt = `CN-NFRA: verify Art.17/23/24 30d claim cap & 2021 No.7 short-term rules for ${effectiveDeterminationDate} (0 PII).`;

  const zeroPiiPeerQuery = {
    consentPrompt,
    consentPromptLength: consentPrompt.length,
    rawPiiBytes: 0,
    toolCalls: [
      {
        action: "lookup_statutory_rights",
        arguments: {
          jurisdiction: "CN-NFRA",
          category: mc.violation ? "SHORT_TERM_RENEWAL" : "EXCLUSION_NOTICE",
          policyTermDays: extracted.policyTermDays,
          marketingFlags: [...mc.prohibitedTermsDetected],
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
    `自定义中国理赔核验：总费用 ${formatCents(grossBilledCents, currency)} − 医保统筹 ${formatCents(allowedOrSocialCents, currency)} = 剩余 ${formatCents(remainingAfterSocialCents, currency)}（免赔额 ${formatCents(deductibleCents, currency)}）。`,
    `保司拟赔 ${formatCents(payerAssessedOrOfferCents, currency)} vs 依法应赔 ${formatCents(waitingPeriodAdjustedPayoutCents, currency)}（争议少赔 ${formatCents(flaggedAmountCents, currency)}）。`,
    art23Track?.status === "OVERDUE"
      ? `核赔时效：已历时 ${deadlineAudit.elapsedDays} 天，超出《保险法》第23条 30 日上限 +${art23Track.overdueDays} 天。`
      : `核赔时效：30 日复杂核定截止日 ${art23Track?.deadlineIso ?? effectiveAuditDate}（剩余 ${art23Track?.remainingDays ?? 0} 天${dateInferred ? "，日期为默认推算" : ""}）。`,
    ...(mc.violation
      ? [
          `短期健康险宣传核查（银保监办发〔2021〕7号）：检出禁用词 [${mc.prohibitedTermsDetected.join("、") || "无"}]。`,
        ]
      : []),
  ];

  return {
    ok: true,
    isCustomDocument: true,
    caseId: "custom-document",
    jurisdiction,
    claimType,
    auditDate: effectiveAuditDate,
    determinationDate: effectiveDeterminationDate,
    dateInferred,
    policyDay: effectivePolicyDay,
    extractedFields: mergedExtractedFields,
    financialAudit,
    waitingPeriodAudit,
    marketingComplianceAudit: mc,
    deadlineAudit,
    regulatoryFindings,
    recommendedAppealTrack,
    statutoryRuleIds,
    statutoryRules: statutoryRuleIds.map((id) => getStatutoryRuleById(id)).filter(Boolean),
    zeroPiiPeerQuery,
    summaryLines,
    disclaimer: DISCLAIMER,
  };
}
