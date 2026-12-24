// Zero-dependency deterministic 9-priority PII redactor (US + China medical/insurance)
// with unserializable local-only AirlockVault, lossless local rehydrate(), and zero-echo detectRawPii().

const VAULT_STORAGE = new WeakMap();
const UTF8_ENCODER = new TextEncoder();

const PLACEHOLDER_EXACT_RE = /^\[(?:SSN|CN_ID|MRN|POLICY_ID|EMAIL|PHONE|DOB|PATIENT|HOSPITAL|ADDRESS)_\d+\]$/;
const PLACEHOLDER_GLOBAL_RE = /\[(?:SSN|CN_ID|MRN|POLICY_ID|EMAIL|PHONE|DOB|PATIENT|HOSPITAL|ADDRESS)_\d+\]/g;

const CN_PROVINCE_CODES = new Set([
  "11", "12", "13", "14", "15",
  "21", "22", "23",
  "31", "32", "33", "34", "35", "36", "37",
  "41", "42", "43", "44", "45", "46",
  "50", "51", "52", "53", "54",
  "61", "62", "63", "64", "65",
  "71", "81", "82",
]);

const CN_ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const CN_ID_CHECK_TABLE = ["1", "0", "X", "9", "8", "7", "6", "5", "4", "3", "2"];

export const COVERAGE_MODE = "deterministic-structured+pattern";

export const PII_CATEGORIES = Object.freeze([
  "US_SSN",
  "CN_ID",
  "MRN",
  "POLICY_ID",
  "EMAIL",
  "PHONE",
  "DOB",
  "PERSON_NAME",
  "FACILITY_NAME",
  "ADDRESS",
]);

const CATEGORY_TO_PREFIX = Object.freeze({
  US_SSN: "SSN",
  CN_ID: "CN_ID",
  MRN: "MRN",
  POLICY_ID: "POLICY_ID",
  EMAIL: "EMAIL",
  PHONE: "PHONE",
  DOB: "DOB",
  PERSON_NAME: "PATIENT",
  FACILITY_NAME: "HOSPITAL",
  ADDRESS: "ADDRESS",
});

function utf8ByteLength(str) {
  return UTF8_ENCODER.encode(String(str)).byteLength;
}

function generateVaultId() {
  if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
    const bytes = new Uint8Array(8);
    globalThis.crypto.getRandomValues(bytes);
    return `vault_${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
  }
  return `vault_${Date.now().toString(16)}_${Math.floor(Math.random() * 1e9).toString(16)}`;
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function isAsciiWordChar(ch) {
  return Boolean(ch) && /[A-Za-z0-9_]/.test(ch);
}

/**
 * Validates the GB 11643-1999 ISO 7064 MOD 11-2 checksum of an 18-digit China Resident ID.
 * Also validates GB/T 2260 province code and real Gregorian birth date (1900..2099).
 */
export function isValidCnIdChecksum(candidate) {
  if (typeof candidate !== "string" || !/^\d{17}[\dXx]$/.test(candidate)) {
    return false;
  }
  if (!isValidCnIdStructure(candidate)) {
    return false;
  }
  let sum = 0;
  for (let i = 0; i < 17; i += 1) {
    sum += Number(candidate[i]) * CN_ID_WEIGHTS[i];
  }
  const expected = CN_ID_CHECK_TABLE[sum % 11];
  return candidate[17].toUpperCase() === expected;
}

function isValidCnIdStructure(candidate) {
  if (typeof candidate !== "string" || !/^\d{17}[\dXx]$/.test(candidate)) {
    return false;
  }
  const province = candidate.slice(0, 2);
  if (!CN_PROVINCE_CODES.has(province)) {
    return false;
  }
  const year = Number(candidate.slice(6, 10));
  const month = Number(candidate.slice(10, 12));
  const day = Number(candidate.slice(12, 14));
  if (year < 1900 || year > 2099 || month < 1 || month > 12 || day < 1 || day > 31) {
    return false;
  }
  const dt = new Date(Date.UTC(year, month - 1, day));
  return (
    dt.getUTCFullYear() === year &&
    dt.getUTCMonth() === month - 1 &&
    dt.getUTCDate() === day
  );
}

/**
 * Local-only unserializable Vault.
 * Raw PII mappings live solely inside a module-private WeakMap.
 * Calling JSON.stringify(), Object.keys(), or console.log() NEVER leaks raw values.
 */
export class AirlockVault {
  constructor(vaultId = generateVaultId()) {
    Object.defineProperty(this, "vaultId", {
      value: String(vaultId),
      enumerable: true,
      writable: false,
      configurable: false,
    });
    VAULT_STORAGE.set(this, {
      tokenToRaw: new Map(),
      rawToToken: new Map(),
      tokenToCategory: new Map(),
      counters: new Map(),
      trackedEntities: new Map(),
    });
  }

  get tokenCount() {
    const state = VAULT_STORAGE.get(this);
    return state ? state.tokenToRaw.size : 0;
  }

  get categories() {
    const state = VAULT_STORAGE.get(this);
    if (!state) return [];
    return Array.from(new Set(state.tokenToCategory.values()));
  }

  has(placeholder) {
    const state = VAULT_STORAGE.get(this);
    return Boolean(state && state.tokenToRaw.has(placeholder));
  }

  placeholders() {
    const state = VAULT_STORAGE.get(this);
    return state ? Array.from(state.tokenToRaw.keys()) : [];
  }

  toJSON() {
    return {
      vaultId: this.vaultId,
      tokenCount: this.tokenCount,
      categories: this.categories,
      serializable: false,
    };
  }

  toString() {
    return `[AirlockVault vaultId=${this.vaultId} tokenCount=${this.tokenCount} serializable=false]`;
  }

  [Symbol.for("nodejs.util.inspect.custom")]() {
    return this.toJSON();
  }
}

function getOrCreatePlaceholder(vault, category, rawValue) {
  const state = VAULT_STORAGE.get(vault);
  const key = `${category}::${rawValue}`;
  if (state.rawToToken.has(key)) {
    return state.rawToToken.get(key);
  }
  const prefix = CATEGORY_TO_PREFIX[category] || "PII";
  const nextIndex = (state.counters.get(prefix) || 0) + 1;
  state.counters.set(prefix, nextIndex);
  const placeholder = `[${prefix}_${nextIndex}]`;
  state.rawToToken.set(key, placeholder);
  state.tokenToRaw.set(placeholder, rawValue);
  state.tokenToCategory.set(placeholder, category);
  return placeholder;
}

function isAlreadyPlaceholder(value) {
  const trimmed = String(value).trim();
  if (!trimmed) return true;
  if (PLACEHOLDER_EXACT_RE.test(trimmed)) return true;
  // Also skip values composed solely of placeholders and punctuation/spaces
  const withoutPlaceholders = trimmed.replace(PLACEHOLDER_GLOBAL_RE, "").replace(/[\s()[\].,;:/-]+/g, "");
  return withoutPlaceholders.length === 0;
}

function collectPlaceholderRanges(text) {
  const ranges = [];
  PLACEHOLDER_GLOBAL_RE.lastIndex = 0;
  let m;
  while ((m = PLACEHOLDER_GLOBAL_RE.exec(text)) !== null) {
    ranges.push([m.index, m.index + m[0].length]);
  }
  return ranges;
}

function overlapsRange(start, end, ranges) {
  for (let i = 0; i < ranges.length; i += 1) {
    if (start < ranges[i][1] && end > ranges[i][0]) {
      return true;
    }
  }
  return false;
}

function collectEmailRanges(text) {
  const ranges = [];
  const re = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    ranges.push([m.index, m.index + m[0].length]);
  }
  return ranges;
}

const EN_NON_NAME_WORDS = new Set([
  "a", "an", "the", "and", "or", "but", "for", "nor", "not", "no", "of", "in", "on", "at", "to",
  "from", "by", "with", "about", "as", "into", "through", "during", "before", "after", "above",
  "below", "under", "over", "between", "this", "that", "these", "those", "here", "there", "is",
  "are", "was", "were", "be", "been", "being", "have", "has", "had", "do", "does", "did", "will",
  "would", "shall", "should", "can", "could", "may", "might", "must", "asking", "writing",
  "appealing", "requesting", "seeking", "calling", "checking", "looking", "trying", "having",
  "getting", "using", "filing", "sending", "eligible", "covered", "insured", "uninsured",
  "denied", "approved", "interested", "concerned", "confused", "unsure", "sure", "ready", "able",
  "unable", "happy", "sorry", "please", "thank", "thanks", "hello", "dear", "yes",
  "act", "law", "code", "rule", "rules", "section", "title", "part", "cfr", "usc", "statute",
  "statutory", "federal", "state", "rights", "surprises", "surprise", "affordable", "care",
  "health", "healthcare", "medical", "medicine", "clinical", "hospital", "clinic", "center",
  "centre", "trauma", "emergency", "department", "room", "facility", "provider", "physician",
  "doctor", "nurse", "patient", "member", "subscriber", "enrollee", "policy", "plan", "claim",
  "claims", "denial", "appeal", "appeals", "review", "external", "internal", "expedited",
  "urgent", "independent", "organization", "insurer", "insurance", "payer", "carrier", "company",
  "group", "network", "out", "billed", "charges", "charge", "cost", "sharing", "cap",
  "deductible", "coinsurance", "copay", "copayment", "qualifying", "payment", "amount", "balance",
  "bill", "billing", "explanation", "benefits", "eob", "medicare", "medicaid", "erisa", "hipaa",
  "aca", "nsa", "iro", "nfra", "aetna", "cigna", "humana", "anthem", "kaiser", "oncology",
  "cancer", "therapy", "targeted", "oral", "drug", "prescription", "formulary", "surgery",
  "acute", "chronic", "stage", "level", "service", "date", "determination", "adverse", "notice",
  "summary", "report", "record", "records", "privacy", "security", "airlock", "receipt", "chain",
  "audit", "auditor", "assistant", "agent", "desk", "lens", "claimlens", "synthetic", "demo",
  "test", "sample", "case", "unit", "suite", "building", "floor", "street", "avenue", "road",
  "drive", "boulevard", "court", "terrace", "parkway", "place", "county", "city", "china",
  "america", "united", "states", "pacific", "metro",
]);

const EN_NON_NAME_PHRASES = new Set([
  "blue cross",
  "blue shield",
  "new york",
  "los angeles",
  "san francisco",
  "san diego",
  "san jose",
  "las vegas",
  "no surprises",
  "united states",
  "united healthcare",
  "short term",
  "long term",
  "open agentic",
  "neuro san",
]);

const ZH_COMPOUND_SURNAMES = new Set([
  "欧阳", "太史", "端木", "上官", "司马", "东方", "独孤", "南宫", "万俟", "闻人",
  "夏侯", "诸葛", "尉迟", "公羊", "赫连", "澹台", "皇甫", "宗政", "濮阳", "公冶",
  "太叔", "申屠", "公孙", "慕容", "仲孙", "钟离", "长孙", "宇文", "司徒", "鲜于",
  "司空", "闾丘", "子车", "亓官", "司寇", "巫马", "公西", "颛孙", "壤驷", "公良",
  "漆雕", "乐正", "宰父", "谷梁", "拓跋", "夹谷", "轩辕", "令狐", "段干", "百里",
  "呼延", "东郭", "南门", "羊舌", "微生", "公户", "公玉", "公仪", "梁丘", "公仲",
  "公上", "公门", "公山", "公坚", "左丘", "公伯", "西门", "公祖", "第五", "公乘",
  "贯丘", "公皙", "南荣", "东里", "东宫", "仲长", "子书", "子桑", "即墨", "达奚",
  "褚师",
]);

const ZH_TRAILING_BOUNDARY_RE = /(?:先生|女士|小姐|同志|本人|家属|依据|根据|按照|申请|提出|要求|需要|已经|可以|应当|必须|住院|就诊|出院|门诊|理赔|投保|参保|自付|自费|医保|费用|账单|保单|身份证|电话|手机|邮箱|地址|表示|希望|想要|查询|核查|申诉|复议|起诉|确认|提交|购买|办理|患有|确诊|接受|使用|收到|认为|觉得|目前|现在|今年|去年|此前)/;
const ZH_HARD_PARTICLES = new Set([
  "的", "于", "在", "因", "与", "和", "及", "向", "由", "从", "对", "将", "把", "被",
  "是", "有", "无", "已", "未", "曾", "可", "应", "须", "想", "要", "请", "需", "拟",
  "称", "说", "问", "来", "去", "给", "让", "帮", "替", "就", "曾",
]);

const ZH_NON_NAME_WORDS = new Set([
  "本人", "家属", "亲属", "配偶", "子女", "父母", "患者", "病人", "投保", "投保人", "被保",
  "被保险人", "受益", "受益人", "保险", "保险人", "医生", "医师", "专家", "代理", "代理人",
  "律师", "用户", "访客", "客户", "会员", "成员", "员工", "人员", "代表", "女士", "先生",
  "信息", "资料", "姓名", "名字", "身份", "身份证", "隐私", "数据", "记录", "病历", "病情",
  "症状", "诊断", "治疗", "手术", "住院", "门诊", "用药", "靶向", "费用", "账单", "金额",
  "明细", "责任", "自付", "自费", "报销", "赔付", "理赔", "拒赔", "申诉", "复议", "复审",
  "维权", "投诉", "权益", "权利", "义务", "条款", "合同", "保单", "医保", "统筹", "免赔",
  "免赔额", "等待", "等待期", "续保", "核查", "审计", "评估", "计算", "查询", "申请", "提交",
  "说明", "告知", "提示", "通知", "决定", "结论", "结果", "情况", "问题", "需求", "意见",
  "建议", "同意", "拒绝", "放弃", "依据", "根据", "按照", "违反", "符合", "满足", "超过",
  "低于", "达到", "处于", "属于", "需要", "可以", "应当", "必须", "不能", "无法", "没有",
  "已经", "正在", "计划", "希望", "想要", "准备", "来自", "位于", "医疗", "医院", "中国",
  "美国", "短期", "长期", "商业", "健康", "重疾", "意外", "年龄", "性别", "地址", "电话",
  "手机", "邮箱", "编号", "号码", "日期", "时间", "个人", "普通", "急诊", "肿瘤", "癌症",
  "癌症患者", "成年", "未成年", "一名", "一位", "一个", "初次", "首次", "再次", "本次",
  "此前", "目前", "现在", "通过", "关于", "对于", "如果", "因为", "所以", "但是", "或者",
]);

function isValidEnPersonName(candidate) {
  const trimmed = String(candidate || "").trim();
  if (!trimmed) return false;
  if (EN_NON_NAME_PHRASES.has(trimmed.toLowerCase())) return false;
  const parts = trimmed.split(/\s+/);
  if (parts.length < 2 || parts.length > 3) return false;
  let fullWordCount = 0;
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    if (i === 1 && parts.length === 3 && /^[A-Z]\.?$/.test(part)) {
      continue;
    }
    if (!/^[A-Z][a-z]{1,20}(?:[-'][A-Z][a-z]{1,20})?$/.test(part)) {
      return false;
    }
    if (EN_NON_NAME_WORDS.has(part.toLowerCase())) {
      return false;
    }
    fullWordCount += 1;
  }
  return fullWordCount >= 2;
}

function extractConservativeZhName(rawRun, followedByPunctOrEnd) {
  if (!rawRun || rawRun.length < 2) return "";
  let candidate = rawRun;
  // Cut before any known 2-char trailing verb/noun boundary
  const boundaryIdx = candidate.search(ZH_TRAILING_BOUNDARY_RE);
  if (boundaryIdx === 0) return "";
  if (boundaryIdx > 0) {
    candidate = candidate.slice(0, boundaryIdx);
  }
  if (candidate.length < 2) return "";
  // Reject if starting with a hard grammatical particle
  if (ZH_HARD_PARTICLES.has(candidate[0])) return "";
  // Trim at the first hard particle from index 2 onward
  for (let i = 2; i < candidate.length; i += 1) {
    if (ZH_HARD_PARTICLES.has(candidate[i])) {
      candidate = candidate.slice(0, i);
      break;
    }
  }
  if (candidate.length > 4) {
    const hasCompound = ZH_COMPOUND_SURNAMES.has(candidate.slice(0, 2));
    candidate = candidate.slice(0, hasCompound ? 4 : 3);
  }
  if (candidate.length === 4) {
    const hasCompound = ZH_COMPOUND_SURNAMES.has(candidate.slice(0, 2));
    if (!hasCompound) {
      // Only allow 4-char non-compound if directly terminated by punctuation/end AND no trailing particle/non-name suffix
      if (!followedByPunctOrEnd || ZH_NON_NAME_WORDS.has(candidate.slice(2))) {
        candidate = candidate.slice(0, 3);
      }
    }
  }
  if (candidate.length < 2) return "";
  // Reject domain nouns / roles / verbs (exact match or leading 2-char non-name prefix)
  if (ZH_NON_NAME_WORDS.has(candidate)) return "";
  if (candidate.length >= 2 && ZH_NON_NAME_WORDS.has(candidate.slice(0, 2))) return "";
  if (candidate.length >= 3 && ZH_NON_NAME_WORDS.has(candidate.slice(0, 3))) return "";
  if (candidate.length >= 3 && ZH_HARD_PARTICLES.has(candidate[1])) return "";
  return candidate;
}

function trimTrailingBoundaryLabel(value) {
  // Trim if a subsequent field label was accidentally pulled into a single-line record
  const nextLabelRe = /\s+(?:DOB|D\.O\.B\.|Date\s+of\s+Birth|Birth\s*Date|Synthetic\s+SSN|SSN|Policy\s*(?:ID|No\.?|#)|Member\s*ID|MRN|Phone|Tel|Email|Facility|Hospital|Provider|Address|Service|EOB|Adverse|Claim|出生日期|身份证号?|保单号|住院号|病案号|电话|手机|邮箱|就诊医院|地址)[:：]/i;
  const idx = value.search(nextLabelRe);
  if (idx > 0) {
    return value.slice(0, idx).trim();
  }
  return value.trim();
}

function trimFacilitySuffix(value) {
  let clean = trimTrailingBoundaryLabel(value);
  // Keep clinical status parentheticals (e.g. "(Out-of-Network Emergency Department)") intact for audit rules
  const statusParen = clean.search(/\s*\((?:Out-of-Network|In-Network|OON|IN|Emergency|Non-Contracted|非定点|定点|三甲|公立|私立)/i);
  if (statusParen > 0) {
    clean = clean.slice(0, statusParen).trim();
  }
  clean = clean.replace(/[\s,.;:，。；：-]+$/, "").trim();
  return clean;
}

function trimPersonName(value) {
  let clean = trimTrailingBoundaryLabel(value);
  const demoParen = clean.search(/\s*\((?:Synthetic|Demo|Test|Member|Patient|Insured|模拟|测试)/i);
  if (demoParen > 0) {
    clean = clean.slice(0, demoParen).trim();
  }
  clean = clean.replace(/[\s,.;:，。；：-]+$/, "").trim();
  return clean;
}

function trimAddress(value) {
  let clean = trimTrailingBoundaryLabel(value);
  clean = clean.replace(/[\s,;，；]+$/, "").trim();
  return clean;
}

function applyRuleSpans(text, category, findSpans, state) {
  const placeholderRanges = collectPlaceholderRanges(text);
  const rawSpans = findSpans(text, placeholderRanges);
  if (!rawSpans.length) return text;

  // Sort by start ascending, longer span first for deterministic tie-breaking, drop overlaps
  rawSpans.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const accepted = [];
  let lastEnd = -1;
  for (const span of rawSpans) {
    if (span.start < lastEnd) continue;
    if (overlapsRange(span.start, span.end, placeholderRanges)) continue;
    const rawVal = text.slice(span.start, span.end);
    if (!rawVal || isAlreadyPlaceholder(rawVal)) continue;
    accepted.push({ ...span, rawVal });
    lastEnd = span.end;
  }
  if (!accepted.length) return text;

  let out = "";
  let cursor = 0;
  for (const item of accepted) {
    out += text.slice(cursor, item.start);
    const spanCategory = item.category || category;
    const placeholder = state.dryRun
      ? `[${CATEGORY_TO_PREFIX[spanCategory] || "PII"}_0]`
      : getOrCreatePlaceholder(state.vault, spanCategory, item.rawVal);
    out += placeholder;
    cursor = item.end;

    const finding = {
      category: spanCategory,
      placeholder,
      start: item.start,
      end: item.end,
      length: utf8ByteLength(item.rawVal),
    };
    if (state.path) {
      finding.path = state.path;
    }
    if (typeof item.checksumValid === "boolean") {
      finding.checksumValid = item.checksumValid;
    }
    state.findings.push(finding);

    if (item.trackEntity && item.rawVal.length >= 2) {
      state.discoveredEntities.push({ category: spanCategory, rawVal: item.rawVal });
      if (!state.dryRun && state.vault) {
        const vState = VAULT_STORAGE.get(state.vault);
        if (vState && !vState.trackedEntities.has(item.rawVal)) {
          vState.trackedEntities.set(item.rawVal, spanCategory);
        }
      }
    }
  }
  out += text.slice(cursor);
  return out;
}

function findRegexGroupSpans(text, regex, groupIndex = 0, validator = null) {
  const spans = [];
  const flags = regex.flags.includes("g") ? regex.flags : `${regex.flags}g`;
  const re = new RegExp(regex.source, flags);
  let m;
  while ((m = re.exec(text)) !== null) {
    const full = m[0];
    if (!full) {
      re.lastIndex += 1;
      continue;
    }
    if (groupIndex === 0) {
      const start = m.index;
      const end = start + full.length;
      if (!validator || validator(full, m, start, end)) {
        spans.push({ start, end });
      }
    } else {
      const captured = m[groupIndex];
      if (!captured) continue;
      const relOffset = full.lastIndexOf(captured);
      if (relOffset < 0) continue;
      const start = m.index + relOffset;
      const end = start + captured.length;
      if (!validator || validator(captured, m, start, end)) {
        spans.push({ start, end });
      }
    }
  }
  return spans;
}

function findEntityLiteralSpans(text, entities) {
  const spans = [];
  // Sort longest first so "St. Jude Metro Trauma Center" beats shorter fragments
  const sorted = [...entities].sort((a, b) => b.rawVal.length - a.rawVal.length);
  for (const ent of sorted) {
    const raw = ent.rawVal;
    if (!raw || raw.length < 2 || isAlreadyPlaceholder(raw)) continue;
    const isAsciiOnly = /^[\x00-\x7F]+$/.test(raw);
    const re = new RegExp(escapeRegExp(raw), "g");
    let m;
    while ((m = re.exec(text)) !== null) {
      const start = m.index;
      const end = start + raw.length;
      if (isAsciiOnly) {
        const before = start > 0 ? text[start - 1] : "";
        const after = end < text.length ? text[end] : "";
        if (isAsciiWordChar(before) || isAsciiWordChar(after)) {
          continue;
        }
      }
      spans.push({ start, end, category: ent.category });
    }
  }
  return spans;
}

function normalizeKnownEntities(options = {}) {
  const entities = [];
  const names = [
    ...(Array.isArray(options.knownNames) ? options.knownNames : []),
    ...(Array.isArray(options.knownEntities?.names) ? options.knownEntities.names : []),
  ];
  const hospitals = [
    ...(Array.isArray(options.knownHospitals) ? options.knownHospitals : []),
    ...(Array.isArray(options.knownEntities?.hospitals) ? options.knownEntities.hospitals : []),
  ];
  const addresses = [
    ...(Array.isArray(options.knownAddresses) ? options.knownAddresses : []),
    ...(Array.isArray(options.knownEntities?.addresses) ? options.knownEntities.addresses : []),
  ];
  for (const n of names) {
    if (typeof n === "string" && n.trim().length >= 2) {
      entities.push({ category: "PERSON_NAME", rawVal: n.trim() });
    }
  }
  for (const h of hospitals) {
    if (typeof h === "string" && h.trim().length >= 2) {
      entities.push({ category: "FACILITY_NAME", rawVal: h.trim() });
    }
  }
  for (const a of addresses) {
    if (typeof a === "string" && a.trim().length >= 4) {
      entities.push({ category: "ADDRESS", rawVal: a.trim() });
    }
  }
  return entities;
}

function redactStringInternal(input, state, options) {
  let text = String(input);
  const strictCnIdChecksum = Boolean(options.strictCnIdChecksum);

  // Priority 1: US SSN (hyphenated or labeled 9-digit)
  text = applyRuleSpans(
    text,
    "US_SSN",
    (src) => [
      ...findRegexGroupSpans(src, /(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/g, 0),
      ...findRegexGroupSpans(
        src,
        /(?:(?:Synthetic\s+)?SSN|Social\s+Security(?:\s+(?:Number|No\.?|#))?)[:：\s#-]*(\d{3}[-\s]?\d{2}[-\s]?\d{4}|\d{9})(?!\d)/gi,
        1
      ),
    ],
    state
  );

  // Priority 2: China 18-digit Resident ID (valid province + Gregorian birth date + checksum aware) + labeled 15-digit
  text = applyRuleSpans(
    text,
    "CN_ID",
    (src) => {
      const spans = [];
      // Labeled 18-digit or 15-digit CN ID
      const labeledRe = /(?:(?:Synthetic\s+)?(?:CN[\s_-]?ID|Resident\s*ID)|居民身份证号?|身份证号?|证件号)[:：\s#-]*([1-9]\d{5}(?:(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]|\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}))(?!\d)/gi;
      let m;
      while ((m = labeledRe.exec(src)) !== null) {
        const cap = m[1];
        const rel = m[0].lastIndexOf(cap);
        const start = m.index + rel;
        const end = start + cap.length;
        if (cap.length === 18) {
          if (isValidCnIdStructure(cap)) {
            spans.push({ start, end, checksumValid: isValidCnIdChecksum(cap) });
          }
        } else {
          spans.push({ start, end });
        }
      }
      // Unlabeled 18-digit CN ID
      const bareRe = /(?<!\d)([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)/g;
      while ((m = bareRe.exec(src)) !== null) {
        const cap = m[1];
        if (!isValidCnIdStructure(cap)) continue;
        const checksumValid = isValidCnIdChecksum(cap);
        if (strictCnIdChecksum && !checksumValid) continue;
        spans.push({ start: m.index, end: m.index + cap.length, checksumValid });
      }
      return spans;
    },
    state
  );

  // Priority 3: Medical Record Number (MRN / 病案号 / 住院号)
  text = applyRuleSpans(
    text,
    "MRN",
    (src) => {
      const emailRanges = collectEmailRanges(src);
      const validMrn = (val, _m, start, end) =>
        /\d/.test(val) && !overlapsRange(start, end, emailRanges);
      return [
        ...findRegexGroupSpans(
          src,
          /(?:MRN|Medical\s+Record(?:\s+(?:Number|No\.?|ID|#))?|Chart\s*(?:Number|No\.?|ID|#)|病案号|住院号|门诊号|就诊卡号)(?:\s*[:：#]\s*|\s+)([A-Za-z0-9][A-Za-z0-9-]{3,23})\b/gi,
          1,
          validMrn
        ),
        ...findRegexGroupSpans(
          src,
          /\b(?:MRN|ONC|ZY|MEDREC)-[A-Za-z0-9-]{4,18}\b/g,
          0,
          validMrn
        ),
      ];
    },
    state
  );

  // Priority 4: Policy / Member / Group ID (保单号 / Policy # / Member ID)
  text = applyRuleSpans(
    text,
    "POLICY_ID",
    (src) => {
      const emailRanges = collectEmailRanges(src);
      const validPolicy = (val, _m, start, end) =>
        /\d/.test(val) && !overlapsRange(start, end, emailRanges);
      return [
        ...findRegexGroupSpans(
          src,
          /(?:Policy\s*(?:ID|Number|No\.?|#)|Member\s*(?:ID|Number|No\.?|#)|Group\s*(?:ID|Number|No\.?|#)|Subscriber\s*(?:ID|Number|No\.?|#)|保险单号|保单编号|保单号|会员号)(?:\s*[:：#]\s*|\s+)([A-Za-z0-9][A-Za-z0-9-]{4,26})\b/gi,
          1,
          validPolicy
        ),
        ...findRegexGroupSpans(
          src,
          /\b(?:BCBS|UHC|AETNA|CIGNA|HUMANA|ANTHEM|KAISER|CN-MED|POL|GRP|MEM)-[A-Za-z0-9-]{4,24}\b/g,
          0,
          validPolicy
        ),
      ];
    },
    state
  );

  // Priority 5: Email addresses
  text = applyRuleSpans(
    text,
    "EMAIL",
    (src) => findRegexGroupSpans(src, /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, 0),
    state
  );

  // Priority 6: Phone numbers (US 10-digit formats & CN 11-digit mobile / +86)
  text = applyRuleSpans(
    text,
    "PHONE",
    (src) => [
      // US parenthesized area code: (212) 555-0194 or +1 (212) 555-0194
      ...findRegexGroupSpans(src, /(?:\+1[\s.-]?)?\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)/g, 0),
      // US separated 10-digit: 212-555-0194, +1-415-555-0137, 415.555.0137
      ...findRegexGroupSpans(src, /(?:\+1[\s.-]?)?(?<!\d)[2-9]\d{2}[-.\s]\d{3}[-.\s]\d{4}(?!\d)/g, 0),
      // CN 11-digit mobile: +86 138-0013-8000, 138-0013-8000, 13800138000
      ...findRegexGroupSpans(src, /(?:\+?86[\s-]?)?(?<!\d)1[3-9]\d[\s-]?\d{4}[\s-]?\d{4}(?!\d)/g, 0),
      // Labeled compact US 10-digit or CN landline
      ...findRegexGroupSpans(
        src,
        /(?:Phone|Tel|Telephone|Mobile|Cell|联系电话|手机号码?|电话|座机)[:：\s#-]*((?:\+?1[\s.-]?)?\d{10}|0\d{2,3}-?\d{7,8})(?!\d)/gi,
        1
      ),
    ],
    state
  );

  // Priority 7: Dates of Birth (labeled DOB / 出生日期 / Birth Date ONLY — preserves claim/EOB service dates!)
  text = applyRuleSpans(
    text,
    "DOB",
    (src) =>
      findRegexGroupSpans(
        src,
        /(?:DOB|D\.O\.B\.|Date\s+of\s+Birth|Birth\s*Date|出生日期|出生年月|生日)[:：\s#-]*((?:\d{4}[-/.年]\d{1,2}[-/.月]\d{1,2}日?)|(?:\d{1,2}[-/]\d{1,2}[-/]\d{2,4})|(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2},?\s+\d{4}))/gi,
        1
      ),
    state
  );

  // Priority 8: Patient / Member / Insured / Subscriber names
  // (explicit colon-delimited labels + conservative honorific / self-intro / unlabeled EN+ZH patterns + knownNames)
  text = applyRuleSpans(
    text,
    "PERSON_NAME",
    (src) => {
      const spans = [];
      // 8A: Explicit colon-delimited labels
      const re = /(?:Patient(?:\s+Name)?|Member(?:\s+Name)?|Subscriber(?:\s+Name)?|Insured(?:\s+Name)?|Enrollee|患者(?:姓名)?|被保险人|投保人|姓名)\s*[:：]\s*([^\n\r,;，；|·•\t]{2,48})/gi;
      let m;
      while ((m = re.exec(src)) !== null) {
        const rawCap = m[1];
        const cleaned = trimPersonName(rawCap);
        if (!cleaned || cleaned.length < 2 || isAlreadyPlaceholder(cleaned)) continue;
        const capOffset = m.index + m[0].indexOf(rawCap);
        // Handle bilingual name format like "林知夏 (Lin Zhixia)" -> mask both independently so standalone occurrences also match
        const bilingual = /^([\u4e00-\u9fa5]{2,8})\s*[（(]([A-Za-z][A-Za-z\s.'-]{1,30})[)）]$/.exec(cleaned);
        if (bilingual) {
          const zhStart = capOffset;
          const zhEnd = zhStart + bilingual[1].length;
          const enRel = cleaned.indexOf(bilingual[2]);
          const enStart = capOffset + enRel;
          const enEnd = enStart + bilingual[2].length;
          spans.push({ start: zhStart, end: zhEnd, trackEntity: true });
          spans.push({ start: enStart, end: enEnd, trackEntity: true });
        } else {
          spans.push({ start: capOffset, end: capOffset + cleaned.length, trackEntity: true });
        }
      }

      // 8B: English honorific person names: Dr. First Last, Mr./Mrs./Ms. First Last (case-sensitive!)
      const honorificRe = /\b(Dr|Mr|Mrs|Ms)\.?\s+([A-Z][a-z]{1,20}(?:[-'][A-Z][a-z]{1,20})?(?:\s+[A-Z]\.?)?\s+[A-Z][a-z]{1,20}(?:[-'][A-Z][a-z]{1,20})?)(?![A-Za-z])/g;
      while ((m = honorificRe.exec(src)) !== null) {
        const title = m[1];
        const nameCap = m[2];
        // Avoid street addresses like "742 Evergreen Dr. Springfield"
        if (title === "Dr") {
          const prefixSlice = src.slice(Math.max(0, m.index - 48), m.index);
          if (/(?:^|[\n,;:：·•])\s*\d{1,6}\s+(?:[A-Za-z0-9.'-]+\s+){1,4}$/.test(prefixSlice)) {
            continue;
          }
        }
        if (!isValidEnPersonName(nameCap)) continue;
        const nameStart = m.index + m[0].lastIndexOf(nameCap);
        spans.push({ start: nameStart, end: nameStart + nameCap.length, trackEntity: true });
      }

      // 8C: English self-introduction: "My name is First Last" / "I am First Last" / "I'm First Last"
      const introEnRe = /\b(?:[Mm]y\s+name\s+is|I\s+am|I'm)\s+([A-Z][a-z]{1,20}(?:[-'][A-Z][a-z]{1,20})?(?:\s+[A-Z]\.?)?\s+[A-Z][a-z]{1,20}(?:[-'][A-Z][a-z]{1,20})?)(?![A-Za-z])/g;
      while ((m = introEnRe.exec(src)) !== null) {
        const nameCap = m[1];
        if (!isValidEnPersonName(nameCap)) continue;
        const nameStart = m.index + m[0].lastIndexOf(nameCap);
        spans.push({ start: nameStart, end: nameStart + nameCap.length, trackEntity: true });
      }

      // 8D: Chinese unlabeled patterns without colon: "我是<2-4汉字>" / "患者<2-4汉字>" / "被保险人<2-4汉字>" / "投保人<2-4汉字>"
      // Use a lookahead for the Hanzi run so consecutive triggers (e.g., "我是被保险人林知夏" or "患者张伟...被保险人林知夏") are never swallowed.
      const zhUnlabeledRe = /(?:我是|患者|被保险人|投保人)[ \t]?(?=([\u4e00-\u9fa5]{2,8}))/g;
      while ((m = zhUnlabeledRe.exec(src)) !== null) {
        const rawRun = m[1];
        const runStart = m.index + m[0].length;
        const afterChar = src[runStart + rawRun.length] || "";
        const followedByPunctOrEnd = !afterChar || !/[\u4e00-\u9fa5]/.test(afterChar);
        const extracted = extractConservativeZhName(rawRun, followedByPunctOrEnd && rawRun.length <= 4);
        if (!extracted || isAlreadyPlaceholder(extracted)) continue;
        spans.push({ start: runStart, end: runStart + extracted.length, trackEntity: true });
      }

      return spans;
    },
    state
  );

  // Priority 9A: Hospital / Clinic / Provider / Facility identifiers (explicit colon-delimited labels)
  text = applyRuleSpans(
    text,
    "FACILITY_NAME",
    (src) => {
      const spans = [];
      const re = /(?:Facility(?:\s+Name)?|Hospital(?:\s+Name)?|Provider(?:\s+Name)?|Clinic(?:\s+Name)?|Medical\s+Center|就诊医院|医疗机构|医院名称|就诊机构)\s*[:：]\s*([^\n\r,;，；|·•\t]{2,72})/gi;
      let m;
      while ((m = re.exec(src)) !== null) {
        const rawCap = m[1];
        const cleaned = trimFacilitySuffix(rawCap);
        if (!cleaned || cleaned.length < 2 || isAlreadyPlaceholder(cleaned)) continue;
        const capOffset = m.index + m[0].indexOf(rawCap);
        spans.push({ start: capOffset, end: capOffset + cleaned.length, trackEntity: true });
      }
      return spans;
    },
    state
  );

  // Priority 9B: Street / Mailing Address identifiers (explicit colon-delimited labels + standalone US/CN street addresses)
  text = applyRuleSpans(
    text,
    "ADDRESS",
    (src) => {
      const spans = [];
      // Labeled address
      const labeledRe = /(?:Street\s+Address|Home\s+Address|Mailing\s+Address|Patient\s+Address|Billing\s+Address|Address|家庭住址|联系地址|通讯地址|住址|地址)\s*[:：]\s*([^\n\r;|·•\t]{4,100})/gi;
      let m;
      while ((m = labeledRe.exec(src)) !== null) {
        const rawCap = m[1];
        const cleaned = trimAddress(rawCap);
        if (!cleaned || cleaned.length < 4 || isAlreadyPlaceholder(cleaned)) continue;
        const capOffset = m.index + m[0].indexOf(rawCap);
        spans.push({ start: capOffset, end: capOffset + cleaned.length, trackEntity: true });
      }
      // Standalone US street address (e.g., 742 Evergreen Terrace, Springfield, IL 62704 or 123 Main St)
      const usAddrRe = /\b\d{1,6}\s+(?:[A-Za-z0-9.'-]+\s+){1,4}(?:Street|St\.?|Avenue|Ave\.?|Boulevard|Blvd\.?|Road|Rd\.?|Drive|Dr\.?|Lane|Ln\.?|Court|Ct\.?|Way|Terrace|Parkway|Pkwy\.?|Place|Pl\.?)(?:,\s*(?:Apt\.?|Suite|Ste\.?|Unit|#)\s*[A-Za-z0-9-]+)?(?:,\s*[A-Za-z.\s]+,\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?\b/g;
      while ((m = usAddrRe.exec(src)) !== null) {
        spans.push({ start: m.index, end: m.index + m[0].length, trackEntity: true });
      }
      // Standalone CN street address (e.g., 北京市东城区帅府园1号)
      const cnAddrRe = /(?:[\u4e00-\u9fa5]{2,4}(?:省|市|自治区))?[\u4e00-\u9fa5]{2,6}(?:市|区|县)[\u4e00-\u9fa5A-Za-z0-9]{1,12}(?:路|街|道|大道|胡同|巷|弄|园)\d{1,5}号(?:[\u4e00-\u9fa5A-Za-z0-9-]{0,20}(?:室|单元|楼|栋|座|号楼))?/g;
      while ((m = cnAddrRe.exec(src)) !== null) {
        spans.push({ start: m.index, end: m.index + m[0].length, trackEntity: true });
      }
      return spans;
    },
    state
  );

  // Secondary sweep: mask caller-provided known entities + vault-tracked entities + newly discovered entities
  const vaultEntities = [];
  if (!state.dryRun && state.vault) {
    const vState = VAULT_STORAGE.get(state.vault);
    if (vState) {
      for (const [rawVal, category] of vState.trackedEntities.entries()) {
        vaultEntities.push({ category, rawVal });
      }
    }
  }
  const combinedEntities = [...state.knownEntities, ...vaultEntities, ...state.discoveredEntities];
  if (combinedEntities.length > 0) {
    text = applyRuleSpans(
      text,
      "PERSON_NAME",
      (src) => findEntityLiteralSpans(src, combinedEntities),
      state
    );
  }

  return text;
}

function walkRedactValue(value, state, options, path, seen) {
  if (typeof value === "string") {
    state.path = path;
    return redactStringInternal(value, state, options);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    throw new TypeError("Circular reference detected during PII redaction");
  }
  seen.add(value);
  if (Array.isArray(value)) {
    const out = value.map((item, idx) =>
      walkRedactValue(item, state, options, `${path}[${idx}]`, seen)
    );
    seen.delete(value);
    return out;
  }
  const out = {};
  for (const key of Object.keys(value)) {
    const nextPath = path ? `${path}.${key}` : key;
    out[key] = walkRedactValue(value[key], state, options, nextPath, seen);
  }
  seen.delete(value);
  return out;
}

/**
 * Scans text (or nested objects/arrays) for raw PII without modifying input
 * and WITHOUT echoing any raw PII values in returned metadata.
 */
export function detectRawPii(input, options = {}) {
  const dryState = {
    dryRun: true,
    vault: null,
    findings: [],
    knownEntities: normalizeKnownEntities(options),
    discoveredEntities: [],
    path: "",
  };

  if (typeof input === "string") {
    redactStringInternal(input, dryState, options);
  } else if (input !== null && typeof input === "object") {
    walkRedactValue(input, dryState, options, "", new WeakSet());
  }

  const grouped = new Map();
  let rawPiiBytes = 0;
  for (const f of dryState.findings) {
    const entry = grouped.get(f.category) || { category: f.category, count: 0, length: 0 };
    entry.count += 1;
    entry.length += f.length;
    grouped.set(f.category, entry);
    rawPiiBytes += f.length;
  }

  const matches = Array.from(grouped.values());
  return {
    hasPii: matches.length > 0,
    totalMatches: dryState.findings.length,
    rawPiiBytes,
    categories: matches.map((m) => m.category),
    matches,
  };
}

/**
 * 9-priority deterministic PII redactor supporting string and deep JSON object/array inputs.
 * Performs a mandatory second-pass detectRawPii() verification to prove rawPiiBytesRemaining === 0.
 */
export function redact(input, options = {}) {
  const vault = options.vault instanceof AirlockVault ? options.vault : new AirlockVault();
  const state = {
    dryRun: false,
    vault,
    findings: [],
    knownEntities: normalizeKnownEntities(options),
    discoveredEntities: [],
    path: "",
  };

  let redacted;
  if (typeof input === "string") {
    redacted = redactStringInternal(input, state, options);
  } else if (input !== null && typeof input === "object") {
    redacted = walkRedactValue(input, state, options, "", new WeakSet());
    // Second pass over object if entities were discovered in later keys so earlier keys also get swept
    if (state.discoveredEntities.length > 0) {
      const sweepState = {
        dryRun: false,
        vault,
        findings: [],
        knownEntities: [...state.knownEntities, ...state.discoveredEntities],
        discoveredEntities: [],
        path: "",
      };
      redacted = walkRedactValue(redacted, sweepState, options, "", new WeakSet());
      state.findings.push(...sweepState.findings);
    }
  } else {
    redacted = input;
  }

  // Second-pass zero-leak verification using detectRawPii (including discovered entities)
  const postScanOptions = {
    ...options,
    knownNames: [
      ...(Array.isArray(options.knownNames) ? options.knownNames : []),
      ...state.discoveredEntities.filter((e) => e.category === "PERSON_NAME").map((e) => e.rawVal),
    ],
    knownHospitals: [
      ...(Array.isArray(options.knownHospitals) ? options.knownHospitals : []),
      ...state.discoveredEntities.filter((e) => e.category === "FACILITY_NAME").map((e) => e.rawVal),
    ],
    knownAddresses: [
      ...(Array.isArray(options.knownAddresses) ? options.knownAddresses : []),
      ...state.discoveredEntities.filter((e) => e.category === "ADDRESS").map((e) => e.rawVal),
    ],
  };
  const postScan = detectRawPii(redacted, postScanOptions);

  const byCategory = {};
  for (const f of state.findings) {
    byCategory[f.category] = (byCategory[f.category] || 0) + 1;
  }

  const result = {
    redacted,
    ...(typeof redacted === "string" ? { redactedText: redacted } : {}),
    vault,
    vaultId: vault.vaultId,
    findings: state.findings,
    stats: {
      totalMasked: state.findings.length,
      uniqueTokens: vault.tokenCount,
      byCategory,
      rawPiiBytesRemaining: postScan.rawPiiBytes,
      coverageMode: COVERAGE_MODE,
    },
  };

  // Non-enumerable alias so legacy/spec references to result.tokenMap work without ever serializing raw values
  Object.defineProperty(result, "tokenMap", {
    value: vault,
    enumerable: false,
    writable: false,
    configurable: false,
  });

  return result;
}

/**
 * Lossless local-only reconstruction in the browser tab using an AirlockVault (or Map).
 * NEVER transmit rehydrate() output to an LLM or cross-origin peer.
 */
export function rehydrate(redactedText, vaultHandle) {
  if (typeof redactedText !== "string") {
    throw new TypeError("rehydrate() expects redactedText to be a string");
  }

  let lookup = null;
  if (vaultHandle instanceof AirlockVault) {
    const state = VAULT_STORAGE.get(vaultHandle);
    lookup = state ? state.tokenToRaw : null;
  } else if (vaultHandle instanceof Map) {
    lookup = vaultHandle;
  } else if (vaultHandle && vaultHandle.vault instanceof AirlockVault) {
    const state = VAULT_STORAGE.get(vaultHandle.vault);
    lookup = state ? state.tokenToRaw : null;
  }

  if (!lookup) {
    throw new TypeError("rehydrate() requires a valid AirlockVault handle or Map");
  }

  let restoredCount = 0;
  const unresolvedSet = new Set();

  const text = redactedText.replace(PLACEHOLDER_GLOBAL_RE, (placeholder) => {
    if (lookup.has(placeholder)) {
      restoredCount += 1;
      return lookup.get(placeholder);
    }
    unresolvedSet.add(placeholder);
    return placeholder;
  });

  return {
    text,
    restoredCount,
    unresolvedPlaceholders: Array.from(unresolvedSet),
  };
}
