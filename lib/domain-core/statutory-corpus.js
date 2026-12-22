/**
 * Pure DOM-free statutory rights corpus and zero-PII query guard for Origin 2 (StatutoryRights Desk).
 * Zero cross-package imports: accepts an optional { piiScanner } callback and enforces a
 * self-contained fallback PII regex guard so Origin 2 NEVER accepts raw PII even standalone.
 */

export const CORPUS_VERSION = "1.0.0";
export const VERIFICATION_DATE = "2026-12-22";
export const DISCLAIMER =
  "Structured Statutory Reference — Informational Audit Aid, Not Legal Advice.";

export const JURISDICTION_CODES = Object.freeze(["US-FED", "CN-NFRA"]);

export const STATUTORY_CATEGORIES = Object.freeze([
  "SURPRISE_BILLING",
  "APPEALS_DEADLINE",
  "RECORDS_ACCESS",
  "SHORT_TERM_RENEWAL",
  "EXCLUSION_NOTICE",
  "CLAIMS_TIMELINE",
  "DISCLOSURE_INCONTESTABILITY",
]);

export const CN_PROHIBITED_SHORT_TERM_TERMS = Object.freeze([
  "自动续保",
  "承诺续保",
  "保证续保",
  "终身限额",
]);

export const CN_REQUIRED_SHORT_TERM_DISCLOSURE = "不保证续保";

const RAW_PII_REJECT_REASON =
  "RAW_PII_REJECTED: Origin 2 accepts zero-PII statutory queries only.";

/**
 * Deterministic canonical JSON serialization (sorted object keys) for corpus digesting.
 * @param {unknown} value
 * @returns {string}
 */
function canonicalizeJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys
    .map((key) => `${JSON.stringify(key)}:${canonicalizeJson(value[key])}`)
    .join(",")}}`;
}

/**
 * Minimal pure-JS synchronous FIPS 180-4 SHA-256 over UTF-8 bytes so listJurisdictions()
 * always returns a verified cryptographic corpus digest synchronously in Node and browser.
 */
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256HexSync(input) {
  const bytes = new TextEncoder().encode(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 =
        ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^
        ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^
        (w[i - 15] >>> 3);
      const s1 =
        ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^
        ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^
        (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((word) => word.toString(16).padStart(8, "0"))
    .join("");
}

/**
 * All 6 verified statutory reference records (4 US-FED + 2 CN-NFRA).
 * Every record uses honest STRUCTURED_SUMMARY_ONLY classification (zero fabricated quotes)
 * and links directly to canonical official government portals.
 */
export const STATUTORY_CORPUS = Object.freeze([
  Object.freeze({
    ruleId: "US_ERISA_ACA_APPEALS",
    jurisdiction: "US-FED",
    category: "APPEALS_DEADLINE",
    additionalCategories: Object.freeze(["CLAIMS_TIMELINE"]),
    citation: "29 CFR § 2560.503-1; 42 U.S.C. § 300gg-19; 45 CFR § 147.136",
    officialTitle: "ERISA Claims Procedure & ACA Internal Claims, Appeals, and External Review Rules",
    effectiveDate: "2010-09-23",
    verifiedDate: VERIFICATION_DATE,
    primarySourceUrl:
      "https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-B/part-147/section-147.136",
    companionUrls: Object.freeze([
      "https://www.ecfr.gov/current/title-29/subtitle-B/chapter-XXV/subchapter-G/part-2560/section-2560.503-1",
      "https://uscode.house.gov/view.xhtml?req=granuleid:USC-prelim-title42-section300gg-19&num=0&edition=prelim",
    ]),
    quotePolicy: "STRUCTURED_SUMMARY_ONLY",
    structuredRule: Object.freeze({
      deadlinesHours: Object.freeze({
        urgentInitialDecision: 72,
        expeditedInternalAppeal: 72,
        expeditedExternalIro: 72,
      }),
      deadlinesDays: Object.freeze({
        preServiceDecision: 15,
        postServiceDecision: 30,
        internalAppealFiling: 180,
        standardExternalIroDecision: 45,
      }),
      deadlinesMonths: Object.freeze({
        externalIroFiling: 4,
      }),
      prohibitedPractices: Object.freeze([
        "Shortening the claimant's internal appeal filing window below 180 calendar days after an adverse benefit determination.",
        "Delaying urgent care or expedited external IRO review beyond 72 hours when delay could seriously jeopardize life, health, or ability to regain maximum function.",
        "Denying access to the claim file, clinical review criteria, or independent external review when medical judgment or rescission is involved.",
      ]),
      consumerRights: Object.freeze([
        "Minimum 180 calendar days to file an internal appeal following an adverse benefit determination.",
        "Initial claim determination limits: urgent <= 72 hours, pre-service <= 15 calendar days, post-service <= 30 calendar days.",
        "Right to simultaneous expedited internal appeal and expedited external Independent Review Organization (IRO) review (<= 72 hours) for urgent medical situations.",
        "Minimum 4 months after a final internal adverse benefit determination to request standard binding external IRO review (IRO decision <= 45 calendar days).",
      ]),
      exceptions: Object.freeze([
        "State external review processes that meet or exceed NAIC standards may provide longer filing periods than the federal 4-month floor.",
        "Grandfathered health plans may be exempt from certain ACA external review rules while remaining subject to ERISA internal claims procedures.",
      ]),
    }),
    operationalSummary:
      "Establishes mandatory payer timelines for initial benefit determinations (urgent <= 72h, pre-service <= 15d, post-service <= 30d), guarantees a 180-day internal appeal window, and grants binding external IRO review (4-month filing window, 45-day standard decision, or <= 72-hour expedited concurrent review).",
    verbatimCrossCheckNote:
      "Structured summary only. Consult official eCFR text for 45 CFR § 147.136(b)-(d) and 29 CFR § 2560.503-1 before quoting statutory wording.",
    keywords: Object.freeze([
      "erisa",
      "aca",
      "appeal",
      "appeals",
      "oncology",
      "urgent",
      "expedited",
      "iro",
      "external review",
      "180 days",
      "72 hours",
      "prior authorization",
      "specialty drug",
      "denial",
      "adverse benefit determination",
    ]),
  }),

  Object.freeze({
    ruleId: "US_NSA_EMERGENCY_COST_SHARING",
    jurisdiction: "US-FED",
    category: "SURPRISE_BILLING",
    additionalCategories: Object.freeze([]),
    citation: "42 U.S.C. § 300gg-111; 45 CFR §§ 149.110, 149.410",
    officialTitle:
      "No Surprises Act — Payer Emergency Services Cost-Sharing Cap & Balance Billing Prohibition",
    effectiveDate: "2022-01-01",
    verifiedDate: VERIFICATION_DATE,
    primarySourceUrl:
      "https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-B/part-149/subpart-B/section-149.110",
    companionUrls: Object.freeze([
      "https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-B/part-149/subpart-E/section-149.410",
      "https://uscode.house.gov/view.xhtml?req=granuleid:USC-prelim-title42-section300gg-111&num=0&edition=prelim",
    ]),
    quotePolicy: "STRUCTURED_SUMMARY_ONLY",
    structuredRule: Object.freeze({
      deadlinesHours: Object.freeze({}),
      deadlinesDays: Object.freeze({
        internalAppealFiling: 180,
      }),
      prohibitedPractices: Object.freeze([
        "Requiring prior authorization for emergency services at out-of-network emergency departments or independent freestanding emergency departments.",
        "Applying higher out-of-network deductibles, copayments, or coinsurance to emergency services than would apply in-network.",
        "Calculating patient emergency cost-sharing on billed charges rather than the statutory recognized amount (such as the plan QPA).",
        "Balance billing patients for emergency services or seeking pre-stabilization notice-and-consent waivers.",
      ]),
      consumerRights: Object.freeze([
        "Emergency care must be covered without prior authorization regardless of facility or clinician network status.",
        "Patient cost-sharing is capped at in-network rates computed against the recognized amount / Qualifying Payment Amount (QPA).",
        "All emergency cost-sharing payments must accumulate toward the plan's in-network deductible and in-network out-of-pocket maximum.",
        "Out-of-network emergency facilities and clinicians may not balance bill the patient ($0.00 lawful balance bill); payer-provider disputes proceed through IDR.",
      ]),
      exceptions: Object.freeze([
        "Limited post-stabilization services may qualify for notice-and-consent only when the attending physician certifies the patient can safely travel using non-medical transportation and strict written notice-and-consent rules are met.",
      ]),
    }),
    operationalSummary:
      "Requires group health plans and issuers to adjudicate out-of-network emergency claims at in-network cost-sharing levels based on the recognized amount (typically the QPA), count cost-sharing toward in-network deductibles and OOP limits, and bars balance billing or pre-stabilization consent waivers.",
    verbatimCrossCheckNote:
      "Structured summary only. Consult official eCFR text for 45 CFR § 149.110(b)-(c) and § 149.410(b) before quoting statutory wording.",
    keywords: Object.freeze([
      "nsa",
      "no surprises act",
      "emergency",
      "er",
      "eob",
      "oon",
      "out-of-network",
      "cost sharing",
      "cost-sharing",
      "qpa",
      "recognized amount",
      "balance bill",
      "balance billing",
      "deductible",
      "coinsurance",
      "149.110",
      "149.410",
      "300gg-111",
    ]),
  }),

  Object.freeze({
    ruleId: "US_NSA_NON_EMERGENCY_ANCILLARY",
    jurisdiction: "US-FED",
    category: "SURPRISE_BILLING",
    additionalCategories: Object.freeze([]),
    citation: "45 CFR §§ 149.120, 149.130, 149.140, 149.420",
    officialTitle:
      "No Surprises Act — Non-Emergency Ancillary Protections, Air Ambulance & QPA Methodology",
    effectiveDate: "2022-01-01",
    verifiedDate: VERIFICATION_DATE,
    primarySourceUrl:
      "https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-B/part-149/subpart-E/section-149.420",
    companionUrls: Object.freeze([
      "https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-B/part-149/subpart-B/section-149.120",
      "https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-B/part-149/subpart-B/section-149.130",
      "https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-B/part-149/subpart-B/section-149.140",
    ]),
    quotePolicy: "STRUCTURED_SUMMARY_ONLY",
    structuredRule: Object.freeze({
      deadlinesHours: Object.freeze({
        advanceNoticeAndConsent: 72,
        shortNoticeOrSameDayConsent: 3,
      }),
      deadlinesDays: Object.freeze({}),
      prohibitedPractices: Object.freeze([
        "Balance billing by out-of-network providers furnishing non-emergency services at in-network facilities without valid advance written notice and consent.",
        "Using notice-and-consent waivers for protected ancillary services (emergency medicine, anesthesiology, pathology, radiology, neonatology, assistant surgeons, hospitalists, intensivists, diagnostic services, or when no in-network provider is available).",
        "Balance billing patients for out-of-network air ambulance services (45 CFR § 149.130).",
      ]),
      consumerRights: Object.freeze([
        "Notice-and-consent for eligible non-ancillary services must be furnished at least 72 hours before service (or no later than 3 hours prior when scheduled within 72 hours).",
        "Ancillary services at in-network facilities are never subject to notice-and-consent balance billing waivers.",
        "Air ambulance cost-sharing is capped at in-network levels under 45 CFR § 149.130, distinct from QPA calculation methodology under 45 CFR § 149.140.",
      ]),
      exceptions: Object.freeze([
        "Non-ancillary out-of-network providers at in-network facilities may balance bill only when timely written notice, good-faith cost estimate, and voluntary written consent satisfy 45 CFR § 149.420.",
      ]),
    }),
    operationalSummary:
      "Protects patients at in-network facilities from out-of-network balance bills unless timely written notice and consent (>= 72h advance, or >= 3h if scheduled within 72h) is obtained, permanently bars waivers for ancillary specialties, caps air ambulance cost-sharing (§ 149.130), and defines QPA calculation methodology (§ 149.140).",
    verbatimCrossCheckNote:
      "Structured summary only. Do not conflate 45 CFR § 149.130 (air ambulance) with § 149.140 (QPA methodology); consult official eCFR text before quoting verbatim.",
    keywords: Object.freeze([
      "ancillary",
      "anesthesiology",
      "pathology",
      "radiology",
      "neonatology",
      "hospitalist",
      "intensivist",
      "air ambulance",
      "qpa",
      "notice and consent",
      "72 hours",
      "3 hours",
      "149.120",
      "149.130",
      "149.140",
      "149.420",
    ]),
  }),

  Object.freeze({
    ruleId: "US_HIPAA_ACCESS",
    jurisdiction: "US-FED",
    category: "RECORDS_ACCESS",
    additionalCategories: Object.freeze([]),
    citation: "45 CFR § 164.524",
    officialTitle:
      "HIPAA Privacy Rule — Individual Right of Access to Protected Health Information & Clinical Claim Records",
    effectiveDate: "2003-04-14",
    verifiedDate: VERIFICATION_DATE,
    primarySourceUrl:
      "https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-E/section-164.524",
    companionUrls: Object.freeze([
      "https://www.hhs.gov/hipaa/for-professionals/privacy/guidance/access/index.html",
    ]),
    quotePolicy: "STRUCTURED_SUMMARY_ONLY",
    structuredRule: Object.freeze({
      deadlinesHours: Object.freeze({}),
      deadlinesDays: Object.freeze({
        initialResponse: 30,
        singleWrittenExtensionMax: 30,
      }),
      prohibitedPractices: Object.freeze([
        "Failing to act on an individual's access request within 30 calendar days.",
        "Taking more than one extension or extending beyond 30 additional calendar days without written notice delivered before the initial 30-day period expires.",
        "Charging search, retrieval, or administrative overhead fees for copies of protected health information.",
      ]),
      consumerRights: Object.freeze([
        "Right to inspect and obtain copies of designated record set records held by a covered entity (including health plan claim files and medical-necessity review records) within 30 calendar days.",
        "Single permissible extension of up to 30 additional calendar days requires timely written notice specifying delay reasons and completion date.",
        "Copy fees are limited strictly to reasonable, cost-based copying labor, supplies, and postage (zero retrieval fees).",
      ]),
      exceptions: Object.freeze([
        "Narrow exclusions apply to psychotherapy notes and information compiled in reasonable anticipation of civil, criminal, or administrative proceedings.",
      ]),
    }),
    operationalSummary:
      "Requires health plans and other HIPAA covered entities to act on record-access requests within 30 calendar days (with at most one 30-day extension upon timely written notice) and limits fees to reasonable cost-based copying labor, supplies, and postage with zero retrieval fees.",
    verbatimCrossCheckNote:
      "Structured summary only. Consult official eCFR text for 45 CFR § 164.524(b)(2) and (c)(4) before quoting statutory wording.",
    keywords: Object.freeze([
      "hipaa",
      "records",
      "record access",
      "clinical criteria",
      "medical necessity",
      "claim file",
      "30 days",
      "164.524",
      "phi",
      "copy fee",
    ]),
  }),

  Object.freeze({
    ruleId: "CN_NFRA_SHORT_TERM_2021_7",
    jurisdiction: "CN-NFRA",
    category: "SHORT_TERM_RENEWAL",
    additionalCategories: Object.freeze(["EXCLUSION_NOTICE"]),
    citation: "银保监办发〔2021〕7号; 银保监会令2019年第3号",
    officialTitle:
      "《中国银保监会办公厅关于规范短期健康保险业务有关问题的通知》及《健康保险管理办法》",
    effectiveDate: "2021-01-11",
    verifiedDate: VERIFICATION_DATE,
    primarySourceUrl: "https://www.nfra.gov.cn/",
    companionUrls: Object.freeze([
      "https://www.nfra.gov.cn/cn/view/pages/index/index.html",
    ]),
    quotePolicy: "STRUCTURED_SUMMARY_ONLY",
    structuredRule: Object.freeze({
      deadlinesHours: Object.freeze({}),
      deadlinesDays: Object.freeze({
        maxShortTermPolicyDays: 365,
      }),
      prohibitedPractices: Object.freeze([
        "在一年及一年以下个人短期健康保险产品中包含保证续保条款。",
        "在短期健康保险条款或宣传材料中使用“自动续保”“承诺续保”“保证续保”“终身限额”等易与长期健康保险混淆的词句。",
        "未在条款与保单中显著载明“不保证续保”及届满重新申请并经保险人同意的续保规则。",
      ]),
      consumerRights: Object.freeze([
        "一年及一年以下个人短期健康险必须明确标注“不保证续保”，杜绝“短险长做”误导宣传。",
        "产品停售须依法公开披露停售原因、停售时间及后续服务措施，不得违规变相剥夺知情权。",
        "发现违规宣传“自动续保”“承诺续保”“终身限额”等情形，可向国家金融监督管理总局（12378）投诉核查。",
      ]),
      exceptions: Object.freeze([
        "团体短期健康保险不适用个人短期健康险部分续保限制条款；保险期间超过一年或含保证续保责任的应按长期健康保险规范管理。",
      ]),
    }),
    operationalSummary:
      "明确个人短期健康保险（保险期间不超过一年）不得含有保证续保条款，严禁在条款或宣传材料中使用“自动续保”“承诺续保”“终身限额”等误导用语，并强制要求明确表述为“不保证续保”条款及说明届满需重新申请并经保险人同意。",
    verbatimCrossCheckNote:
      "仅提供结构化法条要点（非逐字引文）。引用原文前请对照国家金融监督管理总局官网（nfra.gov.cn）核对银保监办发〔2021〕7号及银保监会令2019年第3号全文。",
    keywords: Object.freeze([
      "短期健康险",
      "不保证续保",
      "自动续保",
      "承诺续保",
      "保证续保",
      "终身限额",
      "百万医疗",
      "银保监办发",
      "2021",
      "7号",
      "健康保险管理办法",
      "nfra",
      "short-term",
      "renewal",
    ]),
  }),

  Object.freeze({
    ruleId: "CN_INSURANCE_LAW_16_17_23_24",
    jurisdiction: "CN-NFRA",
    category: "EXCLUSION_NOTICE",
    additionalCategories: Object.freeze([
      "CLAIMS_TIMELINE",
      "DISCLOSURE_INCONTESTABILITY",
    ]),
    citation: "《中华人民共和国保险法》（2015年修正）第十六条、第十七条、第二十三条、第二十四条",
    officialTitle:
      "《中华人民共和国保险法》如实告知、免责条款明确说明及理赔核定时限规范",
    effectiveDate: "2015-04-24",
    verifiedDate: VERIFICATION_DATE,
    primarySourceUrl: "https://flk.npc.gov.cn/",
    companionUrls: Object.freeze(["https://www.nfra.gov.cn/"]),
    quotePolicy: "STRUCTURED_SUMMARY_ONLY",
    structuredRule: Object.freeze({
      deadlinesHours: Object.freeze({}),
      deadlinesDays: Object.freeze({
        rescissionKnowledgeLimit: 30,
        complexClaimAdjudication: 30,
        settlementPayout: 10,
        writtenRefusalNotice: 3,
      }),
      deadlinesYears: Object.freeze({
        incontestability: 2,
      }),
      prohibitedPractices: Object.freeze([
        "对格式合同中免除保险人责任的条款（如院外特药免责、等待期免责）未在投保单/保险单作足以引起注意的显著提示，或未以书面/口头形式作明确说明而直接拒赔（第十七条）。",
        "对情形复杂的理赔申请无正当合同约定而超过三十日仍不作出核定（第二十三条）。",
        "核定不属于保险责任后未在三日内发出书面拒赔通知书并说明理由（第二十四条）。",
        "知道解除事由超过三十日或自合同成立超过二年仍援引如实告知解除权拒赔（第十六条）。",
      ]),
      consumerRights: Object.freeze([
        "第十七条：免除保险人责任的条款未作显著提示或者明确说明的，该条款不产生效力。",
        "第二十三条：保险人收到理赔请求后应及时核定，情形复杂的应当在三十日内作出核定（合同另有约定除外）；达成赔付协议后十日内履行赔付义务。",
        "第二十四条：核定不属保险责任的，应当自作出核定之日起三日内发出书面拒赔通知书并说明理由。",
        "第十六条：投保人履行询问告知义务；保险人合同解除权自知道解除事由起超过三十日不行使而消灭，且自合同成立起超过二年不得解除（注：一年期重新投保合同须结合新合同成立日审慎区分）。",
      ]),
      exceptions: Object.freeze([
        "第二十三条三十日核定期限在保险合同另有明确约定时依约定；第十六条二年不可抗辩期对一年期不保证续保重新订立的新合同须结合各地司法实践审慎核实。",
      ]),
    }),
    operationalSummary:
      "汇总中国《保险法》支付侧核心维权条款：第十六条规定30日除斥期与2年不可抗辩；第十七条要求保险人对免责条款履行显著提示与明确说明义务否则不产生效力；第二十三条规定复杂理赔30日内核定及达成协议后10日内赔付；第二十四条要求核定拒赔后3日内出具书面拒赔通知并说明理由。",
    verbatimCrossCheckNote:
      "仅提供结构化法条要点（非逐字引文）。引用原文前请对照国家法律法规数据库（flk.npc.gov.cn）核对2015年修正《中华人民共和国保险法》第十六、十七、二十三、二十四条全文。",
    keywords: Object.freeze([
      "保险法",
      "第十六条",
      "第十七条",
      "第二十三条",
      "第二十四条",
      "免责条款",
      "明确说明",
      "不产生效力",
      "院外特药",
      "等待期",
      "三十日",
      "十日",
      "三日",
      "拒赔通知",
      "不可抗辩",
      "exclusion",
      "art 17",
      "art 23",
      "art 24",
    ]),
  }),
]);

const CORPUS_SHA256 = sha256HexSync(
  canonicalizeJson({
    corpusVersion: CORPUS_VERSION,
    records: STATUTORY_CORPUS,
  }),
);

/**
 * Self-contained fallback PII patterns protecting Origin 2 even when called without
 * an external @claimlens/pii-airlock scanner. Never echoes raw matched values.
 */
const STANDALONE_PII_PATTERNS = Object.freeze([
  {
    category: "US_SSN",
    regexes: [/\b\d{3}-\d{2}-\d{4}\b/, /(?:ssn|social\s+security)[\s:#=-]*\d{9}\b/i],
  },
  {
    category: "CN_ID",
    regexes: [
      /(?:^|[^\d])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?:[^\dA-Za-z]|$)/,
      /(?:身份证号?|id\s*no\.?)[:：\s#-]*\d{15,17}[\dXx]/i,
    ],
  },
  {
    category: "EMAIL",
    regexes: [/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/],
  },
  {
    category: "POLICY_ID",
    regexes: [
      /\b(?:BCBS|UHC|AETNA|CIGNA|CN-MED|POL)-[A-Z0-9-]{4,24}\b/i,
      /(?:policy\s*(?:id|no\.?|number|#)|member\s*id|保单号)[:：\s#-]*[A-Za-z0-9-]{5,24}/i,
    ],
  },
  {
    category: "MRN",
    regexes: [
      /\b(?:MRN|ONC|ZY)-[A-Z0-9-]{4,18}\b/i,
      /(?:mrn|medical\s+record|住院号|病案号)[:：\s#-]*[A-Za-z0-9-]{4,20}/i,
    ],
  },
  {
    category: "PHONE",
    regexes: [
      /(?:\+1[\s.-]?)?(?:\(\d{3}\)|\b[2-9]\d{2})[\s.-]\d{3}[\s.-]\d{4}\b/,
      /(?:\(\d{3}\))\s*\d{3}[\s.-]?\d{4}\b/,
      /(?:\+?86[\s-]?)?(?:^|[^\d])1[3-9]\d[\s-]?\d{4}[\s-]?\d{4}(?:[^\d]|$)/,
    ],
  },
]);

/**
 * Scans arbitrary query strings using both an optional injected piiScanner callback
 * (e.g. from @claimlens/pii-airlock) and the built-in standalone fallback regex guard.
 * Returns only category names — NEVER echoes raw PII strings.
 *
 * @param {string[]} texts
 * @param {((text: string) => unknown) | undefined} piiScanner
 * @returns {{ hasPii: boolean, blockedCategories: string[] }}
 */
export function scanQueryStringsForPii(texts, piiScanner) {
  const categories = new Set();

  for (const text of texts) {
    if (typeof text !== "string" || text.length === 0) continue;

    if (typeof piiScanner === "function") {
      try {
        const externalResult = piiScanner(text);
        if (externalResult && typeof externalResult === "object") {
          if (externalResult.hasPii && Array.isArray(externalResult.matches)) {
            for (const match of externalResult.matches) {
              if (match && typeof match.category === "string") {
                categories.add(match.category);
              }
            }
          } else if (externalResult.hasPii) {
            categories.add("EXTERNAL_PII_DETECTED");
          }
          if (
            externalResult.stats &&
            typeof externalResult.stats.totalMasked === "number" &&
            externalResult.stats.totalMasked > 0 &&
            Array.isArray(externalResult.findings)
          ) {
            for (const finding of externalResult.findings) {
              if (finding && typeof finding.category === "string") {
                categories.add(finding.category);
              }
            }
          }
        }
      } catch {
        // Fallback scanner still runs below; never expose raw text on scanner errors.
      }
    }

    for (const rule of STANDALONE_PII_PATTERNS) {
      if (rule.regexes.some((rx) => rx.test(text))) {
        categories.add(rule.category);
      }
    }
  }

  const blockedCategories = Array.from(categories).sort();
  return {
    hasPii: blockedCategories.length > 0,
    blockedCategories,
  };
}

/**
 * Evaluates China short-term health insurance marketing & renewal compliance
 * under 银保监办发〔2021〕7号.
 *
 * @param {{ policyTermDays?: number, marketingFlags?: string[], marketingText?: string, hasNonGuaranteedRenewalStatement?: boolean }} params
 */
export function evaluateCnShortTermMarketingCompliance({
  policyTermDays,
  marketingFlags = [],
  marketingText = "",
  hasNonGuaranteedRenewalStatement,
} = {}) {
  const effectiveTermDays = policyTermDays === undefined ? 365 : policyTermDays;
  const isShortTermPolicy = effectiveTermDays <= 365;
  const combinedSignals = [
    ...(Array.isArray(marketingFlags) ? marketingFlags.filter((s) => typeof s === "string") : []),
    ...(typeof marketingText === "string" ? [marketingText] : []),
  ].join(" ");

  // Strip valid negative disclosures ("不保证续保", "不含保证续保", "不包含保证续保", "非保证续保")
  // before scanning for the prohibited substring "保证续保" so mandatory disclosures never false-positive.
  const sanitizedForProhibitedScan = combinedSignals.replace(
    /(?:不(?:包含|含)?|非|无)保证续保/g,
    "",
  );

  const prohibitedTermsDetected = CN_PROHIBITED_SHORT_TERM_TERMS.filter((term) =>
    sanitizedForProhibitedScan.includes(term),
  );

  let missingMandatoryNonGuaranteedStatement = false;
  if (typeof hasNonGuaranteedRenewalStatement === "boolean") {
    missingMandatoryNonGuaranteedStatement = !hasNonGuaranteedRenewalStatement;
  } else if (typeof marketingText === "string" && marketingText.trim().length > 0) {
    missingMandatoryNonGuaranteedStatement = !marketingText.includes(
      CN_REQUIRED_SHORT_TERM_DISCLOSURE,
    );
  }

  const hasViolation =
    isShortTermPolicy &&
    (prohibitedTermsDetected.length > 0 || missingMandatoryNonGuaranteedStatement);

  return {
    applicable: isShortTermPolicy,
    isShortTermPolicy,
    policyTermDays: effectiveTermDays,
    citation: "银保监办发〔2021〕7号",
    prohibitedTermsDetected,
    missingMandatoryNonGuaranteedStatement,
    violation: hasViolation,
    status: !isShortTermPolicy ? "LONG_TERM_POLICY" : hasViolation ? "VIOLATION" : "COMPLIANT",
    severity: hasViolation ? "HIGH" : "NONE",
    summary: !isShortTermPolicy
      ? `Policy term (${effectiveTermDays} days) exceeds 1 year; short-term prohibition under 银保监办发〔2021〕7号 is not triggered.`
      : hasViolation
        ? `Short-term policy (${effectiveTermDays}d <= 365d) violates 银保监办发〔2021〕7号: prohibited terms [${prohibitedTermsDetected.join(", ") || "none"}]${missingMandatoryNonGuaranteedStatement ? "; missing mandatory “不保证续保” statement" : ""}.`
        : `No prohibited short-term renewal terms detected for ${effectiveTermDays}-day policy.`,
  };
}

/**
 * Returns deterministic Web Crypto SHA-256 hex digest of the canonical corpus (matches listJurisdictions().corpusSha256).
 * @returns {Promise<string>}
 */
export async function computeCorpusSha256() {
  const payload = canonicalizeJson({
    corpusVersion: CORPUS_VERSION,
    records: STATUTORY_CORPUS,
  });
  const encoded = new TextEncoder().encode(payload);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", encoded);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Lists supported jurisdictions, rule counts, corpus version, and cryptographic SHA-256 digest.
 */
export function listJurisdictions() {
  const usCount = STATUTORY_CORPUS.filter((r) => r.jurisdiction === "US-FED").length;
  const cnCount = STATUTORY_CORPUS.filter((r) => r.jurisdiction === "CN-NFRA").length;
  return {
    ok: true,
    corpusVersion: CORPUS_VERSION,
    verifiedDate: VERIFICATION_DATE,
    corpusSha256: CORPUS_SHA256,
    piiPolicy: "ZERO_PII_STATELESS_READ_ONLY",
    disclaimer: DISCLAIMER,
    jurisdictions: [
      {
        code: "US-FED",
        label: "United States Federal (ERISA / ACA / No Surprises Act / HIPAA)",
        ruleCount: usCount,
        categories: ["SURPRISE_BILLING", "APPEALS_DEADLINE", "RECORDS_ACCESS", "CLAIMS_TIMELINE"],
      },
      {
        code: "CN-NFRA",
        label: "China National Financial Regulatory Administration & PRC Insurance Law",
        ruleCount: cnCount,
        categories: [
          "SHORT_TERM_RENEWAL",
          "EXCLUSION_NOTICE",
          "CLAIMS_TIMELINE",
          "DISCLOSURE_INCONTESTABILITY",
        ],
      },
    ],
  };
}

/**
 * Fetches a single statutory rule record by exact ruleId.
 * @param {string} ruleId
 */
export function getStatutoryRuleById(ruleId) {
  if (typeof ruleId !== "string" || ruleId.length === 0) return null;
  return STATUTORY_CORPUS.find((record) => record.ruleId === ruleId) ?? null;
}

/**
 * Performs a stateless, zero-PII statutory rights lookup and optional China short-term
 * marketing compliance audit. Never throws on invalid inputs; rejects any raw PII input
 * without echoing raw values.
 *
 * @param {{
 *   jurisdiction?: string,
 *   category?: string,
 *   keyword?: string,
 *   denialReason?: string,
 *   policyTermDays?: number,
 *   marketingFlags?: string[],
 *   marketingText?: string,
 *   hasNonGuaranteedRenewalStatement?: boolean,
 * }} [args]
 * @param {{ piiScanner?: (text: string) => unknown }} [options]
 */
export function lookupStatutoryRights(args = {}, { piiScanner } = {}) {
  if (!args || typeof args !== "object" || Array.isArray(args)) {
    return {
      ok: false,
      reason: "INVALID_ARGUMENTS: Expected an object with at least a valid jurisdiction.",
      disclaimer: DISCLAIMER,
    };
  }

  const {
    jurisdiction,
    category,
    keyword,
    denialReason,
    policyTermDays,
    marketingFlags,
    marketingText,
    hasNonGuaranteedRenewalStatement,
  } = args;

  // Defense-in-depth: scan ALL string inputs BEFORE any other processing so raw PII is
  // rejected immediately even if another field is malformed.
  const stringInputs = [];
  if (typeof keyword === "string") stringInputs.push(keyword);
  if (typeof denialReason === "string") stringInputs.push(denialReason);
  if (typeof marketingText === "string") stringInputs.push(marketingText);
  if (Array.isArray(marketingFlags)) {
    for (const item of marketingFlags) {
      if (typeof item === "string") stringInputs.push(item);
    }
  }
  if (typeof jurisdiction === "string") stringInputs.push(jurisdiction);
  if (typeof category === "string") stringInputs.push(category);

  const piiScan = scanQueryStringsForPii(stringInputs, piiScanner);
  if (piiScan.hasPii) {
    return {
      ok: false,
      reason: RAW_PII_REJECT_REASON,
      blockedCategories: piiScan.blockedCategories,
      disclaimer: DISCLAIMER,
    };
  }

  if (typeof jurisdiction !== "string" || !JURISDICTION_CODES.includes(jurisdiction)) {
    return {
      ok: false,
      reason: `INVALID_JURISDICTION: Must be one of ${JURISDICTION_CODES.join(", ")}.`,
      disclaimer: DISCLAIMER,
    };
  }

  if (
    category !== undefined &&
    (typeof category !== "string" || !STATUTORY_CATEGORIES.includes(category))
  ) {
    return {
      ok: false,
      reason: `INVALID_CATEGORY: Must be one of ${STATUTORY_CATEGORIES.join(", ")}.`,
      disclaimer: DISCLAIMER,
    };
  }

  if (
    policyTermDays !== undefined &&
    (!Number.isInteger(policyTermDays) || policyTermDays < 1 || policyTermDays > 3650)
  ) {
    return {
      ok: false,
      reason: "INVALID_POLICY_TERM_DAYS: Must be an integer between 1 and 3650.",
      disclaimer: DISCLAIMER,
    };
  }

  if (
    marketingFlags !== undefined &&
    (!Array.isArray(marketingFlags) ||
      marketingFlags.length > 8 ||
      marketingFlags.some((f) => typeof f !== "string" || f.length > 40))
  ) {
    return {
      ok: false,
      reason: "INVALID_MARKETING_FLAGS: Must be an array of up to 8 strings (<= 40 chars each).",
      disclaimer: DISCLAIMER,
    };
  }

  if (keyword !== undefined && (typeof keyword !== "string" || keyword.length > 80)) {
    return {
      ok: false,
      reason: "INVALID_KEYWORD: Must be a string of at most 80 characters.",
      disclaimer: DISCLAIMER,
    };
  }

  let matched = STATUTORY_CORPUS.filter((record) => record.jurisdiction === jurisdiction);

  if (category !== undefined) {
    matched = matched.filter(
      (record) =>
        record.category === category ||
        (Array.isArray(record.additionalCategories) &&
          record.additionalCategories.includes(category)),
    );
  }

  const searchTerms = [keyword, denialReason]
    .filter((v) => typeof v === "string" && v.trim().length > 0)
    .join(" ")
    .trim()
    .toLowerCase();

  if (searchTerms.length > 0) {
    const tokens = searchTerms.split(/[\s,;/、，；]+/).filter(Boolean);
    matched = matched.filter((record) => {
      const haystack = [
        record.ruleId,
        record.citation,
        record.officialTitle,
        record.operationalSummary,
        ...record.keywords,
        ...record.structuredRule.prohibitedPractices,
        ...record.structuredRule.consumerRights,
      ]
        .join(" ")
        .toLowerCase();
      return tokens.some((tok) => haystack.includes(tok));
    });
  }

  let complianceAssessment = null;
  if (
    jurisdiction === "CN-NFRA" &&
    (policyTermDays !== undefined ||
      (Array.isArray(marketingFlags) && marketingFlags.length > 0) ||
      (typeof marketingText === "string" && marketingText.length > 0) ||
      typeof hasNonGuaranteedRenewalStatement === "boolean")
  ) {
    complianceAssessment = evaluateCnShortTermMarketingCompliance({
      policyTermDays,
      marketingFlags,
      marketingText,
      hasNonGuaranteedRenewalStatement,
    });
  }

  return {
    ok: true,
    corpusVersion: CORPUS_VERSION,
    corpusSha256: CORPUS_SHA256,
    jurisdiction,
    category: category ?? null,
    matchedCount: matched.length,
    rules: matched,
    complianceAssessment,
    piiCheck: "CLEAN",
    disclaimer: DISCLAIMER,
  };
}
