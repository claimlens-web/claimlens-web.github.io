/**
 * Pure DOM-free structured Appeal Letter & Regulatory Audit Checklist builder.
 * Emits ONLY redacted placeholders ([PATIENT_1], [POLICY_ID_1], [HOSPITAL_1], etc.)
 * so browser-local rehydrate() restores real names/IDs strictly inside the user's tab.
 */

import { evaluateClaimCase } from "./policy-math.js";
import { DISCLAIMER, getStatutoryRuleById } from "./statutory-corpus.js";

export const APPEAL_TRACKS = Object.freeze([
  "internal-appeal",
  "expedited-iro",
  "nfra-regulatory-complaint",
]);

/**
 * Generates a structured formal appeal letter using redacted placeholders (0 B raw PII),
 * exact deterministic financial calculations, verified statutory citations, filing deadlines,
 * SHA-256 receipt hash commitment, and mandatory informational disclaimer.
 *
 * @param {{
 *   caseData?: Record<string, any>,
 *   evaluation?: Record<string, any>,
 *   statutoryFindings?: Array<Record<string, any>>,
 *   deadlines?: Record<string, any>,
 *   appealTrack?: string,
 *   recipientLabel?: string,
 *   filingDeadline?: string,
 *   redactedText?: string,
 *   receiptHash?: string,
 * }} [params]
 */
export function buildAppealLetter(params = {}) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    return {
      ok: false,
      reason: "INVALID_ARGUMENTS: buildAppealLetter expects an options object.",
      disclaimer: DISCLAIMER,
    };
  }

  const { caseData, statutoryFindings, deadlines, redactedText } = params;
  const evaluation =
    params.evaluation ?? (caseData ? evaluateClaimCase(caseData) : null);

  if (!evaluation || !evaluation.ok) {
    return {
      ok: false,
      reason: evaluation?.reason ?? "MISSING_EVALUATION: Provide caseData or a valid evaluation result.",
      disclaimer: DISCLAIMER,
    };
  }

  const appealTrack = params.appealTrack ?? evaluation.recommendedAppealTrack.trackId;
  if (!APPEAL_TRACKS.includes(appealTrack)) {
    return {
      ok: false,
      reason: `INVALID_APPEAL_TRACK: Expected one of ${APPEAL_TRACKS.join(", ")}.`,
      disclaimer: DISCLAIMER,
    };
  }

  const effectiveDeadlines = deadlines ?? evaluation.deadlineAudit;
  const effectiveFilingDeadline =
    params.filingDeadline ??
    evaluation.recommendedAppealTrack.filingDeadline ??
    effectiveDeadlines?.primaryDeadline?.deadlineIso ??
    evaluation.auditDate;

  const isCustomDoc = evaluation.isCustomDocument === true;

  const effectiveRecipientLabel =
    typeof params.recipientLabel === "string" && params.recipientLabel.trim().length > 0
      ? params.recipientLabel.trim()
      : isCustomDoc
        ? evaluation.jurisdiction === "CN-NFRA"
          ? "保险公司理赔核查与消费者权益保护部"
          : "Health Plan Appeals & Compliance Department"
        : caseData?.payerName ?? "Health Plan Appeals & Compliance Department";

  const effectiveReceiptHash =
    typeof params.receiptHash === "string" && params.receiptHash.trim().length > 0
      ? params.receiptHash.trim()
      : "PENDING_RECEIPT_SEAL";

  const resolvedRules = Array.isArray(statutoryFindings) && statutoryFindings.length > 0
    ? statutoryFindings
    : (evaluation.statutoryRules ??
        (evaluation.statutoryRuleIds ?? []).map((id) => getStatutoryRuleById(id)).filter(Boolean));

  const citations = resolvedRules.map((rule) => ({
    ruleId: rule.ruleId,
    citation: rule.citation,
    officialTitle: rule.officialTitle,
    primarySourceUrl: rule.primarySourceUrl,
    quotePolicy: rule.quotePolicy ?? "STRUCTURED_SUMMARY_ONLY",
  }));

  const isChinaCase = evaluation.jurisdiction === "CN-NFRA";
  const placeholderInventory = isChinaCase
    ? [
        "[PATIENT_1]",
        "[DOB_1]",
        "[CN_ID_1]",
        "[POLICY_ID_1]",
        "[MRN_1]",
        "[PHONE_1]",
        "[EMAIL_1]",
        "[HOSPITAL_1]",
      ]
    : [
        "[PATIENT_1]",
        "[DOB_1]",
        "[SSN_1]",
        "[POLICY_ID_1]",
        "[MRN_1]",
        "[PHONE_1]",
        "[EMAIL_1]",
        "[HOSPITAL_1]",
      ];

  const fa = evaluation.financialAudit;
  const tracks = Array.isArray(effectiveDeadlines?.tracks) ? effectiveDeadlines.tracks : [];
  const checklistItems = [];
  let subject = "";
  let redactedLetter = "";

  if (isCustomDoc) {
    const redactedSnippet =
      typeof redactedText === "string" && redactedText.trim().length > 0
        ? redactedText.trim().replace(/\s+/g, " ").slice(0, 360)
        : "";
    const snippetSuffix =
      typeof redactedText === "string" && redactedText.trim().length > 360 ? "…" : "";

    if (isChinaCase) {
      const wp = evaluation.waitingPeriodAudit;
      const mc = evaluation.marketingComplianceAudit;
      const art23Track = tracks.find((t) => t.trackId === "cn-art23-complex-adjudication");
      subject = mc?.violation
        ? "商业健康保险理赔核定异议申诉函暨短期健康险合规核查清单（自定义理赔核验）"
        : "商业健康保险理赔核定异议申诉函暨法定核赔时限核查清单（自定义理赔核验）";

      checklistItems.push(
        `核对理赔确定性账目：总费用 ${fa.grossBilledFormatted}，医保统筹 ${fa.allowedOrSocialFormatted}，免赔额 ${fa.deductibleFormatted}，保司拟赔 ${fa.payerAssessedOrOfferFormatted}，依法应赔 ${fa.lawfulCapOrPayoutFormatted}，争议少赔差额 ${fa.flaggedAmountFormatted}。`,
        `依据《中华人民共和国保险法》第十七条，要求保险人就任何扣减或免责条款提供显著提示及明确说明证据；否则免责条款不产生效力。`,
        art23Track?.status === "OVERDUE"
          ? `依据《保险法》第二十三条、第二十四条，就核赔已超过 30 日复杂核定上限（逾期 +${art23Track.overdueDays} 天）且未在 3 日内出具书面拒赔通知提出正式异议。`
          : `依据《保险法》第二十三条、第二十四条，跟踪 30 日法定复杂核定截止日（${effectiveFilingDeadline}）及核定拒赔后 3 日内书面通知义务。`,
        mc?.violation
          ? `依据银保监办发〔2021〕7号，就短期健康险违规表述 [${mc.prohibitedTermsDetected.join("、") || "缺失“不保证续保”声明"}] 向国家金融监督管理总局（12378）提请合规核查。`
          : `如涉及一年期短期健康险续保争议，核验条款是否符合银保监办发〔2021〕7号“不保证续保”披露规范。`,
      );

      redactedLetter = [
        `日期：${evaluation.auditDate}`,
        `致：${effectiveRecipientLabel}（抄送：国家金融监督管理总局 12378 核查备忘）`,
        `申诉通道：${appealTrack}`,
        `主题：${subject}`,
        "",
        "一、被保险人与保单识别信息（浏览器本地脱敏占位符，0 B 明文离端）",
        "  - 被保险人：[PATIENT_1]",
        "  - 出生日期：[DOB_1] | 身份证号：[CN_ID_1]",
        "  - 保单号：[POLICY_ID_1] | 住院号：[MRN_1]",
        "  - 联系电话：[PHONE_1] | 电子邮箱：[EMAIL_1]",
        "  - 就诊医院：[HOSPITAL_1]",
        `  - 理赔申请/核定日期：${evaluation.determinationDate}${evaluation.dateInferred ? "（未检出明确日期，按核查日前10日推算）" : ""}`,
        `  - 法定复杂核定期截止日（第23条 30日）：${effectiveFilingDeadline}`,
        "",
        "二、自定义粘贴理赔单据确定性核算明细",
        ...(fa.lineItems || []).map((item) => `  - ${item.label}：${item.formatted}（${item.formula}）`),
        ...(wp?.applicable
          ? [`  - 等待期核查（保单第 ${wp.policyDay} 天 vs ${wp.waitingPeriodDays} 天等待期）：${wp.status} — ${wp.advisory}`]
          : []),
        "",
        "三、核心法定异议与监管合规要点",
        `1. 《中华人民共和国保险法》第十七条（免责条款效力）：本次理赔总费用 ${fa.grossBilledFormatted}，扣除医保统筹 ${fa.allowedOrSocialFormatted} 及免赔额 ${fa.deductibleFormatted} 后，依法应赔付 ${fa.lawfulCapOrPayoutFormatted}；对比保司拟赔 ${fa.payerAssessedOrOfferFormatted}，争议少赔差额为 ${fa.flaggedAmountFormatted}。保险人若援引格式合同免责条款扣减或拒赔，须举证已履行显著提示与明确说明义务，否则不产生效力。`,
        art23Track?.status === "OVERDUE"
          ? `2. 《中华人民共和国保险法》第二十三条、第二十四条（核赔逾期与书面通知）：本次理赔自 ${evaluation.determinationDate} 起已历时 ${effectiveDeadlines.elapsedDays} 天，超过 30 日法定复杂核定上限 +${art23Track.overdueDays} 天，请立即出具载明理由的书面核定/拒赔通知并履行赔付。`
          : `2. 《中华人民共和国保险法》第二十三条、第二十四条（核赔时限与书面通知）：请依法于 30 日复杂核定期限内（截止 ${effectiveFilingDeadline}）完成核定；如核定不属保险责任，须自核定之日起 3 日内发出载明理由的书面拒赔通知书；达成赔付协议后 10 日内支付赔款。`,
        mc?.violation
          ? `3. 银保监办发〔2021〕7号（短期健康险宣传合规）：从提交文本检出短期健康险禁用表述 [${mc.prohibitedTermsDetected.join("、") || "缺失“不保证续保”披露"}]，已同步列明备查并保留向国家金融监督管理总局（12378）反映之权利。`
          : "3. 短期健康险宣传合规核验（银保监办发〔2021〕7号）：当前文本未检出短期健康险禁用续保宣传用语。",
        "",
        "四、核验法条依据与官方检索入口",
        ...citations.map((c) => `  - ${c.citation}（${c.officialTitle}）— ${c.primarySourceUrl}`),
        ...tracks.map(
          (t) => `  - ${t.trackName}：${t.statutoryLimitLabel} | 截止日：${t.deadlineIso} | 状态：${t.status}`,
        ),
        ...(redactedSnippet
          ? [
              "",
              "五、本地脱敏单据摘录（0 B 原始 PII）",
              `  ${redactedSnippet}${snippetSuffix}`,
            ]
          : []),
        "",
        "申请人：[PATIENT_1]",
        "保单号：[POLICY_ID_1] | 联系方式：[PHONE_1] | [EMAIL_1]",
        "",
        `ClaimLens 可验证审计回执哈希（SHA-256）：${effectiveReceiptHash}`,
        ...(redactedText ? [`已附脱敏原文校验：是（${redactedText.length} 字符，0 B 原始 PII）`] : []),
        `免责声明 / Disclaimer: ${DISCLAIMER}`,
      ].join("\n");
    } else {
      const isUrgentCustom = evaluation.claimType === "oncology-urgent-denial";
      const isErCustom = evaluation.claimType === "er-surprise-eob";
      subject = isUrgentCustom
        ? "URGENT: Custom Claim Expedited Concurrent Appeal / External IRO Review (<= 72h) & HIPAA Access Demand"
        : isErCustom
          ? "Formal ERISA / ACA Internal Appeal & No Surprises Act Cost-Sharing Reprocessing Demand (Custom EOB Audit)"
          : "Formal ERISA / ACA Internal Appeal & Claim File Reprocessing Demand (Custom Claim Audit)";

      checklistItems.push(
        `Verify custom claim math: Gross Billed ${fa.grossBilledFormatted}, Payer Assessed ${fa.payerAssessedOrOfferFormatted}, Lawful Cost-Sharing Cap ${fa.lawfulCapOrPayoutFormatted}, Disputed Amount ${fa.flaggedAmountFormatted}.`,
        isErCustom
          ? `Cite 42 U.S.C. § 300gg-111 and 45 CFR §§ 149.110, 149.410 to enforce in-network QPA cost-sharing (${fa.lawfulCapOrPayoutFormatted}) and $0.00 balance billing.`
          : `Cite 29 CFR § 2560.503-1 and 45 CFR § 147.136 for formal internal appeal and external IRO review rights.`,
        `Serve HIPAA Right of Access demand (45 CFR § 164.524) for the complete claim file, pricing/QPA methodology, and clinical review criteria within 30 calendar days (zero retrieval fee).`,
        `File before statutory deadline ${effectiveFilingDeadline} (${evaluation.recommendedAppealTrack.urgency}).`,
      );

      redactedLetter = [
        `Date: ${evaluation.auditDate}`,
        `To: ${effectiveRecipientLabel}`,
        `Appeal Track: ${appealTrack}`,
        `Subject: ${subject}`,
        "",
        "Member & Claim Identification (Local-Only Redacted Placeholders):",
        "  - Patient / Member: [PATIENT_1]",
        "  - Date of Birth: [DOB_1] | SSN: [SSN_1]",
        "  - Policy / Member ID: [POLICY_ID_1] | Medical Record Number: [MRN_1]",
        "  - Contact: [PHONE_1] | [EMAIL_1]",
        "  - Provider / Facility: [HOSPITAL_1]",
        `  - Determination / EOB Date: ${evaluation.determinationDate}${evaluation.dateInferred ? " (inferred default; verify against notice)" : ""}`,
        `  - Statutory Filing Deadline: ${effectiveFilingDeadline}`,
        "",
        "1. Summary of Custom Claim / EOB Audit",
        `Based on the custom claim document audited locally on ${evaluation.auditDate}, gross billed charges total ${fa.grossBilledFormatted} and payer-assessed patient responsibility totals ${fa.payerAssessedOrOfferFormatted}. Applying deterministic statutory cost-sharing limits yields a lawful patient cap of ${fa.lawfulCapOrPayoutFormatted} and a disputed amount of ${fa.flaggedAmountFormatted}.`,
        "",
        "2. Deterministic Statutory Recalculation",
        ...(fa.lineItems || []).map((item) => `  - ${item.label}: ${item.formatted} (${item.formula})`),
        "",
        "3. Applicable Statutory Authorities & Deadlines",
        ...citations.map((c) => `  - ${c.citation} (${c.officialTitle}) — ${c.primarySourceUrl}`),
        ...tracks.map(
          (t) =>
            `  - ${t.trackName}: ${t.statutoryLimitLabel} | Deadline: ${t.deadlineIso} | Status: ${t.status}`,
        ),
        ...(redactedSnippet
          ? [
              "",
              "4. Redacted Source Document Excerpt (0 B Raw PII)",
              `  ${redactedSnippet}${snippetSuffix}`,
            ]
          : []),
        "",
        `${redactedSnippet ? "5" : "4"}. Action Requested`,
        isUrgentCustom
          ? `Please initiate simultaneous Expedited Internal Appeal and Expedited External IRO Review (<= 72 hours) under 45 CFR § 147.136, adjust patient liability in accordance with the plan's in-network cost-sharing cap (${fa.lawfulCapOrPayoutFormatted}), and produce the complete claim file and clinical criteria within 30 calendar days under 45 CFR § 164.524.`
          : `Please reprocess this claim within statutory ERISA/ACA timelines, adjust patient liability to the lawful cap of ${fa.lawfulCapOrPayoutFormatted} (correcting the disputed ${fa.flaggedAmountFormatted} assessment), confirm $0.00 prohibited balance billing where applicable, credit all cost-sharing toward in-network accumulators, and furnish the full claim file and QPA/review methodology under 45 CFR § 164.524.`,
        "",
        "Sincerely,",
        "[PATIENT_1]",
        "Policy ID: [POLICY_ID_1] | Contact: [PHONE_1] | [EMAIL_1]",
        "",
        `ClaimLens Verifiable Audit Receipt Hash: ${effectiveReceiptHash}`,
        ...(redactedText ? [`Redacted Source Excerpt Attached: Yes (${redactedText.length} chars, 0 B raw PII)`] : []),
        `Disclaimer: ${DISCLAIMER}`,
      ].join("\n");
    }
  } else if (evaluation.caseId === "us-nsa-er") {
    subject =
      "Formal ERISA / ACA Internal Appeal & No Surprises Act Emergency Cost-Sharing Reprocessing Demand";
    checklistItems.push(
      `Demand immediate EOB reprocessing at In-Network QPA (${fa.qpaRecognizedAmountFormatted}) with lawful patient cost-sharing capped at ${fa.lawfulPatientCostSharingFormatted} and $0.00 balance billing.`,
      `Dispute unlawful OON overcharge of ${fa.unlawfulOverchargeFormatted} under 42 U.S.C. § 300gg-111 and 45 CFR §§ 149.110, 149.410.`,
      `Require credit of all emergency cost-sharing toward the plan's In-Network deductible and In-Network OOP maximum.`,
      `Submit before the 180-day ACA internal appeal deadline (${effectiveFilingDeadline}).`,
    );

    redactedLetter = [
      `Date: ${evaluation.auditDate}`,
      `To: ${effectiveRecipientLabel} — Appeals & Grievances Department`,
      `Appeal Track: ${appealTrack}`,
      `Subject: ${subject}`,
      "",
      "Member & Claim Identification (Local-Only Redacted Placeholders):",
      "  - Patient / Member: [PATIENT_1]",
      "  - Date of Birth: [DOB_1] | SSN: [SSN_1]",
      "  - Policy / Member ID: [POLICY_ID_1] | Medical Record Number: [MRN_1]",
      "  - Contact: [PHONE_1] | [EMAIL_1]",
      "  - Emergency Facility: [HOSPITAL_1]",
      `  - Adverse EOB Determination Date: ${evaluation.determinationDate}`,
      `  - Statutory Filing Deadline (180-Day Internal Appeal): ${effectiveFilingDeadline}`,
      "",
      "1. Summary of Payer EOB Misadjudication",
      `On ${evaluation.determinationDate}, the plan adjudicated emergency stabilization services rendered at [HOSPITAL_1] using out-of-network cost-sharing tiers, assessing ${fa.payerAssessedPatientFormatted} in patient responsibility (${fa.oonDeductibleAppliedFormatted} OON deductible + ${fa.oonCoinsuranceAppliedFormatted} 40% OON coinsurance + ${fa.providerBalanceBillFormatted} provider balance bill on ${fa.billedFormatted} gross billed charges).`,
      "",
      "2. Deterministic Statutory Recalculation (No Surprises Act)",
      `Under 42 U.S.C. § 300gg-111 and 45 CFR §§ 149.110, 149.410, emergency services furnished by a nonparticipating facility or clinician must be covered without prior authorization, capped at in-network cost-sharing calculated against the recognized amount / Qualifying Payment Amount (QPA), accumulated toward in-network deductibles and OOP maximums, and protected from balance billing ($0.00):`,
      `  - Plan Recognized Amount / QPA: ${fa.qpaRecognizedAmountFormatted}`,
      `  - Remaining In-Network Deductible: ${fa.lawfulInNetworkDeductibleFormatted}`,
      `  - Lawful In-Network Coinsurance (20%): ${fa.lawfulInNetworkCoinsuranceFormatted}`,
      `  - Lawful Total Patient Responsibility Cap: ${fa.lawfulPatientCostSharingFormatted}`,
      `  - Lawful Provider Balance Bill: ${fa.lawfulBalanceBillFormatted}`,
      `  - Unlawful Overcharge Demanded for Correction: ${fa.unlawfulOverchargeFormatted}`,
      "",
      "3. Applicable Statutory Authorities & Deadlines",
      ...citations.map(
        (c) => `  - ${c.citation} (${c.officialTitle}) — ${c.primarySourceUrl}`,
      ),
      ...tracks.map(
        (t) =>
          `  - ${t.trackName}: ${t.statutoryLimitLabel} | Deadline: ${t.deadlineIso} | Status: ${t.status}`,
      ),
      "",
      "4. Action Requested",
      `Please reprocess this EOB within statutory ERISA/ACA timelines, adjust total patient liability to ${fa.lawfulPatientCostSharingFormatted}, confirm $0.00 balance-billing liability, credit all cost-sharing to the in-network deductible/OOP accumulator, and provide the complete claim file and QPA calculation methodology if any portion remains disputed.`,
      "",
      "Sincerely,",
      "[PATIENT_1]",
      "Policy ID: [POLICY_ID_1] | Contact: [PHONE_1] | [EMAIL_1]",
      "",
      `ClaimLens Verifiable Audit Receipt Hash: ${effectiveReceiptHash}`,
      ...(redactedText ? [`Redacted Source Excerpt Attached: Yes (${redactedText.length} chars, 0 B raw PII)`] : []),
      `Disclaimer: ${DISCLAIMER}`,
    ].join("\n");
  } else if (evaluation.caseId === "us-aca-oncology") {
    subject =
      "URGENT: Request for Expedited Concurrent Internal Appeal & External IRO Review (<= 72h) + HIPAA 30-Day Claim File Demand";
    checklistItems.push(
      `Invoke simultaneous Expedited Internal Appeal + Expedited External IRO Review (<= 72 hours) under 45 CFR § 147.136 due to urgent EGFR+ NSCLC progression risk.`,
      `Document financial exposure: ${fa.monthlyCashPriceFormatted}/mo cash price (${fa.annualCashPriceFormatted}/yr) vs remaining In-Network OOP cap ${fa.remainingAnnualOopCapFormatted} (${fa.firstMonthNetSavingsFormatted} first-month savings / ${fa.twelveMonthProtectedExposureFormatted} 12-month exposure).`,
      `Serve HIPAA Right of Access demand (45 CFR § 164.524) for full clinical review guidelines, medical-necessity criteria, and reviewer credentials within 30 calendar days (zero retrieval fees).`,
      `Preserve 180-day internal appeal window (${evaluation.recommendedAppealTrack.internalAppealDeadline}) and 4-month / 45-day external IRO rights.`,
    );

    redactedLetter = [
      `Date: ${evaluation.auditDate}`,
      `To: ${effectiveRecipientLabel} — Expedited Appeals & Utilization Review Unit`,
      `Appeal Track: ${appealTrack}`,
      `Subject: ${subject}`,
      "",
      "Member & Claim Identification (Local-Only Redacted Placeholders):",
      "  - Patient / Member: [PATIENT_1]",
      "  - Date of Birth: [DOB_1] | SSN: [SSN_1]",
      "  - Policy / Member ID: [POLICY_ID_1] | Medical Record Number: [MRN_1]",
      "  - Contact: [PHONE_1] | [EMAIL_1]",
      "  - Treating Oncology Center: [HOSPITAL_1]",
      `  - Adverse Benefit Determination Date: ${evaluation.determinationDate}`,
      `  - Expedited Review Target Deadline (<= 72 Hours): ${effectiveFilingDeadline}`,
      `  - Standard 180-Day Internal Appeal Window Cutoff: ${evaluation.recommendedAppealTrack.internalAppealDeadline}`,
      "",
      "1. Urgent Medical Necessity & Concurrent Expedited Review Invocation",
      `Because delaying prescribed Stage IIIB/IV EGFR+ NSCLC oral targeted therapy (Osimertinib 80mg) creates an urgent risk of clinical progression and serious jeopardy to life or health, [PATIENT_1] formally invokes simultaneous Expedited Internal Appeal and Expedited External Independent Review Organization (IRO) review pursuant to 45 CFR § 147.136 and 29 CFR § 2560.503-1, requiring a binding decision within <= 72 hours.`,
      "",
      "2. Deterministic Financial Exposure & In-Network OOP Cap Analysis",
      `  - Denied Monthly Specialty Cash Price: ${fa.monthlyCashPriceFormatted} (${fa.annualCashPriceFormatted} / 12 months)`,
      `  - Plan In-Network Annual OOP Maximum: ${fa.inNetworkOopMaxFormatted} (${fa.inNetworkOopMetFormatted} met YTD)`,
      `  - Maximum Remaining Annual In-Network Patient Cost: ${fa.remainingAnnualOopCapFormatted}`,
      `  - First-Month Net Savings Upon Coverage Approval: ${fa.firstMonthNetSavingsFormatted}`,
      `  - 12-Month Financial Exposure Protected: ${fa.twelveMonthProtectedExposureFormatted}`,
      "",
      "3. Simultaneous HIPAA Right of Access Demand (45 CFR § 164.524)",
      "Pursuant to 45 CFR § 164.524 and 29 CFR § 2560.503-1, please furnish within 30 calendar days (at no retrieval fee) the complete claim file, all internal medical-necessity criteria, pharmacy formulary exception standards, and the clinical credentials of every reviewer involved in this denial.",
      "",
      "4. Verified Statutory References & Statutory Deadlines",
      ...citations.map(
        (c) => `  - ${c.citation} (${c.officialTitle}) — ${c.primarySourceUrl}`,
      ),
      ...tracks.map(
        (t) =>
          `  - ${t.trackName}: ${t.statutoryLimitLabel} | Deadline: ${t.deadlineIso} | Status: ${t.status}`,
      ),
      "",
      "Sincerely,",
      "[PATIENT_1]",
      "Policy ID: [POLICY_ID_1] | MRN: [MRN_1] | Contact: [PHONE_1] | [EMAIL_1]",
      "",
      `ClaimLens Verifiable Audit Receipt Hash: ${effectiveReceiptHash}`,
      ...(redactedText ? [`Redacted Source Excerpt Attached: Yes (${redactedText.length} chars, 0 B raw PII)`] : []),
      `Disclaimer: ${DISCLAIMER}`,
    ].join("\n");
  } else {
    // Case 3: cn-nfra-short-term
    const wp = evaluation.waitingPeriodAudit;
    const mc = evaluation.marketingComplianceAudit;
    subject =
      "商业短期健康保险理赔核定异议申诉函暨监管核查清单（银保监办发〔2021〕7号 & 《保险法》第17/23/24条）";

    checklistItems.push(
      `要求保险人就院外靶向特药免责条款提供《中华人民共和国保险法》第十七条规定的显著提示及明确说明证据；否则该免责条款不产生效力，应按 ${fa.lawfulPayoutAbsentArt17Formatted} 核赔（补足争议差额 ${fa.disputedUnderpaymentFormatted}）。`,
      `就核赔已超过《保险法》第二十三条 30 日复杂核定上限（逾期 +${evaluation.recommendedAppealTrack.overdueDays} 天）且未按第二十四条在 3 日内出具书面拒赔通知并说明理由提出正式异议。`,
      `就一年期（365天）短期健康险违规使用禁用词 [${mc.prohibitedTermsDetected.join("、")}] 且未显著载明“不保证续保”向国家金融监督管理总局（12378）提请合规核查（银保监办发〔2021〕7号）。`,
      wp.cleared
        ? `等待期核验通过：出险日为保单第 ${wp.policyDay} 天（>= ${wp.waitingPeriodDays} 天等待期，超出 +${wp.marginDays} 天）。`
        : `等待期预警：当前出险日为保单第 ${wp.policyDay} 天（较 ${wp.waitingPeriodDays} 天等待期差 ${wp.shortfallDays} 天），提交前须重点核实意外伤害无等待期例外、连续续保免等待期约定及等待期免责条款本身是否履行第十七条明确说明义务。`,
    );

    redactedLetter = [
      `日期：${evaluation.auditDate}`,
      `致：${effectiveRecipientLabel} 理赔核查与消费者权益保护部（抄送：国家金融监督管理总局 12378 核查备忘）`,
      `申诉通道：${appealTrack}`,
      `主题：${subject}`,
      "",
      "一、被保险人与保单识别信息（浏览器本地脱敏占位符，0 B 明文离端）",
      "  - 被保险人：[PATIENT_1]",
      "  - 出生日期：[DOB_1] | 身份证号：[CN_ID_1]",
      "  - 保单号：[POLICY_ID_1] | 住院号：[MRN_1]",
      "  - 联系电话：[PHONE_1] | 电子邮箱：[EMAIL_1]",
      "  - 就诊医院：[HOSPITAL_1]",
      `  - 理赔申请日期：${evaluation.determinationDate}（截至 ${evaluation.auditDate} 已历时 ${effectiveDeadlines.elapsedDays} 天）`,
      `  - 法定复杂核定期截止日（第23条 30日）：${effectiveFilingDeadline}`,
      "",
      "二、确定性理赔金额核算与等待期核查",
      `  - 医疗总费用：${fa.totalBillFormatted}`,
      `  - 基本医保统筹已付：${fa.socialInsurancePaidFormatted}`,
      `  - 医保结算后个人剩余：${fa.netRemainingAfterSocialFormatted}（院内住院 ${fa.inpatientEligibleFormatted} + 院外靶向特药 ${fa.outOfHospitalDrugFormatted}）`,
      `  - 年度免赔额：${fa.deductibleFormatted}`,
      `  - 保司拟赔付金额：${fa.payerOfferFormatted}`,
      `  - 未尽《保险法》第17条明确说明义务时依法应赔付：${fa.lawfulPayoutAbsentArt17Formatted}`,
      `  - 院外靶向特药争议少赔差额：${fa.disputedUnderpaymentFormatted}`,
      `  - 等待期核查（保单第 ${wp.policyDay} 天 vs ${wp.waitingPeriodDays} 天等待期）：${wp.status} — ${wp.advisory}`,
      "",
      "三、核心法定异议与监管合规要点",
      `1. 《中华人民共和国保险法》第十七条（免责条款效力）：保险人援引院外靶向特药免责条款拒赔 ${fa.outOfHospitalDrugFormatted}，须举证证明在订立合同时已在投保单/保险单作出足以引起注意的显著提示，并以书面或口头形式作出明确说明；未尽前述义务的，该免责条款不产生效力。`,
      `2. 《中华人民共和国保险法》第二十三条、第二十四条（核赔逾期与书面通知义务）：本次理赔自 ${evaluation.determinationDate} 提交申请已历时 ${effectiveDeadlines.elapsedDays} 天，超出 30 日法定复杂核定期限 +${evaluation.recommendedAppealTrack.overdueDays} 天，且尚未在核定后 3 日内收到载明理由的书面拒赔通知书；达成协议后须于 10 日内履行赔付。`,
      `3. 银保监办发〔2021〕7号（短期健康险规范宣传）：本保单保障期间为 365 天（一年期短期健康险），却在宣传材料及首页使用禁用表述 [${mc.prohibitedTermsDetected.join("、")}] 且未显著载明“不保证续保”，涉嫌违反短期健康险监管红线。`,
      "",
      "四、核验法条依据与官方检索入口",
      ...citations.map(
        (c) => `  - ${c.citation}（${c.officialTitle}）— ${c.primarySourceUrl}`,
      ),
      ...tracks.map(
        (t) =>
          `  - ${t.trackName}：${t.statutoryLimitLabel} | 截止日：${t.deadlineIso} | 状态：${t.status}`,
      ),
      "",
      "申请人：[PATIENT_1]",
      "保单号：[POLICY_ID_1] | 联系方式：[PHONE_1] | [EMAIL_1]",
      "",
      `ClaimLens 可验证审计回执哈希（SHA-256）：${effectiveReceiptHash}`,
      ...(redactedText ? [`已附脱敏原文校验：是（${redactedText.length} 字符，0 B 原始 PII）`] : []),
      `免责声明 / Disclaimer: ${DISCLAIMER}`,
    ].join("\n");
  }

  return {
    ok: true,
    caseId: evaluation.caseId,
    jurisdiction: evaluation.jurisdiction,
    appealTrack,
    recipientLabel: effectiveRecipientLabel,
    filingDeadline: effectiveFilingDeadline,
    subject,
    redactedLetter,
    checklistItems,
    citations,
    placeholderInventory,
    receiptHash: effectiveReceiptHash,
    rawPiiBytes: 0,
    disclaimer: DISCLAIMER,
  };
}
