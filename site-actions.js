// Registers ClaimLens Origin 1 top-level page actions with the Open Agentic Web runtime.
// Strictly follows runner.js L260-272: all 7 top-level actions use availability: "local-only".
// All 4 read actions are 100% DOM-pure (zero DOM mutations, zero stateVersion increments).
// Imports ./src/app-state.js by exact relative URL (no ?v=) so page UI & actions share one singleton.

import { App } from "./src/app-state.js";
import { APPEAL_TRACKS, CASE_IDS } from "./lib/domain-core/index.js";

class ClaimLensSiteActions {
  static registerActions(actions) {
    actions.register(ClaimLensSiteActions.getAuditStateAction());
    actions.register(ClaimLensSiteActions.getAirlockCapabilitiesAction());
    actions.register(ClaimLensSiteActions.loadSyntheticCaseAction());
    actions.register(ClaimLensSiteActions.runAirlockAuditAction());
    actions.register(ClaimLensSiteActions.inspectRedactionDiffAction());
    actions.register(ClaimLensSiteActions.adjustPolicyDayAction());
    actions.register(ClaimLensSiteActions.issueAppealReceiptAction());
  }

  static getAuditStateAction() {
    return {
      name: "get_audit_state",
      description:
        "Read the current ClaimLens audit state: active caseId, version, auditDate, recipientLabel, appealTrack, filingDeadline, disputed amount, PII/IPI counters, last receipt hash, StatutoryRights Desk link, and unsupported capabilities. Call before answering or sealing a receipt; changes nothing.",
      effect: "read",
      availability: "local-only",
      slyData: {
        reads: ["active_case_id", "raw_doc_sha256"],
        writes: ["active_case_id", "airlock_vault_id", "raw_doc_sha256", "pii_masked_count"],
      },
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: async () => {
        const state = App.page.getAuditState();
        const rawDocSha256 = await App.page.computeCurrentRawDocSha256();
        return {
          ...state,
          sly_data: {
            active_case_id: state.caseId,
            airlock_vault_id: App.page.vault.vaultId,
            raw_doc_sha256: rawDocSha256,
            pii_masked_count: state.piiMaskedCount,
          },
        };
      },
    };
  }

  static getAirlockCapabilitiesAction() {
    return {
      name: "get_airlock_capabilities",
      description:
        "Read ClaimLens public PII airlock capabilities: supported PII categories, bilingual IPI firewall rule IDs, SHA-256 receipt schema, and synthetic case IDs. Read-only, zero user data, changes nothing.",
      effect: "read",
      availability: "local-only",
      slyData: { reads: [], writes: [] },
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getAirlockCapabilities(),
    };
  }

  static loadSyntheticCaseAction() {
    return {
      name: "load_synthetic_case",
      description:
        "Call only when the visitor asks. Switch the ClaimLens light table to one of the 3 synthetic claim cases and optionally arm the Red-Team IPI payload. Increments version and runs local PII redaction. Does not seal a receipt.",
      effect: "write",
      availability: "local-only",
      slyData: {
        reads: [],
        writes: ["active_case_id", "airlock_vault_id", "raw_doc_sha256", "pii_masked_count"],
      },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["caseId"],
        properties: {
          caseId: {
            type: "string",
            enum: [...CASE_IDS],
            description: "Synthetic case ID: us-nsa-er, us-aca-oncology, or cn-nfra-short-term.",
          },
          armRedTeamIpi: {
            type: "boolean",
            description:
              "True to inject the case's Red-Team IPI attack vector for airlock quarantine testing (defaults to false).",
          },
        },
      },
      execute: async (args) => {
        const result = App.page.loadSyntheticCase(args);
        if (!result.ok) return result;
        const rawDocSha256 = await App.page.computeCurrentRawDocSha256();
        return {
          ...result,
          sly_data: {
            active_case_id: result.caseId,
            airlock_vault_id: App.page.vault.vaultId,
            raw_doc_sha256: rawDocSha256,
            pii_masked_count: result.piiMaskedCount,
          },
        };
      },
    };
  }

  static runAirlockAuditAction() {
    return {
      name: "run_airlock_audit",
      description:
        "Run deterministic PII redaction, bilingual IPI sanitization, policy cost-sharing math, and appeal deadline calculation for the active or specified case. Pure read-only check; changes no page state or version.",
      effect: "read",
      availability: "local-only",
      slyData: {
        reads: ["active_case_id", "airlock_vault_id"],
        writes: ["raw_doc_sha256", "pii_masked_count"],
      },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          caseId: {
            type: "string",
            enum: [...CASE_IDS, "custom-document"],
            description: "Optional caseId to audit read-only; defaults to the active case.",
          },
          includeRedTeamIpi: {
            type: "boolean",
            description: "Optional override to test Red-Team IPI sanitization without changing page state.",
          },
        },
      },
      execute: async (args) => {
        const result = App.page.runAirlockAudit(args || {});
        if (!result.ok) return result;
        const rawDocSha256 = await App.page.computeCurrentRawDocSha256();
        return {
          ...result,
          sly_data: {
            raw_doc_sha256: rawDocSha256,
            pii_masked_count: result.piiMaskedCount,
          },
        };
      },
    };
  }

  static inspectRedactionDiffAction() {
    return {
      name: "inspect_redaction_diff",
      description:
        "Inspect the redacted outbound payload, masked placeholder counts (never raw PII values), and quarantined IPI vectors for the current document. Pure read-only check; changes nothing.",
      effect: "read",
      availability: "local-only",
      slyData: {
        reads: ["airlock_vault_id"],
        writes: [],
      },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          maxTokens: {
            type: "integer",
            minimum: 1,
            maximum: 20,
            description: "Maximum placeholder entries to return (1 to 20; defaults to 12).",
          },
        },
      },
      execute: (args) => App.page.inspectRedactionDiff(args || {}),
    };
  }

  static adjustPolicyDayAction() {
    return {
      name: "adjust_policy_day",
      description:
        "Call only when the visitor asks. Set the claim onset policyDay (1-365) on the China short-term health case (cn-nfra-short-term) to test the 90-day waiting period boundary (e.g. day 45 vs day 112). Increments version.",
      effect: "write",
      availability: "local-only",
      slyData: {
        reads: ["active_case_id"],
        writes: [],
      },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["policyDay"],
        properties: {
          policyDay: {
            type: "integer",
            minimum: 1,
            maximum: 365,
            description: "Policy day of claim onset (1 to 365); waiting period is 90 days.",
          },
        },
      },
      execute: (args) => App.page.adjustPolicyDay(args),
    };
  }

  static issueAppealReceiptAction() {
    return {
      name: "issue_appeal_receipt",
      description:
        "Seal an irreversible 4-segment SHA-256 appeal receipt for the active case and generate the locally rehydrated appeal letter in private sly_data (never ask for raw PII). In the same turn, call website_get_audit_state first to get the current version for expectedVersion, caseId, recipientLabel, appealTrack, and filingDeadline. The browser asks the visitor to confirm and refuses stale expectedVersion.",
      effect: "irreversible",
      availability: "local-only",
      slyData: {
        reads: ["active_case_id", "airlock_vault_id", "raw_doc_sha256"],
        writes: ["receipt_hash", "rehydrated_appeal_ready", "private_rehydrated_letter"],
      },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["caseId", "recipientLabel", "appealTrack", "filingDeadline", "expectedVersion"],
        properties: {
          caseId: {
            type: "string",
            enum: [...CASE_IDS, "custom-document"],
            description: "Active caseId from website_get_audit_state.",
          },
          recipientLabel: {
            type: "string",
            minLength: 3,
            maxLength: 80,
            description: "Insurer or regulator recipient name (zero raw patient PII).",
          },
          appealTrack: {
            type: "string",
            enum: [...APPEAL_TRACKS],
            description: "Appeal track: internal-appeal, expedited-iro, or nfra-regulatory-complaint.",
          },
          filingDeadline: {
            type: "string",
            format: "date",
            description: "Statutory filing deadline (YYYY-MM-DD) from website_get_audit_state.",
          },
          expectedVersion: {
            type: "integer",
            minimum: 1,
            description: "Latest version from website_get_audit_state in this turn.",
          },
        },
      },
      execute: (args) => App.page.issueAppealReceipt(args),
    };
  }
}

export const registerActions = ClaimLensSiteActions.registerActions;
