// ClaimLens Origin 1 cross-origin action bridge (100% DOM-Free, zero user data, zero PHI).
// Runs inside the hidden bridge frame (ctx.isTop === false) when another Open Agentic Website
// queries ClaimLens public airlock capabilities. Pure ESM module with zero DOM access.

import { AIRLOCK_CAPABILITIES } from "../lib/pii-airlock/index.js";
import { CASE_IDS, CORPUS_VERSION, DISCLAIMER } from "../lib/domain-core/index.js";

const CAPABILITIES_DESCRIPTION =
  "Read ClaimLens public PII airlock capabilities: supported PII categories, bilingual IPI firewall rule IDs, SHA-256 receipt schema, and synthetic case IDs. Read-only, zero user data, changes nothing.";

const CAPABILITIES_INPUT_SCHEMA = {
  type: "object",
  properties: {},
  additionalProperties: false,
};

function readPublicCapabilities() {
  return {
    ok: true,
    site: "ClaimLens",
    ...AIRLOCK_CAPABILITIES,
    supportedCaseIds: [...CASE_IDS],
    corpusVersion: CORPUS_VERSION,
    userDataBytes: 0,
    disclaimer: DISCLAIMER,
  };
}

export function registerActions(actions) {
  actions.register({
    name: "get_airlock_capabilities",
    description: CAPABILITIES_DESCRIPTION,
    effect: "read",
    availability: "bridge",
    callerOrigins: ["*"],
    slyData: { reads: [], writes: [] },
    inputSchema: CAPABILITIES_INPUT_SCHEMA,
    execute: readPublicCapabilities,
  });
}
