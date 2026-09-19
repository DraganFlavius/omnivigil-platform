/** Product-wide constants. No secrets belong here. */

export const PRODUCT_NAME = "OmniVigil";

export const API_VERSION = "v1";

export const API_KEY_PREFIX = "ovig_live_";

/** Public ingest-key id prefix. HMAC secret is `ovk_` + random; header sends the prefix only. */
export const INGEST_KEY_PREFIX = "ovk_";

/** One-time invite token prefix. Raw value returned once; only HMAC hash is stored. */
export const INVITE_TOKEN_PREFIX = "ovinv_";

export const INVITE_ACCEPT_PATH = "/invite/accept";

export const DEFAULT_PAGE_SIZE = 25;
export const MAX_PAGE_SIZE = 100;

export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_LENGTH = 128;

export const MIN_CONFIDENCE = 0;
export const MAX_CONFIDENCE = 100;

/**
 * Ethical constraint encoded as a constant so engines can import a single flag.
 * Engines must report to the asset owner only and must never generate or execute exploits.
 */
export const ETHICAL_CONSTRAINTS = {
  reportToOwnerOnly: true,
  generateExploits: false,
  executeExploits: false,
} as const;
