export const VOLATILE_FRONTMATTER_KEYS = Object.freeze([
  "integrity_hash", "key_fingerprint", "signature", "fingerprint", "generated_at",
  "status", "updated_at", "consumed", "consumed_at", "consumed_in_cycle",
  "quarantine_reason", "quarantined_at", "superseded_by", "parked_at",
] as const);

export const ROUTING_BODY_KEYS = Object.freeze([
  "_instruction", "protocol", "content_type", "module_id", "cycle_id", "pending_id",
  "classification", "decay_exempt", "schema", "status", "updated_at", "consumed",
  "consumed_at", "parked_at", "integrity_hash", "key_fingerprint", "signature", "fingerprint",
] as const);

export const FRONTMATTER_KEY_ORDER: readonly string[] = [
  "protocol", "content_type", "module_id", "cycle_id", "pending_id", "classification",
  "decay_exempt", "instruction", "status", "updated_at", "consumed", "consumed_at",
  "consumed_in_cycle", "quarantine_reason", "quarantined_at", "superseded_by",
  "parked_at", "generated_at", "integrity_hash", "key_fingerprint", "signature", "fingerprint",
];

export const REQUIRED_FRONTMATTER = ["protocol", "classification", "instruction"];
export const BODY_ENCODINGS: readonly string[] = ["application/json", "text/markdown"];
export const DEFAULT_BODY_ENCODING = "application/json";
export const EMIT_DEFAULT_CONTENT_TYPE = false;
