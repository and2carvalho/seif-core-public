import { createHash } from "node:crypto";
export type * from "./environment-graph.js";
import {
  BODY_ENCODINGS,
  DEFAULT_BODY_ENCODING,
  EMIT_DEFAULT_CONTENT_TYPE,
  FRONTMATTER_KEY_ORDER,
  REQUIRED_FRONTMATTER,
  ROUTING_BODY_KEYS,
  VOLATILE_FRONTMATTER_KEYS,
} from "./envelope-rules.js";

export { ROUTING_BODY_KEYS, VOLATILE_FRONTMATTER_KEYS };

export type Json = null | boolean | number | string | Json[] | { readonly [key: string]: Json };
export type FrontmatterValue = string | boolean | number | readonly Json[] | { readonly [key: string]: Json };

export interface EvidenceInput {
  readonly kind: string; readonly contentType: string; readonly content: string;
  readonly contentEncoding: "utf-8" | "base64"; readonly classification: string;
  readonly workspaceId: string; readonly metadata?: JsonObject;
}
export type JsonObject = { readonly [key: string]: Json };

/** A source anchor is intentionally typed by owner; there is no universal Revision. */
export type SourceAnchorKind =
  | "git"
  | "sovereign_workspace"
  | "observed_source_root"
  | "binary"
  | "pod_composition"
  | "projection"
  | "vertical_resource";
export type KnowledgeState =
  | { readonly status: "known"; readonly value: string }
  | { readonly status: "unknown" }
  | { readonly status: "insufficiently_observed"; readonly reason: string };
export type SourceAnchors = Readonly<Partial<Record<SourceAnchorKind, KnowledgeState>>>;

export interface ObservationInput {
  readonly observationId: string;
  readonly observationType: string;
  readonly observerRef: string;
  readonly subjectRef?: string;
  /** Protocol-required selected source anchor. It is not a Core Revision type. */
  readonly sourceRevision: string;
  readonly sourceAnchors?: SourceAnchors;
  readonly checkpoint?: string;
  readonly measured: JsonObject;
  readonly method: string;
  readonly observedAt: string;
  readonly order?: number;
  readonly completeness: "complete" | "partial" | "insufficiently_observed";
  readonly limits?: readonly string[];
  readonly provenanceRefs?: readonly string[];
  readonly contextRefs?: Readonly<Record<string, string>>;
  readonly correlationId?: string;
  readonly labels?: Json;
}

export interface ObservationEvidenceInput {
  readonly observation: ObservationInput;
  readonly workspaceId: string;
  readonly classification: string;
}

export interface Evidence {
  readonly protocol: "SEIF-EVIDENCE-v1";
  readonly evidence: EvidenceInput;
  readonly evidenceId: string;
  readonly canonicalHash: string;
  readonly signature?: EvidenceSignature;
}

export interface EvidenceSignature {
  readonly publicKey: string;
  readonly value: string;
  readonly signedAt?: string;
}

export interface Signer {
  sign(canonicalHash: string): Promise<EvidenceSignature>;
  verify(canonicalHash: string, signature: EvidenceSignature): Promise<boolean>;
}

/** Minimal immutable persistence seam. Signing is deliberately not part of this port. */
export interface EvidencePersistencePort {
  put(evidence: Evidence): Promise<void>;
  get(evidenceId: string): Promise<Evidence | null>;
  has(evidenceId: string): Promise<boolean>;
}
export type EvidenceStore = EvidencePersistencePort;

export interface EnvelopeInput {
  readonly frontmatter: Readonly<Record<string, FrontmatterValue>>;
  readonly body: Readonly<Record<string, Json>> | { readonly __markdown_body__: string };
}
export interface Envelope extends EnvelopeInput {
  readonly protocol: string;
  readonly canonicalBytes: () => Uint8Array;
  readonly canonicalHash: () => string;
}

export class StructuralValidationError extends Error { readonly code = "STRUCTURAL_INVALID" as const; }
export class UnsupportedVersionError extends Error { readonly code = "UNSUPPORTED_VERSION" as const; }
export class CanonicalizationError extends Error { readonly code = "CANONICALIZATION_INVALID" as const; }
export class HashMismatchError extends Error { readonly code = "HASH_MISMATCH" as const; }
export class UnknownRequiredTypeError extends Error { readonly code = "UNKNOWN_REQUIRED_TYPE" as const; }

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** RFC 8785-compatible JCS for the JSON values used by the Protocol contract. */
export function jcs(value: Json): string {
  return serializeCanonicalJson(value);
}

function serializeCanonicalJson(value: Json, compareKeys?: (a: string, b: string) => number): string {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error(`jcs: non-finite number (${value}) is not valid JSON`);
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => serializeCanonicalJson(item, compareKeys)).join(",")}]`;
  }
  const keys = Object.keys(value).sort(compareKeys);
  return `{${keys.map((key) => `${JSON.stringify(key)}:${serializeCanonicalJson(value[key], compareKeys)}`).join(",")}}`;
}

export function sha256(bytes: Uint8Array | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function evidenceCanonicalHash(input: EvidenceInput): string {
  const contentBytes = input.contentEncoding === "utf-8"
    ? Buffer.from(input.content, "utf8")
    : Buffer.from(input.content, "base64");
  const metadata = input.metadata ?? {};
  const canonical = [
    "SEIF-EVIDENCE-v1",
    `kind=${input.kind}`,
    `content_type=${input.contentType}`,
    `content_sha256=${sha256(contentBytes)}`,
    `classification=${input.classification}`,
    `workspace_id=${input.workspaceId}`,
    `metadata=${jcs(metadata)}`,
    "",
  ].join("\n");
  return sha256(Buffer.from(canonical, "utf8"));
}

const OBSERVATION_PROFILE = "observation-evidence/v1" as const;
const OBSERVATION_REQUIRED = new Set(["profile", "observation_type", "observed_at", "sourceRevision"]);
const OBSERVATION_OPTIONAL = new Set(["subject_ref", "actor_ref", "correlation_id", "labels"]);

function assertNonEmpty(value: unknown, field: string): asserts value is string {
  if (typeof value !== "string" || value.length === 0) throw new StructuralValidationError(`${field} must be a non-empty string`);
}

function observationMetadata(observation: ObservationInput): JsonObject {
  const profile: JsonObject = {
    profile: OBSERVATION_PROFILE,
    observation_type: observation.observationType,
    observed_at: observation.observedAt,
    sourceRevision: observation.sourceRevision,
    actor_ref: observation.observerRef,
    ...(observation.subjectRef === undefined ? {} : { subject_ref: observation.subjectRef }),
    ...(observation.correlationId === undefined ? {} : { correlation_id: observation.correlationId }),
    ...(observation.labels === undefined ? {} : { labels: observation.labels }),
  };
  return {
    observation: profile,
    observation_id: observation.observationId,
    method: observation.method,
    measured: observation.measured,
    completeness: observation.completeness,
    ...(observation.sourceAnchors === undefined ? {} : { source_anchors: observation.sourceAnchors as unknown as Json }),
    ...(observation.checkpoint === undefined ? {} : { checkpoint: observation.checkpoint }),
    ...(observation.order === undefined ? {} : { order: observation.order }),
    ...(observation.limits === undefined ? {} : { limits: observation.limits as unknown as Json }),
    ...(observation.provenanceRefs === undefined ? {} : { provenance_refs: observation.provenanceRefs as unknown as Json }),
    ...(observation.contextRefs === undefined ? {} : { context_refs: observation.contextRefs as unknown as Json }),
  };
}

export function validateObservation(observation: ObservationInput): void {
  assertNonEmpty(observation.observationId, "observationId");
  assertNonEmpty(observation.observationType, "observationType");
  assertNonEmpty(observation.observerRef, "observerRef");
  assertNonEmpty(observation.sourceRevision, "sourceRevision");
  assertNonEmpty(observation.method, "method");
  assertNonEmpty(observation.observedAt, "observedAt");
  if (!isObject(observation.measured)) throw new StructuralValidationError("measured must be an object");
  if (!["complete", "partial", "insufficiently_observed"].includes(observation.completeness)) {
    throw new StructuralValidationError("invalid observation completeness");
  }
  for (const [kind, state] of Object.entries(observation.sourceAnchors ?? {})) {
    if (!state || typeof state !== "object" || !["known", "unknown", "insufficiently_observed"].includes((state as { status?: string }).status ?? "")) {
      throw new StructuralValidationError(`invalid source anchor state: ${kind}`);
    }
    if ((state as { status: string }).status === "known") assertNonEmpty((state as { value?: unknown }).value, `${kind}.value`);
    if ((state as { status: string }).status === "insufficiently_observed") assertNonEmpty((state as { reason?: unknown }).reason, `${kind}.reason`);
  }
}

export function observationToEvidenceInput(input: ObservationEvidenceInput): EvidenceInput {
  validateObservation(input.observation);
  return {
    kind: "observation",
    contentType: "application/json",
    content: jcs(input.observation as unknown as Json),
    contentEncoding: "utf-8",
    classification: input.classification,
    workspaceId: input.workspaceId,
    metadata: observationMetadata(input.observation),
  };
}

export function validateEvidenceInput(input: EvidenceInput): void {
  assertNonEmpty(input.kind, "kind");
  assertNonEmpty(input.contentType, "contentType");
  assertNonEmpty(input.classification, "classification");
  assertNonEmpty(input.workspaceId, "workspaceId");
  if (!["utf-8", "base64"].includes(input.contentEncoding)) throw new StructuralValidationError("invalid contentEncoding");
  if (input.metadata !== undefined && !isObject(input.metadata)) throw new StructuralValidationError("metadata must be an object");
  const observation = input.metadata?.observation;
  if (observation === undefined) return;
  if (!isObject(observation)) throw new StructuralValidationError("metadata.observation must be an object");
  for (const key of Object.keys(observation)) {
    if (!OBSERVATION_REQUIRED.has(key) && !OBSERVATION_OPTIONAL.has(key)) throw new StructuralValidationError(`unknown observation metadata: ${key}`);
  }
  for (const key of OBSERVATION_REQUIRED) if (!(key in observation)) throw new StructuralValidationError(`missing observation metadata: ${key}`);
  if (observation.profile !== OBSERVATION_PROFILE) throw new UnsupportedVersionError(`unsupported observation profile: ${String(observation.profile)}`);
  for (const key of ["profile", "observation_type", "observed_at", "sourceRevision"]) assertNonEmpty(observation[key], `metadata.observation.${key}`);
}

export function createEvidence(input: EvidenceInput): Evidence {
  validateEvidenceInput(input);
  const canonicalHash = evidenceCanonicalHash(input);
  return Object.freeze({
    protocol: "SEIF-EVIDENCE-v1",
    evidence: Object.freeze({ ...input, metadata: Object.freeze({ ...(input.metadata ?? {}) }) }),
    evidenceId: `ev_${canonicalHash.slice(0, 16)}`,
    canonicalHash,
  });
}

export function createObservationEvidence(input: ObservationEvidenceInput): Evidence {
  return createEvidence(observationToEvidenceInput(input));
}

export function validateEvidence(evidence: Evidence): void {
  if (evidence.protocol !== "SEIF-EVIDENCE-v1") throw new UnsupportedVersionError(`unsupported evidence protocol: ${evidence.protocol}`);
  validateEvidenceInput(evidence.evidence);
  const hash = evidenceCanonicalHash(evidence.evidence);
  if (hash !== evidence.canonicalHash) throw new HashMismatchError(`canonical hash ${hash} != ${evidence.canonicalHash}`);
  if (evidence.evidenceId !== `ev_${hash.slice(0, 16)}`) throw new HashMismatchError(`evidence id does not match canonical hash`);
}

export async function signEvidence(evidence: Evidence, signer: Signer): Promise<Evidence> {
  validateEvidence(evidence);
  const signature = await signer.sign(evidence.canonicalHash);
  return Object.freeze({ ...evidence, signature: Object.freeze({ ...signature }) });
}

export async function verifyEvidenceSignature(evidence: Evidence, signer: Signer): Promise<boolean> {
  validateEvidence(evidence);
  return evidence.signature !== undefined && await signer.verify(evidence.canonicalHash, evidence.signature);
}

function yamlScalar(value: FrontmatterValue): string {
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "string") {
    if (value.includes("\n")) return "|";
    if (/^[a-zA-Z0-9_./@-]+$/.test(value)) return value;
    return JSON.stringify(value);
  }
  if (typeof value === "number") return String(value);
  return JSON.stringify(value);
}

function emitFrontmatter(frontmatter: Readonly<Record<string, FrontmatterValue>>): string {
  const fm: Record<string, FrontmatterValue> = { ...frontmatter };
  if (!EMIT_DEFAULT_CONTENT_TYPE && fm.content_type === DEFAULT_BODY_ENCODING) delete fm.content_type;
  const keys = [...FRONTMATTER_KEY_ORDER.filter((key) => key in fm), ...Object.keys(fm).filter((key) => !FRONTMATTER_KEY_ORDER.includes(key)).sort()];
  const lines: string[] = [];
  for (const key of keys) {
    const value = fm[key];
    if (typeof value === "string" && value.includes("\n")) {
      lines.push(`${key}: |`, ...value.split("\n").map((line) => ` ${line}`));
    } else lines.push(`${key}: ${yamlScalar(value)}`);
  }
  return lines.join("\n");
}

function validate(input: EnvelopeInput): void {
  for (const key of REQUIRED_FRONTMATTER) if (!(key in input.frontmatter)) throw new StructuralValidationError(`missing required frontmatter field: ${key}`);
  const contentType = String(input.frontmatter.content_type ?? DEFAULT_BODY_ENCODING);
  if (!BODY_ENCODINGS.includes(contentType)) throw new UnsupportedVersionError(`unsupported content_type: ${contentType}`);
  if (contentType === "text/markdown" && !("__markdown_body__" in input.body)) throw new StructuralValidationError("markdown body is required");
  if (contentType === "application/json" && !isObject(input.body)) throw new StructuralValidationError("JSON body must be an object");
}

function compareEnvelopeBodyKeys(a: string, b: string): number {
  // UTF-8 byte order matches the Go and Python envelope implementations.
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

export function canonicalEnvelopeBytes(input: EnvelopeInput): Uint8Array {
  validate(input);
  const fm: Record<string, FrontmatterValue> = { ...input.frontmatter };
  for (const key of VOLATILE_FRONTMATTER_KEYS) delete fm[key];
  const frontmatter = emitFrontmatter(fm);
  const contentType = String(input.frontmatter.content_type ?? DEFAULT_BODY_ENCODING);
  const body = contentType === "text/markdown"
    ? String((input.body as { readonly __markdown_body__: string }).__markdown_body__)
    : serializeCanonicalJson(
      Object.fromEntries(Object.entries(input.body).filter(([key]) => !ROUTING_BODY_KEYS.includes(key as typeof ROUTING_BODY_KEYS[number]))),
      compareEnvelopeBodyKeys,
    );
  return Buffer.from(`${frontmatter}\n---\n${body}`, "utf8");
}

export function createEnvelope(input: EnvelopeInput): Envelope {
  validate(input);
  const frontmatter = Object.freeze({ ...input.frontmatter });
  const body = Object.freeze({ ...input.body });
  return Object.freeze({
    frontmatter, body, protocol: String(frontmatter.protocol),
    canonicalBytes: () => canonicalEnvelopeBytes({ frontmatter, body }),
    canonicalHash: () => sha256(canonicalEnvelopeBytes({ frontmatter, body })),
  });
}

export const CORE_S1_CONTRACT = Object.freeze({
  schemaRepository: "seif-schema", schemaRevision: "1d19594f690c099291c7486bdd2cf8ce3fa041fa",
  contractRepository: "seif-protocol-contract", contractRevision: "6b61f345c26aebad8f6e820d45dac92f7d099587",
});

export * from "./v1-contracts.js";
