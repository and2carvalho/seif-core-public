import { createHash } from "node:crypto";
export const VOLATILE_FRONTMATTER_KEYS = Object.freeze([
    "integrity_hash", "key_fingerprint", "signature", "fingerprint", "generated_at",
    "status", "updated_at", "consumed", "consumed_at", "parked_at",
]);
export const ROUTING_BODY_KEYS = Object.freeze([
    "_instruction", "protocol", "content_type", "module_id", "cycle_id", "pending_id",
    "classification", "decay_exempt", "schema", "status", "updated_at", "consumed",
    "consumed_at", "parked_at", "integrity_hash", "key_fingerprint", "signature", "fingerprint",
]);
export class StructuralValidationError extends Error {
    code = "STRUCTURAL_INVALID";
}
export class UnsupportedVersionError extends Error {
    code = "UNSUPPORTED_VERSION";
}
export class CanonicalizationError extends Error {
    code = "CANONICALIZATION_INVALID";
}
export class HashMismatchError extends Error {
    code = "HASH_MISMATCH";
}
export class UnknownRequiredTypeError extends Error {
    code = "UNKNOWN_REQUIRED_TYPE";
}
function isObject(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}
/** RFC 8785-compatible JCS for the JSON values used by the Protocol contract. */
export function jcs(value) {
    if (value === null || typeof value === "boolean" || typeof value === "string" || typeof value === "number") {
        return JSON.stringify(value);
    }
    if (Array.isArray(value))
        return `[${value.map(jcs).join(",")}]`;
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${jcs(value[key])}`).join(",")}}`;
}
export function sha256(bytes) {
    return createHash("sha256").update(bytes).digest("hex");
}
export function evidenceCanonicalHash(input) {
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
const OBSERVATION_PROFILE = "observation-evidence/v1";
const OBSERVATION_REQUIRED = new Set(["profile", "observation_type", "observed_at", "sourceRevision"]);
const OBSERVATION_OPTIONAL = new Set(["subject_ref", "actor_ref", "correlation_id", "labels"]);
function assertNonEmpty(value, field) {
    if (typeof value !== "string" || value.length === 0)
        throw new StructuralValidationError(`${field} must be a non-empty string`);
}
function observationMetadata(observation) {
    const profile = {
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
        ...(observation.sourceAnchors === undefined ? {} : { source_anchors: observation.sourceAnchors }),
        ...(observation.checkpoint === undefined ? {} : { checkpoint: observation.checkpoint }),
        ...(observation.order === undefined ? {} : { order: observation.order }),
        ...(observation.limits === undefined ? {} : { limits: observation.limits }),
        ...(observation.provenanceRefs === undefined ? {} : { provenance_refs: observation.provenanceRefs }),
        ...(observation.contextRefs === undefined ? {} : { context_refs: observation.contextRefs }),
    };
}
export function validateObservation(observation) {
    assertNonEmpty(observation.observationId, "observationId");
    assertNonEmpty(observation.observationType, "observationType");
    assertNonEmpty(observation.observerRef, "observerRef");
    assertNonEmpty(observation.sourceRevision, "sourceRevision");
    assertNonEmpty(observation.method, "method");
    assertNonEmpty(observation.observedAt, "observedAt");
    if (!isObject(observation.measured))
        throw new StructuralValidationError("measured must be an object");
    if (!["complete", "partial", "insufficiently_observed"].includes(observation.completeness)) {
        throw new StructuralValidationError("invalid observation completeness");
    }
    for (const [kind, state] of Object.entries(observation.sourceAnchors ?? {})) {
        if (!state || typeof state !== "object" || !["known", "unknown", "insufficiently_observed"].includes(state.status ?? "")) {
            throw new StructuralValidationError(`invalid source anchor state: ${kind}`);
        }
        if (state.status === "known")
            assertNonEmpty(state.value, `${kind}.value`);
        if (state.status === "insufficiently_observed")
            assertNonEmpty(state.reason, `${kind}.reason`);
    }
}
export function observationToEvidenceInput(input) {
    validateObservation(input.observation);
    return {
        kind: "observation",
        contentType: "application/json",
        content: jcs(input.observation),
        contentEncoding: "utf-8",
        classification: input.classification,
        workspaceId: input.workspaceId,
        metadata: observationMetadata(input.observation),
    };
}
export function validateEvidenceInput(input) {
    assertNonEmpty(input.kind, "kind");
    assertNonEmpty(input.contentType, "contentType");
    assertNonEmpty(input.classification, "classification");
    assertNonEmpty(input.workspaceId, "workspaceId");
    if (!["utf-8", "base64"].includes(input.contentEncoding))
        throw new StructuralValidationError("invalid contentEncoding");
    if (input.metadata !== undefined && !isObject(input.metadata))
        throw new StructuralValidationError("metadata must be an object");
    const observation = input.metadata?.observation;
    if (observation === undefined)
        return;
    if (!isObject(observation))
        throw new StructuralValidationError("metadata.observation must be an object");
    for (const key of Object.keys(observation)) {
        if (!OBSERVATION_REQUIRED.has(key) && !OBSERVATION_OPTIONAL.has(key))
            throw new StructuralValidationError(`unknown observation metadata: ${key}`);
    }
    for (const key of OBSERVATION_REQUIRED)
        if (!(key in observation))
            throw new StructuralValidationError(`missing observation metadata: ${key}`);
    if (observation.profile !== OBSERVATION_PROFILE)
        throw new UnsupportedVersionError(`unsupported observation profile: ${String(observation.profile)}`);
    for (const key of ["profile", "observation_type", "observed_at", "sourceRevision"])
        assertNonEmpty(observation[key], `metadata.observation.${key}`);
}
export function createEvidence(input) {
    validateEvidenceInput(input);
    const canonicalHash = evidenceCanonicalHash(input);
    return Object.freeze({
        protocol: "SEIF-EVIDENCE-v1",
        evidence: Object.freeze({ ...input, metadata: Object.freeze({ ...(input.metadata ?? {}) }) }),
        evidenceId: `ev_${canonicalHash.slice(0, 16)}`,
        canonicalHash,
    });
}
export function createObservationEvidence(input) {
    return createEvidence(observationToEvidenceInput(input));
}
export function validateEvidence(evidence) {
    if (evidence.protocol !== "SEIF-EVIDENCE-v1")
        throw new UnsupportedVersionError(`unsupported evidence protocol: ${evidence.protocol}`);
    validateEvidenceInput(evidence.evidence);
    const hash = evidenceCanonicalHash(evidence.evidence);
    if (hash !== evidence.canonicalHash)
        throw new HashMismatchError(`canonical hash ${hash} != ${evidence.canonicalHash}`);
    if (evidence.evidenceId !== `ev_${hash.slice(0, 16)}`)
        throw new HashMismatchError(`evidence id does not match canonical hash`);
}
export async function signEvidence(evidence, signer) {
    validateEvidence(evidence);
    const signature = await signer.sign(evidence.canonicalHash);
    return Object.freeze({ ...evidence, signature: Object.freeze({ ...signature }) });
}
export async function verifyEvidenceSignature(evidence, signer) {
    validateEvidence(evidence);
    return evidence.signature !== undefined && await signer.verify(evidence.canonicalHash, evidence.signature);
}
const FRONTMATTER_ORDER = ["protocol", "content_type", "module_id", "cycle_id", "pending_id", "classification", "decay_exempt", "instruction", "status", "updated_at", "consumed", "consumed_at", "parked_at", "generated_at", "integrity_hash", "key_fingerprint", "signature", "fingerprint"];
const REQUIRED = ["protocol", "classification", "instruction"];
function yamlScalar(value) {
    if (typeof value === "boolean")
        return value ? "true" : "false";
    if (typeof value === "string") {
        if (value.includes("\n"))
            return "|";
        if (/^[a-zA-Z0-9_./@-]+$/.test(value))
            return value;
        return JSON.stringify(value);
    }
    if (typeof value === "number")
        return String(value);
    return JSON.stringify(value);
}
function emitFrontmatter(frontmatter) {
    const fm = { ...frontmatter };
    if (fm.content_type === "application/json")
        delete fm.content_type;
    const keys = [...FRONTMATTER_ORDER.filter((key) => key in fm), ...Object.keys(fm).filter((key) => !FRONTMATTER_ORDER.includes(key)).sort()];
    const lines = [];
    for (const key of keys) {
        const value = fm[key];
        if (typeof value === "string" && value.includes("\n")) {
            lines.push(`${key}: |`, ...value.split("\n").map((line) => ` ${line}`));
        }
        else
            lines.push(`${key}: ${yamlScalar(value)}`);
    }
    return lines.join("\n");
}
function validate(input) {
    for (const key of REQUIRED)
        if (!(key in input.frontmatter))
            throw new StructuralValidationError(`missing required frontmatter field: ${key}`);
    const contentType = String(input.frontmatter.content_type ?? "application/json");
    if (contentType !== "application/json" && contentType !== "text/markdown")
        throw new UnsupportedVersionError(`unsupported content_type: ${contentType}`);
    if (contentType === "text/markdown" && !("__markdown_body__" in input.body))
        throw new StructuralValidationError("markdown body is required");
    if (contentType === "application/json" && !isObject(input.body))
        throw new StructuralValidationError("JSON body must be an object");
}
export function canonicalEnvelopeBytes(input) {
    validate(input);
    const fm = { ...input.frontmatter };
    for (const key of VOLATILE_FRONTMATTER_KEYS)
        delete fm[key];
    const frontmatter = emitFrontmatter(fm);
    const contentType = String(input.frontmatter.content_type ?? "application/json");
    const body = contentType === "text/markdown"
        ? String(input.body.__markdown_body__)
        : JSON.stringify(Object.fromEntries(Object.entries(input.body).filter(([key]) => !ROUTING_BODY_KEYS.includes(key))), (_, value) => value);
    return Buffer.from(`${frontmatter}\n---\n${body}`, "utf8");
}
export function createEnvelope(input) {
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
