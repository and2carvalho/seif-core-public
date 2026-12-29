export type Json = null | boolean | number | string | Json[] | {
    readonly [key: string]: Json;
};
export type FrontmatterValue = string | boolean | number | readonly Json[] | {
    readonly [key: string]: Json;
};
export interface EvidenceInput {
    readonly kind: string;
    readonly contentType: string;
    readonly content: string;
    readonly contentEncoding: "utf-8" | "base64";
    readonly classification: string;
    readonly workspaceId: string;
    readonly metadata?: JsonObject;
}
export type JsonObject = {
    readonly [key: string]: Json;
};
/** A source anchor is intentionally typed by owner; there is no universal Revision. */
export type SourceAnchorKind = "git" | "sovereign_workspace" | "observed_source_root" | "binary" | "pod_composition" | "projection" | "vertical_resource";
export type KnowledgeState = {
    readonly status: "known";
    readonly value: string;
} | {
    readonly status: "unknown";
} | {
    readonly status: "insufficiently_observed";
    readonly reason: string;
};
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
    readonly body: Readonly<Record<string, Json>> | {
        readonly __markdown_body__: string;
    };
}
export interface Envelope extends EnvelopeInput {
    readonly protocol: string;
    readonly canonicalBytes: () => Uint8Array;
    readonly canonicalHash: () => string;
}
export declare const VOLATILE_FRONTMATTER_KEYS: readonly ["integrity_hash", "key_fingerprint", "signature", "fingerprint", "generated_at", "status", "updated_at", "consumed", "consumed_at", "parked_at"];
export declare const ROUTING_BODY_KEYS: readonly ["_instruction", "protocol", "content_type", "module_id", "cycle_id", "pending_id", "classification", "decay_exempt", "schema", "status", "updated_at", "consumed", "consumed_at", "parked_at", "integrity_hash", "key_fingerprint", "signature", "fingerprint"];
export declare class StructuralValidationError extends Error {
    readonly code: "STRUCTURAL_INVALID";
}
export declare class UnsupportedVersionError extends Error {
    readonly code: "UNSUPPORTED_VERSION";
}
export declare class CanonicalizationError extends Error {
    readonly code: "CANONICALIZATION_INVALID";
}
export declare class HashMismatchError extends Error {
    readonly code: "HASH_MISMATCH";
}
export declare class UnknownRequiredTypeError extends Error {
    readonly code: "UNKNOWN_REQUIRED_TYPE";
}
/** RFC 8785-compatible JCS for the JSON values used by the Protocol contract. */
export declare function jcs(value: Json): string;
export declare function sha256(bytes: Uint8Array | string): string;
export declare function evidenceCanonicalHash(input: EvidenceInput): string;
export declare function validateObservation(observation: ObservationInput): void;
export declare function observationToEvidenceInput(input: ObservationEvidenceInput): EvidenceInput;
export declare function validateEvidenceInput(input: EvidenceInput): void;
export declare function createEvidence(input: EvidenceInput): Evidence;
export declare function createObservationEvidence(input: ObservationEvidenceInput): Evidence;
export declare function validateEvidence(evidence: Evidence): void;
export declare function signEvidence(evidence: Evidence, signer: Signer): Promise<Evidence>;
export declare function verifyEvidenceSignature(evidence: Evidence, signer: Signer): Promise<boolean>;
export declare function canonicalEnvelopeBytes(input: EnvelopeInput): Uint8Array;
export declare function createEnvelope(input: EnvelopeInput): Envelope;
export declare const CORE_S1_CONTRACT: Readonly<{
    schemaRepository: "seif-schema";
    schemaRevision: "1d19594f690c099291c7486bdd2cf8ce3fa041fa";
    contractRepository: "seif-protocol-contract";
    contractRevision: "6b61f345c26aebad8f6e820d45dac92f7d099587";
}>;
