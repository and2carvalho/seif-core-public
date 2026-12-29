import assert from "node:assert/strict";
import { createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { createObservationEvidence, signEvidence, validateEvidence, validateEvidenceInput, verifyEvidenceSignature, StructuralValidationError } from "../dist/index.js";
import { observationFromContextHandle } from "./runtime-adapter.mjs";

class FixtureStore {
  #values = new Map();
  async put(value) {
    validateEvidence(value);
    const previous = this.#values.get(value.evidenceId);
    if (previous && previous.canonicalHash !== value.canonicalHash) throw new Error("immutable evidence collision");
    this.#values.set(value.evidenceId, structuredClone(value));
  }
  async get(id) { return structuredClone(this.#values.get(id) ?? null); }
  async has(id) { return this.#values.has(id); }
}

const cleanHandle = {
  home_workspace_id: "ws_generic",
  pod_id: "pod_fixture",
  composition_revision: "PCR-v1:fixture",
  binary_identity: "bin:fixture",
  store_identity: { git_head: "abc123", git_clean: true, observed_source_root: "EQUIVALENT_TO_GIT_HEAD" },
};
const dirtyHandle = {
  home_workspace_id: "ws_dirty",
  store_identity: { git_head: "abc123", git_clean: false, observed_source_root: "UNKNOWN" },
};

const clean = observationFromContextHandle(cleanHandle);
validateEvidence(clean);
assert.equal(clean.evidenceId, `ev_${clean.canonicalHash.slice(0, 16)}`);
assert.equal(clean.evidence.metadata.observation.profile, "observation-evidence/v1");

const dirty = observationFromContextHandle(dirtyHandle, { git_head: "known", git_clean: false });
const dirtyAnchors = dirty.evidence.metadata.source_anchors;
assert.equal(dirty.evidence.metadata.completeness, "insufficiently_observed");
assert.deepEqual(dirtyAnchors.observed_source_root, { status: "unknown" });
assert.equal(dirtyAnchors.git.value, "abc123");
assert.equal(dirty.evidence.metadata.observation.sourceRevision, "abc123");
assert.equal(dirty.evidence.metadata.observation.sourceRevision === dirtyAnchors.observed_source_root.value, false);
console.log("FALSE_SOURCE_SUFFICIENCY = 0");

assert.throws(() => validateEvidenceInput({ ...clean.evidence, metadata: {
  ...clean.evidence.metadata,
  observation: { ...clean.evidence.metadata.observation, fabricated: true },
} }), StructuralValidationError);

const generic = createObservationEvidence({
  workspaceId: "ws_generic-producer",
  classification: "PUBLIC",
  observation: {
    observationId: "obs_generic-1",
    observationType: "file_measurement",
    observerRef: "generic-fixture",
    sourceRevision: "resource:fixture-v1",
    sourceAnchors: { vertical_resource: { status: "known", value: "resource:fixture-v1" } },
    measured: { bytes: 42, stable: true },
    method: "fixture-read",
    observedAt: "2026-08-24T20:00:00.000Z",
    completeness: "complete",
  },
});
validateEvidence(generic);
assert.equal(generic.evidence.metadata.observation.actor_ref, "generic-fixture");
console.log("CORE_OBSERVATION_GENERICITY_PASS");

const store = new FixtureStore();
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const publicKeyB64 = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64");
const signer = {
  async sign(hash) { return { publicKey: publicKeyB64, value: sign(null, Buffer.from(hash, "hex"), privateKey).toString("base64") }; },
  async verify(hash, signature) {
    const rawPublic = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(signature.publicKey, "base64")]);
    return verify(null, Buffer.from(hash, "hex"), createPublicKey({ key: rawPublic, type: "spki", format: "der" }), Buffer.from(signature.value, "base64"));
  },
};
const signed = await signEvidence(clean, signer);
await store.put(signed);
assert.equal(await store.has(signed.evidenceId), true);
const reloaded = await store.get(signed.evidenceId);
validateEvidence(reloaded);
assert.equal(reloaded.evidenceId, signed.evidenceId);
assert.equal(reloaded.canonicalHash, signed.canonicalHash);
assert.deepEqual(reloaded.evidence, clean.evidence);
assert.equal(await verifyEvidenceSignature(reloaded, signer), true);
console.log("DETERMINISTIC_EVIDENCE_ROUND_TRIP: PASS");

console.log("CONTEXT_HANDLE_ADAPTER_PASS");
console.log("DURABLE_SIGNED_EVIDENCE_PASS (sign, persist, fresh-read, verify)");
