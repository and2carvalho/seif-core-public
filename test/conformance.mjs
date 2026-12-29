import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import {
  createEnvelope,
  evidenceCanonicalHash,
  ROUTING_BODY_KEYS,
  VOLATILE_FRONTMATTER_KEYS,
} from "../dist/index.js";
import {
  BODY_ENCODINGS,
  DEFAULT_BODY_ENCODING,
  EMIT_DEFAULT_CONTENT_TYPE,
  FRONTMATTER_KEY_ORDER,
  REQUIRED_FRONTMATTER,
} from "../dist/envelope-rules.js";

const rules = JSON.parse(await readFile(new URL("./fixtures/canonicalization.json", import.meta.url), "utf8"));
assert.deepEqual(VOLATILE_FRONTMATTER_KEYS, rules.volatile_keys, "volatile_keys");
assert.deepEqual(ROUTING_BODY_KEYS, rules.routing_body_keys, "routing_body_keys");
assert.deepEqual(FRONTMATTER_KEY_ORDER, rules.frontmatter_key_order, "frontmatter_key_order");
assert.deepEqual(REQUIRED_FRONTMATTER, rules.required_frontmatter, "required_frontmatter");
assert.deepEqual(BODY_ENCODINGS, rules.body_encodings, "body_encodings");
assert.equal(DEFAULT_BODY_ENCODING, rules.default_body_encoding, "default_body_encoding");
assert.equal(EMIT_DEFAULT_CONTENT_TYPE, rules.emit_default_content_type, "emit_default_content_type");
console.log("Vendored canonicalization rules: PASS");

const root = process.env.SEIF_PROTOCOL_CONTRACT_ROOT;
if (!root) throw new Error("SEIF_PROTOCOL_CONTRACT_ROOT must point to the accepted protocol-contract checkout");
const manifestPath = join(root, "corpus/protocol-conformance-manifest-v0.1.json");
const manifestBytes = await readFile(manifestPath);
const digest = createHash("sha256").update(manifestBytes).digest("hex");
assert.equal(digest, "102ff17d456353de0fec5a9398469867f03c0b987674a90674ea24449ab26c14", "corpus manifest digest");
const manifest = JSON.parse(manifestBytes.toString("utf8"));
const goldenLayer = "SEIF-EVIDENCE-v1/golden";
const evidenceEntries = manifest.entries.filter(({ layer }) => layer === goldenLayer || layer === "SEIF-EVIDENCE-v1/cross-impl");
assert.equal(evidenceEntries.length, 52, "evidence vector count");
let goldenPassed = 0;
for (const entry of evidenceEntries) {
  const vector = JSON.parse(await readFile(join(root, entry.path), "utf8"));
  const e = vector.evidence;
  const actual = evidenceCanonicalHash({ kind: e.kind, contentType: e.content_type, content: e.content, contentEncoding: e.content_encoding, classification: e.classification, workspaceId: e.workspace_id, metadata: e.metadata ?? {} });
  assert.equal(actual, vector.expected.canonical_hash, `${entry.id}: evidence hash`);
  if (entry.layer === goldenLayer) goldenPassed++;
  else console.log(`${entry.path}: PASS (1/1)`);
}
assert.equal(goldenPassed, 50, "golden evidence vector count");
console.log(`tests/fixtures/golden/fixtures/: PASS (${goldenPassed}/50, 1/1 per file)`);

const pendingPath = "corpus/053-pending-lifecycle-signature.json";
const pending = JSON.parse(await readFile(join(root, pendingPath), "utf8"));
const publicKey = createPublicKey({
  key: Buffer.concat([
    Buffer.from("302a300506032b6570032100", "hex"),
    Buffer.from(pending.public_key_b64, "base64"),
  ]),
  type: "spki",
  format: "der",
});
const signature = Buffer.from(pending.signature_hex, "hex");
const pendingCases = ["frontmatter_before", "frontmatter_after"];
for (const field of pendingCases) {
  const actual = createEnvelope({ frontmatter: pending[field], body: pending.body }).canonicalHash();
  assert.equal(actual, pending.canonical_hash, `${pendingPath} ${field}: envelope hash`);
  assert.ok(verify(null, Buffer.from(actual, "hex"), publicKey, signature), `${pendingPath} ${field}: Ed25519 signature`);
}
console.log(`${pendingPath}: PASS (${pendingCases.length}/2, before and after)`);

const linksPath = "corpus/054-pending-links.json";
const linksBytes = await readFile(join(root, linksPath));
const linksVector = JSON.parse(linksBytes.toString("utf8"));
const linksEntry = manifest.entries.find(({ id }) => id === "054-pending-links");
assert.ok(linksEntry, `${linksPath}: manifest entry`);
assert.equal(linksEntry.path, linksPath, `${linksPath}: manifest path`);
assert.equal(createHash("sha256").update(linksBytes).digest("hex"), linksEntry.sha256, `${linksPath}: manifest digest`);
assert.equal(linksVector.schema_version, "0.3.0", `${linksPath}: schema version`);

// seif-core owns canonicalization, not a general JSON Schema runtime. This
// focused check exercises the pending-links constraints represented by 054.
function pendingLinksRejection(body) {
  const errors = [];
  for (const [amendmentIndex, amendment] of (body._amendments ?? []).entries()) {
    if (!Array.isArray(amendment.links)) continue;
    const prefix = `_amendments[${amendmentIndex}]`;
    for (const key of ["appended_by", "appended_at", "reviewed_by", "review_result", "review_ref"]) {
      if (!(key in amendment)) errors.push(`${prefix}: missing ${key}`);
    }
    if (typeof amendment.appended_by !== "string" || !amendment.appended_by.length) errors.push(`${prefix}: invalid appended_by`);
    if (typeof amendment.appended_at !== "string" || Number.isNaN(Date.parse(amendment.appended_at))) errors.push(`${prefix}: invalid appended_at`);
    if (typeof amendment.reviewed_by !== "string" || !amendment.reviewed_by.length) errors.push(`${prefix}: invalid reviewed_by`);
    if (!["accepted", "rejected"].includes(amendment.review_result)) errors.push(`${prefix}: invalid review_result`);
    if (typeof amendment.review_ref !== "string" || !amendment.review_ref.length) errors.push(`${prefix}: invalid review_ref`);
    for (const [linkIndex, link] of amendment.links.entries()) {
      const linkPrefix = `${prefix}.links[${linkIndex}]`;
      if (!["depends_on", "supersedes", "fulfills"].includes(link.rel)) errors.push(`${linkPrefix}: invalid rel`);
      const validArtifact = (artifact) => artifact && typeof artifact === "object" &&
        typeof artifact.type === "string" && artifact.type.length > 0 &&
        typeof artifact.id === "string" && /^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(artifact.id) &&
        Object.keys(artifact).every((key) => ["type", "id"].includes(key));
      if (!validArtifact(link.target)) errors.push(`${linkPrefix}: invalid target`);
      const source = link.source;
      if (!source || typeof source !== "object" || !validArtifact(source.artifact) ||
          typeof source.locator !== "string" || !/^amend-[A-Za-z0-9][A-Za-z0-9._-]*\/[A-Za-z][A-Za-z0-9_-]*$/.test(source.locator) ||
          typeof source.sha256 !== "string" || !/^[a-fA-F0-9]{64}$/.test(source.sha256) ||
          Object.keys(source).some((key) => !["artifact", "locator", "sha256"].includes(key))) {
        errors.push(`${linkPrefix}: invalid source`);
      }
      if (Object.keys(link).some((key) => !["rel", "target", "source", "note"].includes(key))) errors.push(`${linkPrefix}: unknown field`);
    }
  }
  return errors;
}

for (const vector of linksVector.valid) {
  assert.deepEqual(pendingLinksRejection(vector.body), [], `${linksPath} ${vector.id}: schema acceptance`);
  const bytes = createEnvelope({ frontmatter: vector.frontmatter, body: vector.body }).canonicalBytes();
  assert.equal(bytes.toString("utf8"), vector.expected.canonical_bytes_utf8, `${linksPath} ${vector.id}: canonical bytes`);
  assert.equal(createHash("sha256").update(bytes).digest("hex"), vector.expected.sha256, `${linksPath} ${vector.id}: sha256`);
}
for (const vector of linksVector.invalid) {
  assert.ok(pendingLinksRejection(vector.body).length > 0, `${linksPath} ${vector.id}: schema rejection`);
}
console.log(`${linksPath}: PASS (${linksVector.valid.length} valid, ${linksVector.invalid.length} rejected)`);

const envRoot = join(root, "tests/fixtures/envelope_v1_1");
const envelopeFixtures = ["001-markdown", "002-seed-v3", "003-memo", "004-volatile-status"];
for (const name of envelopeFixtures) {
  const fixture = JSON.parse(await readFile(join(envRoot, "fixtures", `${name}.json`), "utf8"));
  const raw = await readFile(join(envRoot, "inputs", `${name}.seif`), "utf8");
  const [, fmRaw, bodyRaw] = raw.match(/^---\n([\s\S]*?)\n---\n([\s\S]*)$/);
  const frontmatter = Object.fromEntries(fmRaw.split("\n").filter(Boolean).map((line) => {
    const i = line.indexOf(":"); const raw = line.slice(i + 1).trim();
    let value = raw;
    if (raw === "true" || raw === "false") value = raw === "true";
    else if (raw.startsWith("[") || raw.startsWith("{")) value = JSON.parse(raw);
    return [line.slice(0, i), value];
  }));
  const body = frontmatter.content_type === "text/markdown" ? { __markdown_body__: bodyRaw.trim() } : JSON.parse(bodyRaw);
  const actual = createEnvelope({ frontmatter, body }).canonicalHash();
  assert.equal(actual, fixture.expected.canonical_hash, `${name}: envelope hash`);
}
console.log(`tests/fixtures/envelope_v1_1/fixtures/: PASS (${envelopeFixtures.length}/4, 1/1 per file)`);

const nestedEnvelope = createEnvelope({
  frontmatter: pending.frontmatter_before,
  body: {
    z: [{ "\u{10000}": 1, "\uE000": 2, status: "nested", "2": 3, "10": 4 }, 0],
    status: "routing",
    a: true,
  },
});
const [, canonicalBody] = Buffer.from(nestedEnvelope.canonicalBytes()).toString("utf8").split("\n---\n");
assert.equal(canonicalBody, '{"a":true,"z":[{"10":4,"2":3,"status":"nested","\uE000":2,"\u{10000}":1},0]}');
console.log("Recursive envelope body key ordering: PASS");

const passed = evidenceEntries.length + pendingCases.length + envelopeFixtures.length + linksVector.valid.length + linksVector.invalid.length;
console.log(`TYPESCRIPT_CANONICALIZATION_CONFORMS: PASS (${passed} vectors)`);
console.log(`corpus_manifest_sha256: ${digest}`);
