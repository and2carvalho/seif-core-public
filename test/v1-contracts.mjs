// Round-trip and negative conformance checks for candidate v1 contracts
// (seif.object-ref.v1, seif.typed-relation.v1, seif.perspective.v1,
//  seif.package.v1, seif.composition.v1) against real corpora 060/072/074/076/077.

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  validateObjectRefV1,
  validateTypedRelationV1,
  validatePerspectiveV1,
  validatePackageV1,
  validateCompositionV1,
  computeDocumentDigestV1,
} from "../dist/index.js";

const contractRoot = process.env.SEIF_PROTOCOL_CONTRACT_ROOT;
if (!contractRoot) {
  throw new Error("SEIF_PROTOCOL_CONTRACT_ROOT must point to seif-protocol-contract checkout");
}

function loadJson(relPath) {
  return JSON.parse(fs.readFileSync(path.join(contractRoot, relPath), "utf8"));
}

function roundTrip(value) {
  return JSON.parse(JSON.stringify(value));
}

function assertValid(fn, relPath) {
  const doc = loadJson(relPath);
  const res = fn(doc);
  assert.equal(res.ok, true, `${relPath} expected valid, got: ${res.ok ? "" : res.error}`);
  const rt = fn(roundTrip(res.value));
  assert.equal(rt.ok, true, `${relPath} round-trip failed: ${rt.ok ? "" : rt.error}`);
  assert.deepEqual(rt.value, doc);
}

function assertInvalid(fn, value, label) {
  const res = fn(value);
  assert.equal(res.ok, false, `${label} expected invalid, got ok`);
}

// 072: seif.object-ref.v1
for (const rel of [
  "corpus/072-object-ref-v1/valid/scoped-digest.json",
  "corpus/072-object-ref-v1/valid/scoped-version.json",
]) {
  assertValid(validateObjectRefV1, rel);
}
for (const rel of [
  "corpus/072-object-ref-v1/invalid/absolute-path-id.json",
  "corpus/072-object-ref-v1/invalid/empty-id.json",
  "corpus/072-object-ref-v1/invalid/malformed-digest.json",
  "corpus/072-object-ref-v1/invalid/missing-scope.json",
  "corpus/072-object-ref-v1/invalid/unknown-member.json",
]) {
  assertInvalid(validateObjectRefV1, loadJson(rel), rel);
}

// 074: seif.typed-relation.v1
for (const rel of [
  "corpus/074-typed-relation-v1/valid/belongs-to.json",
  "corpus/074-typed-relation-v1/valid/composes.json",
  "corpus/074-typed-relation-v1/valid/delivers-to.json",
  "corpus/074-typed-relation-v1/valid/depends-on.json",
  "corpus/074-typed-relation-v1/valid/observes-requires-evaluation.json",
]) {
  assertValid(validateTypedRelationV1, rel);
}
for (const rel of [
  "corpus/074-typed-relation-v1/invalid/absolute-path-endpoint.json",
  "corpus/074-typed-relation-v1/invalid/implicit-allow.json",
  "corpus/074-typed-relation-v1/invalid/malformed-authority-contract.json",
  "corpus/074-typed-relation-v1/invalid/missing-scope.json",
  "corpus/074-typed-relation-v1/invalid/public-access-claim.json",
  "corpus/074-typed-relation-v1/invalid/unknown-predicate.json",
]) {
  assertInvalid(validateTypedRelationV1, loadJson(rel), rel);
}

// 060: seif.perspective.v1 (all valid and all SCHEMA-invalid vectors from index.json)
{
  const index = loadJson("corpus/060-perspective/index.json");
  let validCount = 0;
  let invalidSchemaCount = 0;
  for (const entry of index.cases) {
    if (entry.format === "source-type") continue;
    const rel = `corpus/060-perspective/${entry.path}`;
    if (entry.valid) {
      assertValid(validatePerspectiveV1, rel);
      validCount += 1;
    } else if (Array.isArray(entry.rules) && entry.rules.length === 1 && entry.rules[0] === "SCHEMA") {
      assertInvalid(validatePerspectiveV1, loadJson(rel), rel);
      invalidSchemaCount += 1;
    }
  }
  assert.equal(validCount, 7, "expected 7 valid 060-perspective vectors");
  assert.equal(invalidSchemaCount, 22, "expected 22 SCHEMA-invalid 060-perspective vectors");
}

// 076: seif.package.v1
assertValid(validatePackageV1, "corpus/076-package-v1/valid/package.json");
{
  const pkg = loadJson("corpus/076-package-v1/valid/package.json");
  assert.equal(computeDocumentDigestV1(pkg), pkg.digest);
  const tampered = structuredClone(pkg);
  tampered.version = "9.9.9";
  assertInvalid(validatePackageV1, tampered, "package tampered digest");

  for (const badSize of [Number.NaN, Number.POSITIVE_INFINITY, -1]) {
    const bad = structuredClone(pkg);
    bad.content[0].size_bytes = badSize;
    assertInvalid(validatePackageV1, bad, `package size_bytes=${String(badSize)}`);
  }

  const withUndefined = structuredClone(pkg);
  withUndefined.origin.license = undefined;
  assertInvalid(validatePackageV1, withUndefined, "package undefined origin.license");

  const badMedia = structuredClone(pkg);
  badMedia.content[0].media_type = "not a media type";
  assertInvalid(validatePackageV1, badMedia, "package invalid media_type");

  const cpDup = structuredClone(pkg);
  cpDup.composition_points = [
    { id: "point-a", kind: "slot", ref: pkg.content[0].ref, cardinality: "one" },
    { id: "point-a", kind: "slot", ref: pkg.content[0].ref, cardinality: "one" },
  ];
  cpDup.digest = computeDocumentDigestV1(cpDup);
  assertInvalid(validatePackageV1, cpDup, "package duplicate composition_points");

  const cpUnsorted = structuredClone(pkg);
  cpUnsorted.composition_points = [
    { id: "point-b", kind: "slot", ref: pkg.content[0].ref, cardinality: "one" },
    { id: "point-a", kind: "slot", ref: pkg.content[0].ref, cardinality: "one" },
  ];
  cpUnsorted.digest = computeDocumentDigestV1(cpUnsorted);
  assertInvalid(validatePackageV1, cpUnsorted, "package unsorted composition_points");

  const depUnsorted = structuredClone(pkg);
  if (depUnsorted.dependencies.length >= 2) {
    depUnsorted.dependencies = [...depUnsorted.dependencies].reverse();
    depUnsorted.digest = computeDocumentDigestV1(depUnsorted);
    assertInvalid(validatePackageV1, depUnsorted, "package unsorted dependencies");
  }
}
for (const rel of [
  "corpus/076-package-v1/invalid/unknown-member.json",
  "corpus/076-package-v1/invalid/duplicate-dependency.json",
]) {
  assertInvalid(validatePackageV1, loadJson(rel), rel);
}

// 077: seif.composition.v1 (including L03 hyphenated schema rejection)
assertValid(validateCompositionV1, "corpus/077-composition-v1/valid/composition.json");
assertValid(validateCompositionV1, "corpus/077-composition-v1/valid/same-package-point-distinct-targets.json");
{
  const comp = loadJson("corpus/077-composition-v1/valid/composition.json");
  assert.equal(computeDocumentDigestV1(comp), comp.digest);
  const hyphenated = structuredClone(comp);
  hyphenated.schema = "seif-composition.v1";
  assertInvalid(validateCompositionV1, hyphenated, "L03 hyphenated seif-composition.v1");

  const withUndefined = structuredClone(comp);
  withUndefined.members[0] = undefined;
  assertInvalid(validateCompositionV1, withUndefined, "composition undefined member");

  const badProjectKind = structuredClone(comp);
  badProjectKind.project_ref.kind = "package";
  badProjectKind.digest = computeDocumentDigestV1(badProjectKind);
  assertInvalid(validateCompositionV1, badProjectKind, "composition wrong project_ref.kind");

  const badPackageKind = structuredClone(comp);
  badPackageKind.members[0].package_ref.kind = "project";
  badPackageKind.digest = computeDocumentDigestV1(badPackageKind);
  assertInvalid(validateCompositionV1, badPackageKind, "composition wrong package_ref.kind");

  const nullProfile = structuredClone(comp);
  nullProfile.build_profile_ref = null;
  nullProfile.digest = computeDocumentDigestV1(nullProfile);
  assert.equal(validateCompositionV1(nullProfile).ok, true, "composition null build_profile_ref should be valid");
}
for (const rel of [
  "corpus/077-composition-v1/invalid/composition-digest-mismatch.json",
  "corpus/077-composition-v1/invalid/duplicate-member.json",
  "corpus/077-composition-v1/invalid/unsorted-distinct-targets.json",
]) {
  assertInvalid(validateCompositionV1, loadJson(rel), rel);
}

console.log("V1_CONTRACTS_ROUNDTRIP_PASS (060, 072, 074, 076, 077)");
