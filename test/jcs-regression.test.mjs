/**
 * Regression tests for jcs() canonicalization bugs.
 * Run with: npm run build && node test/jcs-regression.test.mjs
 */
import { evidenceCanonicalHash, jcs } from "../dist/index.js";

let passed = 0;
let failed = 0;

function assert(condition, message) {
  if (condition) {
    console.log(`✅ ${message}`);
    passed++;
  } else {
    console.error(`❌ ${message}`);
    failed++;
  }
}

function assertThrows(fn, message) {
  try {
    fn();
    console.error(`❌ ${message} (expected throw)`);
    failed++;
  } catch (e) {
    console.log(`✅ ${message}`);
    passed++;
  }
}

console.log("=== jcs() Regression Tests ===\n");

// P0 Bug: jcs() accepts NaN and Infinity, producing invalid JSON
console.log("--- NaN/Infinity handling ---");

assertThrows(
  () => jcs(NaN),
  "jcs(NaN) should throw (NaN is not valid JSON)"
);

assertThrows(
  () => jcs(Infinity),
  "jcs(Infinity) should throw (Infinity is not valid JSON)"
);

assertThrows(
  () => jcs(-Infinity),
  "jcs(-Infinity) should throw"
);

assertThrows(
  () => jcs({ value: NaN }),
  "jcs({ value: NaN }) should throw"
);

assertThrows(
  () => jcs({ value: Infinity }),
  "jcs({ value: Infinity }) should throw"
);

assertThrows(
  () => jcs([1, NaN, 3]),
  "jcs([1, NaN, 3]) should throw"
);

// Valid numbers should still work
assert(
  jcs(42) === "42",
  "jcs(42) returns '42'"
);

assert(
  jcs(0) === "0",
  "jcs(0) returns '0'"
);

assert(
  jcs(-0) === "0",
  "jcs(-0) returns '0'"
);

assert(
  jcs(-1.5) === "-1.5",
  "jcs(-1.5) returns '-1.5'"
);

assert(
  jcs(1e10) === "10000000000",
  "jcs(1e10) returns '10000000000'"
);

assert(
  jcs({ a: 1, b: 2 }) === '{"a":1,"b":2}',
  "jcs({ a: 1, b: 2 }) returns canonical JSON"
);

const evidenceBase = {
  kind: "document",
  contentType: "text/plain",
  content: "same content",
  contentEncoding: "utf-8",
  classification: "internal",
  workspaceId: "workspace-1",
};
const metadataAB = { zeta: "last", alpha: { second: 2, first: 1 } };
const metadataBA = { alpha: { first: 1, second: 2 }, zeta: "last" };
assert(
  evidenceCanonicalHash({ ...evidenceBase, metadata: metadataAB }) ===
    evidenceCanonicalHash({ ...evidenceBase, metadata: metadataBA }),
  "evidenceCanonicalHash is invariant to metadata key order"
);

assert(
  jcs([1, 2, 3]) === "[1,2,3]",
  "jcs([1, 2, 3]) returns canonical JSON"
);

// Test that output matches RFC 8785 (JSON Canonicalization Scheme)
console.log("\n--- RFC 8785 compliance ---");
const obj = { b: 2, a: 1 };
const result = jcs(obj);
assert(
  result === '{"a":1,"b":2}',
  `Keys sorted: ${result}`
);

const nested = { z: { y: { x: 1 } } };
assert(
  jcs(nested) === '{"z":{"y":{"x":1}}}',
  "Nested objects canonicalized"
);

console.log(`\n=== Results: ${passed} passed, ${failed} failed ===`);
process.exit(failed > 0 ? 1 : 0);
