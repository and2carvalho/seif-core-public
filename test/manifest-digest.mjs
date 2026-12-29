import assert from "node:assert/strict";
import { createHash } from "node:crypto";

function manifestDigest(rawBytes) {
  return createHash("sha256").update(rawBytes).digest("hex");
}

const lfManifestBytes = Buffer.from('{\n  "version": 1,\n  "entries": []\n}\n', "utf8");
const crlfManifestBytes = Buffer.from(lfManifestBytes.toString("utf8").replaceAll("\n", "\r\n"), "utf8");

assert.deepEqual(
  JSON.parse(lfManifestBytes.toString("utf8")),
  JSON.parse(crlfManifestBytes.toString("utf8")),
  "LF and CRLF manifest bytes parse to the same JSON",
);
assert.notEqual(
  manifestDigest(lfManifestBytes),
  manifestDigest(crlfManifestBytes),
  "manifest digest covers exact raw bytes, including line endings",
);

console.log("Raw conformance manifest digest semantics: PASS");
