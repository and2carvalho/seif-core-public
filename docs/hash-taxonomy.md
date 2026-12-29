# SEIF hash taxonomy

| Name | Scope | S1 status |
|---|---|---|
| `PROTOCOL_CANONICAL_HASH` | Bytes defined by a specific Protocol contract: Evidence JCS formula or Envelope v1.1 frontmatter/body scope | Implemented |
| `WORKSPACE/CAS HASH` | Store/CAS content identity and workspace persistence | Deferred; owned by store/log/runtime |
| `PROJECTION IDENTITY` | Context projection and lineage/coherence identity | Separate; owned by `@seif/projection` |
| `VERTICAL SOURCE IDENTITY` | Estuda/domain artifact identity | Separate; vertical-owned |
| `RESOURCE REVISION` | Resource-specific change identity | Not unified; defer |
| `GIT SOURCE REVISION` | Repository implementation provenance | Governance/source binding, not artifact identity |

The shared SHA-256 byte digest helper is generic. Canonical input semantics are
type-specific and are never replaced by a generic hash helper.

The protocol conformance manifest checksum is a separate artifact checksum: it
covers the manifest file's exact bytes before JSON parsing. The core's pinned
expected value and the protocol-contract checkout must agree on that checksum;
see [issue #7](https://github.com/and2carvalho/seif-core-public/issues/7) for the
accepted-pin mismatch under investigation.
