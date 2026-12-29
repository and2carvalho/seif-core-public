/** Type-only consumer surface for the seif.graph.v1 and seif.inspect.v2 wire contracts. */

export type ResourceKind =
  | "environment" | "nexus" | "pod" | "workspace" | "store" | "project"
  | "team" | "agent" | "asset" | "build" | "cycle" | "decision" | "evidence"
  | "flow" | "invariant" | "member" | "memo" | "memory" | "pending" | "process"
  | "receipt" | "release" | "routine" | "skill" | "tool" | "trace";

export type ResourceRef = Readonly<{
  kind: ResourceKind;
  id: string;
}>;

export type EpistemicState =
  | "KNOWN"
  | "OBSERVED"
  | "PROVEN"
  | "DERIVED"
  | "UNKNOWN"
  | "NOT_PROVEN"
  | "UNAVAILABLE";

export type ResourcePathLevel = Exclude<ResourceKind, "environment">;
export type ResourceCoordinate = Readonly<{
  path: readonly [readonly ["server", string], ...readonly (readonly [ResourcePathLevel, string])[]];
  key: string;
  digest: `sha256:${string}`;
  anchored: boolean;
}>;

export type ResourceState = Readonly<{
  value: string;
  vocabulary: string;
  contradicts?: true;
}>;

export type Relation =
  | "contains" | "member-of" | "is-workspace" | "depends_on" | "supersedes"
  | "fulfills" | "in-cycle" | "consumed-in" | "includes" | "child-of" | "ratifies"
  | "cites" | "evidences" | "built-from" | "composes" | "has-version" | "resolves"
  | "in-release" | "of-project" | "uses" | "serves" | "lcs.fluxo" | "lcs.contem"
  | "lcs.depende" | "lcs.complementa" | "lcs.substitui";

/** The protocol's relationship provenance fields; basis is not inferred by consumers. */
export type RelationBasis = "contract" | "declared" | "observed";
export type RelationshipProvenance = Readonly<{
  basis: RelationBasis;
  origin: string;
}>;

export type UnknownCode =
  | "NOT_IN_SOURCE" | "ENGINE_NOT_QUERIED" | "ENGINE_UNREACHABLE"
  | "ENGINE_NOT_LOGGED_IN" | "MOTOR_UNAVAILABLE" | "SOURCE_UNREADABLE"
  | "NODE_IDENTITY_ABSENT" | "NO_OBSERVATION_CHANNEL" | "ID_NOT_UNIQUE"
  | "REDACTED" | "PATH_OUTSIDE_CONTAINER" | "NOT_VERIFIED_IN_GRAPH" | "TRUNCATED";

export type InspectUnknownValue = Readonly<{
  field: string;
  code: UnknownCode;
  detail?: string;
}>;

/** Graph unknowns identify the resource whose value is missing. */
export type GraphUnknownValue = Readonly<InspectUnknownValue & {
  ref: ResourceRef;
}>;

/** Backward-compatible name for the inspect contract's shared unknown shape. */
export type UnknownValue = InspectUnknownValue;

export type ExcludedReason =
  | "scope" | "type" | "metadata" | "classification" | "state" | "secret" | "ambiguous";
export type ExcludedCounts = Readonly<Partial<Record<ExcludedReason, number>>>;
export type KindCounts = Readonly<Partial<Record<ResourceKind, number>>>;

export type ResourceNode = Readonly<{
  ref: ResourceRef;
  label: string;
  kind_label: string;
  coord: ResourceCoordinate;
  alt_coords?: readonly ResourceCoordinate[];
  epistemic: EpistemicState;
  state?: ResourceState;
  counts?: KindCounts;
  has_children: boolean;
  source: string;
  source_revision: `sha256:${string}` | null;
  at?: string;
}>;

export type ResourceEdge = Readonly<{
  from: ResourceRef;
  to: ResourceRef;
  relation: Relation;
  containment: boolean;
} & RelationshipProvenance & {
  epistemic: EpistemicState;
}>;

export type GraphScope = Readonly<{
  ref: ResourceRef | "environment";
  depth: number;
  level: "world" | "nexus" | "pod" | "project" | "team" | "agent";
  kinds: readonly ResourceKind[];
  engine: boolean;
}>;

export type GraphLimits =
  | Readonly<{ max_nodes: number; returned: number; truncated: false; next_cursor?: never }>
  | Readonly<{ max_nodes: number; returned: number; truncated: true; next_cursor: string }>;

/** One page of the graph. A truncated page carries a TRUNCATED unknown and cursor. */
export type GraphV1 = Readonly<{
  schema: "seif.graph.v1";
  scope: GraphScope;
  revision: `sha256:${string}`;
  scope_revision: `sha256:${string}`;
  nodes: readonly ResourceNode[];
  edges: readonly ResourceEdge[];
  totals: KindCounts;
  limits: GraphLimits;
  unknowns: readonly GraphUnknownValue[];
  excluded_counts: ExcludedCounts;
  observed_at: string;
}>;

export type DeclaredValue = Readonly<{
  key: string;
  label: string;
  value: string | number | boolean | null | readonly (string | number | boolean | null)[];
  origin: string;
}>;

export type EffectiveValue = Readonly<DeclaredValue & {
  status?: string;
  epistemic: EpistemicState;
}>;

export type InspectOperation = Readonly<{
  id: string;
  label: string;
  effect: "read" | "write_local" | "write_remote" | "account" | "unknown";
  engine: "none" | "optional" | "required" | "unknown";
  availability: "OK" | "UNSUPPORTED";
  reason_code?: "READ_ONLY_MVP" | "EFFECT_NOT_CURATED";
  surface: "cli";
  gate?: string;
  argv?: readonly string[];
}>;

export type RelatedResource = Readonly<{
  relation: Relation;
  direction: "in" | "out";
  ref: ResourceRef;
  label: string;
} & RelationshipProvenance & {
  epistemic: EpistemicState;
}>;

export type InspectEvidence = Readonly<{
  ref: ResourceRef;
  kind: "SEIF-EVIDENCE-v1" | "SEIF-DELIVERY-RECEIPT-PACKAGE-v1";
  at: string | null;
  verify: Readonly<{ argv: readonly string[] }>;
}>;

export type InspectEngineState =
  | "not_queried" | "ok" | "not_logged_in" | "unreachable" | "not_bound";

/** Descriptor of one resource, preserving the contract's distinct read-model collections. */
export type InspectV2 = Readonly<{
  schema: "seif.inspect.v2";
  ref: ResourceRef;
  label: string;
  kind_label: string;
  coord: ResourceCoordinate;
  alt_coords?: readonly ResourceCoordinate[];
  authority: Readonly<{ owner: "local" | "engine"; source: string }>;
  epistemic: EpistemicState;
  state: ResourceState | null;
  declared: readonly DeclaredValue[];
  effective: readonly EffectiveValue[];
  persisted: readonly DeclaredValue[];
  facts: readonly Readonly<{ key: string; label: string; value: DeclaredValue["value"]; source: string }>[];
  counts: KindCounts;
  operations: readonly InspectOperation[];
  related: readonly RelatedResource[];
  evidence: readonly InspectEvidence[];
  unknowns: readonly InspectUnknownValue[];
  excluded_counts: ExcludedCounts;
  source_revision: `sha256:${string}` | null;
  revision: `sha256:${string}`;
  engine: InspectEngineState;
  observed_at: string;
}>;
