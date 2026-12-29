import type {
  GraphUnknownValue,
  GraphV1,
  InspectUnknownValue,
  InspectV2,
  ResourceEdge,
  RelatedResource,
} from "../src/index.js";

const graphUnknown = {
  ref: { kind: "workspace", id: "simulation" },
  field: "host.identity",
  code: "NODE_IDENTITY_ABSENT",
  detail: "the source does not declare a host identity",
} satisfies GraphUnknownValue;

const inspectUnknown = {
  field: "effective.host",
  code: "ENGINE_NOT_QUERIED",
  detail: "the engine was not queried",
} satisfies InspectUnknownValue;

// @ts-expect-error Graph unknowns require the resource reference.
const graphUnknownWithoutRef: GraphUnknownValue = {
  field: "host.identity",
  code: "NODE_IDENTITY_ABSENT",
};

const inspectUnknownWithRef: InspectUnknownValue = {
  // @ts-expect-error Inspect unknowns do not carry a resource reference.
  ref: { kind: "workspace", id: "simulation" },
  field: "effective.host",
  code: "ENGINE_NOT_QUERIED",
};

const inspectUnknownWithNullDetail: InspectUnknownValue = {
  field: "effective.host",
  code: "ENGINE_NOT_QUERIED",
  // @ts-expect-error detail is optional non-empty text, never null.
  detail: null,
};

const graph = {
  schema: "seif.graph.v1",
  scope: {
    ref: "environment",
    depth: 1,
    level: "world",
    kinds: ["nexus", "workspace"],
    engine: false,
  },
  revision: `sha256:${"a".repeat(64)}`,
  scope_revision: `sha256:${"b".repeat(64)}`,
  nodes: [{
    ref: { kind: "nexus", id: "host" },
    label: "Host",
    kind_label: "Nexus",
    coord: {
      path: [["server", "host"], ["nexus", "host"]],
      key: "seif:/server=host/nexus=host",
      digest: `sha256:${"c".repeat(64)}`,
      anchored: true,
    },
    epistemic: "UNAVAILABLE",
    has_children: false,
    source: "environment-graph",
    source_revision: null,
  }],
  edges: [],
  totals: { nexus: 1 },
  limits: { max_nodes: 10, returned: 1, truncated: false },
  unknowns: [graphUnknown],
  excluded_counts: {},
  observed_at: "2026-12-04T12:00:00Z",
} satisfies GraphV1;

const observedEdge = {
  from: { kind: "nexus", id: "host" },
  to: { kind: "workspace", id: "simulation" },
  relation: "serves",
  containment: false,
  basis: "observed",
  origin: "runtime-observation",
  epistemic: "OBSERVED",
} satisfies ResourceEdge;

const inspect = {
  schema: "seif.inspect.v2",
  ref: { kind: "workspace", id: "simulation" },
  label: "Simulation",
  kind_label: "Workspace",
  coord: {
    path: [["server", "host"], ["workspace", "simulation"]],
    key: "seif:/server=host/workspace=simulation",
    digest: `sha256:${"d".repeat(64)}`,
    anchored: true,
  },
  authority: { owner: "local", source: "workspace.seif.json" },
  epistemic: "UNKNOWN",
  state: null,
  declared: [{ key: "host", label: "Host", value: "runtime", origin: "simulation.seif" }],
  effective: [],
  persisted: [],
  facts: [],
  counts: {},
  operations: [],
  related: [{
    relation: "serves",
    direction: "in",
    ref: { kind: "nexus", id: "host" },
    label: "Host",
    basis: "observed",
    origin: "runtime-observation",
    epistemic: "OBSERVED",
  }],
  evidence: [],
  unknowns: [inspectUnknown],
  excluded_counts: {},
  source_revision: null,
  revision: `sha256:${"e".repeat(64)}`,
  engine: "not_queried",
  observed_at: "2026-12-04T12:00:00Z",
} satisfies InspectV2;

// Relationship provenance retains its declared/observed distinction in both read models.
const declaredEdge: ResourceEdge = {
  ...observedEdge,
  relation: "contains",
  containment: true,
  basis: "declared",
  origin: "workspace.seif.json",
};
const declaredRelated: RelatedResource = {
  ...inspect.related[0]!,
  relation: "contains",
  basis: "declared",
  origin: "workspace.seif.json",
};

void [
  graph,
  graphUnknownWithoutRef,
  observedEdge,
  declaredEdge,
  inspect,
  inspectUnknownWithRef,
  inspectUnknownWithNullDetail,
  declaredRelated,
];
